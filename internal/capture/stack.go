package capture

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mipstack"
	"lanvia/internal/forward"
	"lanvia/internal/policy"
)

const MTU = 1400

type LookupProcess func(source, destination netip.AddrPort, network string) (string, string)

type Stack struct {
	link      *mipstack.Stack
	router    *forward.Router
	names     *Names
	process   LookupProcess
	ctx       context.Context
	cancel    context.CancelFunc
	once      sync.Once
	datagrams atomic.Int32
	dnsSlots  chan struct{}
}

var datagramBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

func New(router *forward.Router, names *Names, lookup LookupProcess) (*Stack, error) {
	stack, err := mipstack.New(mipstack.Config{Promiscuous: true, MTU: MTU, MaxTCPConnections: 4096})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	if names == nil {
		names = NewNames()
	}
	s := &Stack{link: stack, router: router, names: names, process: lookup, ctx: ctx, cancel: cancel, dnsSlots: make(chan struct{}, 128)}
	if _, err = mipstack.NewTCPForwarder(stack, mipstack.TCPForwarderOptions{MaxInFlight: 256}, s.tcp); err == nil {
		_, err = mipstack.NewUDPForwarder(stack, mipstack.UDPForwarderOptions{}, s.udp)
	}
	if err == nil {
		err = stack.Start()
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
func (s *Stack) Close() { s.once.Do(func() { s.cancel(); s.link.Close() }) }
func (s *Stack) Inject(packet []byte) error {
	if len(packet) < 20 || len(packet) > 65535 {
		return forward.Blocked
	}
	_, err := s.link.Write([][]byte{packet}, 0)
	return err
}
func (s *Stack) Packet(dst []byte) (int, error) {
	sizes := []int{0}
	for {
		n, e := s.link.Read([][]byte{dst}, sizes, 0)
		if e != nil {
			return 0, e
		}
		if n > 0 {
			return sizes[0], nil
		}
	}
}
func (s *Stack) destination(flow mipstack.ForwarderFlow, network string) (policy.Destination, error) {
	a := flow.Destination.Addr().Unmap()
	d := policy.Destination{Ingress: "tun", IP: a, Port: flow.Destination.Port(), Network: network}
	if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.Zone() != "" || d.Port == 0 {
		return d, forward.Blocked
	}
	if Synthetic(a) && d.Port != 53 {
		name := s.names.lookup(a)
		if name == "" {
			return d, forward.Blocked
		}
		d.IP = netip.Addr{}
		d.Host = name
	}
	if s.process != nil {
		d.Process, d.ProcessPath = s.process(flow.Source, flow.Destination, network)
	}
	return d, nil
}
func (s *Stack) tcp(req *mipstack.TCPForwarderRequest) {
	ctx, cancel := context.WithTimeout(s.ctx, 14*time.Second)
	defer cancel()
	d, err := s.destination(req.Flow(), "tcp")
	if err != nil {
		req.Reject()
		return
	}
	if d.Port == 53 {
		client, e := req.Accept(ctx)
		if e == nil {
			s.dnsTCP(client, d.Process)
		}
		return
	}
	// Establish the selected upstream before acknowledging the local SYN.
	upstream, e := s.router.Dial(ctx, d)
	if e != nil {
		req.Reject()
		return
	}
	defer upstream.Close()
	client, e := req.Accept(ctx)
	if e != nil {
		return
	}
	defer client.Close()
	cancel()
	stop := context.AfterFunc(s.ctx, func() { client.Close(); upstream.Close() })
	defer stop()
	forward.Bridge(client, client, upstream)
}

func (s *Stack) udp(req *mipstack.UDPForwarderRequest) {
	flow := req.Flow()
	if flow.Destination.Port() == 53 {
		payload := req.Payload()
		if needsAsyncDNS(s.router, payload) {
			buf := append([]byte(nil), payload...)
			select {
			case s.dnsSlots <- struct{}{}:
				go func() {
					defer func() { <-s.dnsSlots }()
					qctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
					defer cancel()
					if data := s.names.answerCtx(qctx, s.router, buf, ""); len(data) > 0 {
						req.Reply(data)
					} else {
						req.Drop()
					}
				}()
			default:
				req.Drop()
			}
			return
		}
		if data := s.names.answer(s.router, payload, ""); len(data) > 0 {
			req.Reply(data)
		} else {
			req.Drop()
		}
		return
	}
	if s.datagrams.Add(1) > 2048 {
		s.datagrams.Add(-1)
		req.Drop()
		return
	}
	c, err := req.Accept()
	if err != nil {
		s.datagrams.Add(-1)
		return
	}
	go func() {
		defer s.datagrams.Add(-1)
		defer c.Close()
		d, e := s.destination(flow, "udp")
		if e != nil {
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
		out, e := s.router.Dial(ctx, d)
		cancel()
		if e != nil {
			return
		}
		defer out.Close()
		stop := context.AfterFunc(s.ctx, func() { c.Close(); out.Close() })
		defer stop()
		done := make(chan struct{})
		go func() { defer close(done); relayDatagrams(c, out); out.Close() }()
		relayDatagrams(out, c)
		c.Close()
		<-done
	}()
}

// A stream copy would merge datagrams. Bound idle time and preserve each boundary.
func relayDatagrams(from, to net.Conn) {
	ptr := datagramBufPool.Get().(*[]byte)
	defer datagramBufPool.Put(ptr)
	buffer := *ptr
	for {
		from.SetReadDeadline(time.Now().Add(90 * time.Second))
		n, e := from.Read(buffer)
		if e != nil {
			return
		}
		to.SetWriteDeadline(time.Now().Add(8 * time.Second))
		if sent, e := to.Write(buffer[:n]); e != nil || sent != n {
			return
		}
	}
}
