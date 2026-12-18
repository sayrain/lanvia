package forward

import (
	"context"
	"lanvia/internal/catalog"
	"net"
	"testing"
	"time"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

func TestStoppingProxyKeepsOtherIngress(t *testing.T) {
	table, err := policy.Compile(policy.Config{Mode: "rule", Scene: policy.Personal}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := observe.New(observe.Archive{})
	r := New(&Plan{Table: table}, vpn.New(nil), b)
	s, err := Listen(r, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, out := net.Pipe()
	defer a.Close()
	defer out.Close()
	active := b.Wrap(a, policy.Destination{Host: "sample.test", Port: 22}, policy.Decision{Target: policy.Direct}, policy.Direct, "", "", "")
	defer active.Close()
	s.Close()
	out.SetDeadline(time.Now().Add(time.Second))
	go func() { out.Write([]byte("x")) }()
	buf := make([]byte, 1)
	if _, err = active.Read(buf); err != nil || buf[0] != 'x' {
		t.Fatal("listener closed a connection it did not own", err)
	}
}

func TestHealthUpdateDoesNotAbortDial(t *testing.T) {
	for _, secureChange := range []bool{false, true} {
		table, _ := policy.Compile(policy.Config{Mode: "direct", Scene: policy.Away}, nil)
		start, resume := make(chan struct{}), make(chan struct{})
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		p := &Plan{Table: table}
		p.Network.Dial = func(context.Context, string, string) (net.Conn, error) { close(start); <-resume; return a, nil }
		router := New(p, vpn.New(nil), observe.New(observe.Archive{}))
		result := make(chan error, 1)
		go func() {
			c, err := router.Dial(t.Context(), policy.Destination{Host: "203.0.113.1", Port: 443})
			if c != nil {
				c.Close()
			}
			result <- err
		}()
		select {
		case <-start:
		case <-time.After(time.Second):
			t.Fatal("no dial")
		}
		next := *router.Plan()
		if secureChange {
			next.Table, _ = policy.Compile(policy.Config{Mode: "direct", Scene: policy.Away, Networks: []string{"203.0.113.0/24"}}, nil)
			router.Install(&next)
		} else {
			next.Index.Health = map[string]catalog.Health{"sample": {Latency: 2}}
			router.Update(&next)
		}
		close(resume)
		if err := <-result; (err == nil) == secureChange {
			t.Errorf("incorrect dial result after change=%v: %v", secureChange, err)
		}
	}
}
