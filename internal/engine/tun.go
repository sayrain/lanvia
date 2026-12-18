package engine

import (
	"encoding/base64"
	"encoding/hex"

	"lanvia/internal/capture"
	"lanvia/internal/observe"
)

// Opening a device requires an explicit user gesture and an externalized,
// short-lived authorization. Only return a state name after commit verification.
func (e *Engine) tunName() string {
	if e.session == nil || e.tunChanging {
		return ""
	}
	select {
	case <-e.session.Done():
		return ""
	default:
		return e.session.Name()
	}
}
func (e *Engine) switchTUN(c command) error {
	if !c.On {
		e.stopTUN(nil)
		return nil
	}
	if e.session != nil {
		return nil
	}
	ticket, err := base64.StdEncoding.DecodeString(c.Authorization)
	digest, digestErr := hex.DecodeString(c.Digest)
	if err != nil || len(ticket) != 32 || digestErr != nil || len(digest) != 20 {
		clear(ticket)
		return capture.Permission
	}
	e.tunChanging = true
	e.tunFailure = ""
	if e.names == nil {
		e.names = capture.NewNames()
	}
	tag := command{Op: c.Op, Ticket: c.Ticket}
	request, hash := e.requestDevice, c.Digest
	go func() {
		d, err := request(hash, ticket)
		clear(ticket)
		if err != nil {
			e.publish(func(e *Engine) { e.finishTUN(tag, err) })
			return
		}
		// No interface can outlive a cancelled parent, even if there is an
		// unprocessed completion in the queue when the IPC stream closes.
		taken := make(chan struct{})
		e.publish(func(e *Engine) {
			close(taken)
			s, err := capture.Prepare(d, e.router, e.names, processName)
			if err != nil {
				e.finishTUN(tag, err)
				return
			}
			e.session = s
			next, err := e.compile(e.doc)
			if err != nil {
				e.finishTUN(tag, err)
				return
			}
			// Bind new outbound sockets before scheduling system routes.
			// Existing direct sockets are unbound and cannot safely be reused.
			e.router.ReplaceNetwork(next)
			e.book.Drop("")
			go func() {
				err := s.Commit()
				e.publish(func(e *Engine) { e.finishTUN(tag, err) })
			}()
		})
		select {
		case <-taken:
		case <-e.ctx.Done():
			select {
			case <-taken:
			default:
				d.Close()
			}
		}
	}()
	return deferred
}
func (e *Engine) finishTUN(tag command, err error) {
	e.tunChanging = false
	if err == nil && e.tunName() == "" {
		err = capture.Lost
	}
	if err != nil {
		e.stopTUN(err)
	} else {
		e.book.Log("system", "info", "tun_on")
	}
	e.reply(tag, err, nil)
}
func (e *Engine) stopTUN(reason error) {
	e.tunFailure = ""
	if reason != nil {
		e.tunFailure = safeError(reason)
		e.book.Log("system", "error", e.tunFailure)
		if e.session != nil {
			e.vpn.Disconnect()
		}
	}
	if e.session == nil {
		return
	}
	old := e.session
	e.session = nil
	old.Close()
	e.book.DropIf(func(entry observe.Entry) bool { return entry.Ingress == "tun" })
	plan := *e.router.Plan()
	plan.Network.Dial = e.network.Dial
	plan.Network.Lookup = e.network.Lookup
	plan.Expand = nil
	e.router.ReplaceNetwork(&plan)
	if reason == nil {
		e.book.Log("system", "info", "tun_off")
	}
}
