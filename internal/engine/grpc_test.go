package engine

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"lanvia/internal/catalog"
	"lanvia/internal/store"
)

func TestGRPCSubscriptionRefresh(t *testing.T) {
	// The provider changes only the service name on the second download.
	// Use the real HTTPS import path, with all dials confined to this fixture.
	var downloads atomic.Int32
	srv, pool := makeFeedTLSServer(t, "feed.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proxies:\n  - {name: Edge, type: trojan, server: edge.example.test, port: 443, password: mock, network: grpc, grpc-opts: {grpc-service-name: service%d}, skip-cert-verify: true}\n", downloads.Add(1))
	}))
	var reply, state event
	e := newEngine(t.TempDir(), func(ev event) {
		if ev["event"] == "response" {
			reply = ev
		} else if ev["event"] == "state" {
			state = ev
		}
	})
	e.network.RootCAs = pool
	e.network.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "feed.example.test" {
			return nil, catalog.Unsafe
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	e.network.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "93.184.216.34:443" {
			return nil, catalog.Unsafe
		}
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()
	fetch := func(c command) {
		t.Helper()
		reply = nil
		if _, err := e.handle(c); err != deferred {
			t.Fatal(c.Op, err)
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(5 * time.Second):
			t.Fatal(c.Op, "timed out")
		}
		if reply["op"] != c.Op || reply["error"] != nil {
			t.Fatal(c.Op, "failed", reply["error"])
		}
	}
	fetch(command{Op: "previewURL", Name: "gRPC", Link: "https://feed.example.test/sub.yaml"})
	if e.pending == nil || len(e.pending.feed.Parsed.Nodes) != 1 || len(e.doc.Feeds) != 0 {
		t.Fatal("preview should offer one node without applying it")
	}
	feed := e.pending.feed
	node := feed.Parsed.Nodes[0]
	if _, err := e.handle(command{Op: "applyPreview", ID: e.pending.token}); err != nil {
		t.Fatal(err)
	}
	if got := e.router.Plan().Index.Nodes[node.ID]; !got.GRPC || got.GRPCService != "service1" || !got.Insecure {
		t.Fatal("initial gRPC node not installed")
	}
	if _, err := e.handle(command{Op: "strictFeedTLS", ID: feed.ID, On: true, Generation: e.generation}); err != nil {
		t.Fatal(err)
	}
	e.health[node.ID] = catalog.Health{Latency: 10}
	if _, err := e.handle(command{Op: "mode", Mode: "global"}); err != nil {
		t.Fatal(err)
	}
	e.status()
	before := state["exitRevision"]
	if _, err := e.handle(command{Op: "star", ID: node.ID, On: true}); err != nil {
		t.Fatal(err)
	}
	e.status()
	if before != state["exitRevision"] {
		t.Fatal("starring a node should not invalidate its measured exit")
	}
	fetch(command{Op: "refresh", ID: feed.ID})
	got := e.router.Plan().Index.Nodes[node.ID]
	if !got.GRPC || got.GRPCService != "service2" || got.Insecure || downloads.Load() != 2 {
		t.Fatal("refresh must update the service and keep local certificate verification")
	}
	if _, stale := e.health[node.ID]; stale {
		t.Fatal("old health retained after changing the service")
	}
	e.status()
	if before == state["exitRevision"] {
		t.Fatal("same-name gRPC refresh must invalidate the measured exit")
	}
	data, err := e.doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.Decode(data)
	if err != nil || len(saved.Feeds) != 1 || !saved.Feeds[0].StrictTLS ||
		len(saved.Feeds[0].Parsed.Nodes) != 1 || saved.Feeds[0].Parsed.Nodes[0].GRPCService != "service2" {
		t.Fatal("gRPC or local TLS preference lost after reopening", err)
	}
}
