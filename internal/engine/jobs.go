package engine

import (
	"context"
	"slices"
	"sync"
	"time"

	"lanvia/internal/catalog"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

func (e *Engine) publish(f resolution) {
	select {
	case e.jobs <- f:
	case <-e.ctx.Done():
	}
}
func (e *Engine) beginFetch(c command) error {
	name := c.ID
	var f catalog.Feed
	update := c.Op == "refresh"
	if update {
		i := e.doc.Feed(name)
		if i < 0 || !e.doc.Feeds[i].Remote {
			return store.Invalid
		}
		f = e.doc.Feeds[i]
	} else {
		if name != "" && e.doc.Feed(name) < 0 {
			return store.Invalid
		}
		if name == "" {
			name = store.ID()
		}
		f = catalog.Feed{ID: name, Name: c.Name, Enabled: true, URL: c.Link}
		if c.ID != "" && f.URL == "" {
			old := e.doc.Feeds[e.doc.Feed(c.ID)]
			f.URL = old.URL
			// Re-previewing the saved URL keeps its existing permission.
			// A different, explicitly supplied URL never inherits it.
			f.ViaSystem = old.ViaSystem
			if f.Name == "" {
				f.Name = old.Name
			}
		}
		if f.URL == "" {
			return catalog.Invalid
		}
		name = "preview"
	}
	if e.running[name] || e.fetching >= maxFetch {
		return vpn.Busy
	}
	e.running[name] = true
	e.fetching++
	transport := e.router.Plan().Network
	// A provider cannot grant access to a local proxy. Only the user's
	// explicit URL or that exact approved subscription may use this path.
	var proxy func(string) uint16
	if e.session == nil && e.proxy == nil && ((!update && c.Link != "") || f.ViaSystem) {
		proxy = systemFeedProxy
		transport.Self = e.router.IsListener
	}
	// Only a response tag survives into the async completion, never the incoming frame.
	tag := command{Op: c.Op, Ticket: c.Ticket, batch: c.batch}
	generation := e.generation
	existing := c.ID != ""
	timeout := e.fetchTimeout
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	go func() {
		ctx, cancel := context.WithTimeout(e.ctx, timeout)
		defer cancel()
		text, usage, proxied, err := transport.Fetch(ctx, f.URL, proxy)
		if !update {
			f.ViaSystem = f.ViaSystem || proxied
		}
		if err == nil {
			err = parseDownload(&f, text, usage, update)
		}
		e.publish(func(e *Engine) {
			delete(e.running, name)
			e.fetching--
			var result any
			if update {
				next := e.doc.Clone()
				i := next.Feed(f.ID)
				if i < 0 {
					err = store.Invalid
				} else {
					// Compare on the state owner, after the download. The
					// user may have changed groups during an update.
					if err == nil && e.affected(f) > 0 {
						err = catalog.Removed
					}
					if err == nil && e.tlsDowngraded(f) > 0 {
						err = catalog.TLSDowngrade
					}
					if err == nil {
						// 合并下载结果时保留本地最新的启用开关、名称、刷新周期与证书策略，
						// 避免在刷新期间被互斥停用或编辑的订阅被旧快照覆盖复活。
						cur := next.Feeds[i]
						f.Enabled = cur.Enabled
						f.Name = cur.Name
						f.Interval = cur.Interval
						f.StrictTLS = cur.StrictTLS
						f.History = cur.History
						f.Record("ok", time.Now())
						if !f.Enabled {
							f.Next = 0
						}
						next.Feeds[i] = f
					} else {
						next.Feeds[i].Record(safeError(err), time.Now())
						if !next.Feeds[i].Enabled {
							next.Feeds[i].Next = 0
						}
					}
					if applyErr := e.apply(next, false, err == nil); applyErr != nil {
						e.retryAfter = time.Now().Add(5 * time.Minute)
						err = applyErr
					}
				}
			} else if existing && e.generation != generation {
				err = catalog.Expired
			} else if err == nil {
				result = e.stage(f)
			}
			if err != nil {
				e.book.Log("subscription", "error", safeError(err))
			} else if update {
				e.book.Log("subscription", "info", "updated")
			}
			if tag.batch {
				if err != nil {
					e.refreshing.failed++
				} else {
					e.refreshing.success++
				}
				e.refreshing.open--
			} else {
				e.reply(tag, err, result)
			}
			e.advanceRefresh()
		})
	}()
	return deferred
}

const maxFetch = 6

type feedBatch struct {
	tag                            command
	queue                          []string
	open, success, failed, skipped int
}

// Apply downloads to a copy of the existing feed. Only the parsed data and
// usage come from the provider. Local certificate policy survives refresh.
func parseDownload(f *catalog.Feed, text string, usage catalog.Usage, update bool) error {
	next := *f
	next.Text = text
	next.Usage = usage
	if err := next.Validate(); err != nil {
		return err
	}
	if update && (next.Parsed.IgnoredCount() > f.Parsed.IgnoredCount() || len(f.Parsed.Rules) > 0 && len(next.Parsed.Rules) == 0) {
		return catalog.Unsafe
	}
	*f = next
	return nil
}

func (e *Engine) refreshAll(c command) error {
	if e.refreshing != nil {
		return vpn.Busy
	}
	batch := &feedBatch{tag: command{Op: c.Op, Ticket: c.Ticket}}
	for _, f := range e.doc.Feeds {
		if !f.Enabled || !f.Remote {
			continue
		}
		if e.running[f.ID] {
			batch.skipped++
			continue
		}
		batch.queue = append(batch.queue, f.ID)
		e.running[f.ID] = true
	}
	e.refreshing = batch
	e.advanceRefresh()
	return deferred
}
func (e *Engine) advanceRefresh() {
	b := e.refreshing
	if b == nil {
		return
	}
	for e.fetching < maxFetch && len(b.queue) > 0 {
		id := b.queue[0]
		b.queue = b.queue[1:]
		delete(e.running, id)
		if err := e.beginFetch(command{Op: "refresh", ID: id, batch: true}); err != deferred {
			b.failed++
		} else {
			b.open++
		}
	}
	if len(b.queue) == 0 && b.open == 0 {
		value := event{"success": b.success, "failed": b.failed, "skipped": b.skipped}
		e.refreshing = nil
		if b.failed > 0 {
			e.reply(b.tag, catalog.FetchFailed, value)
		} else {
			e.reply(b.tag, nil, value)
		}
	}
}

func (e *Engine) probe(c command) error {
	ids := slices.Clone(c.IDs)
	if c.ID != "" {
		ids = append(ids, c.ID)
	}
	ids = clean(ids)
	if len(ids) < 1 || len(ids) > 512 {
		return store.Invalid
	}
	for _, id := range ids {
		if _, ok := e.router.Plan().Index.Nodes[id]; !ok {
			return store.Invalid
		}
		if e.running[id] {
			return vpn.Busy
		}
	}
	if len(e.running)+len(ids) > 512 {
		return vpn.Busy
	}
	nodes := make([]catalog.Node, 0, len(ids))
	for _, id := range ids {
		e.running[id] = true
		nodes = append(nodes, e.router.Plan().Index.Nodes[id])
	}
	tag := command{Op: c.Op, Ticket: c.Ticket}
	urlTest := e.doc.Preferences.ProbeMode == "url-test"
	go e.probeBatch(nodes, tag, urlTest)
	return deferred
}

type probeResult struct {
	node   catalog.Node
	health catalog.Health
}

// Six sockets total, even when the user starts several overlapping batches.
// Publish at most four progress updates per second per batch.
func (e *Engine) probeBatch(nodes []catalog.Node, tag command, urlTest bool) {
	queue := make(chan catalog.Node, len(nodes))
	results := make(chan probeResult, len(nodes))
	for _, node := range nodes {
		queue <- node
	}
	close(queue)
	var wg sync.WaitGroup
	for range min(6, len(nodes)) {
		wg.Go(func() {
			for node := range queue {
				select {
				case e.probeSlots <- struct{}{}:
				case <-e.ctx.Done():
					return
				}
				status := e.router.Check(e.ctx, node, urlTest)
				<-e.probeSlots
				results <- probeResult{node, status}
			}
		})
	}
	go func() { wg.Wait(); close(results) }()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	var batch []probeResult
	failed := 0
	reasons := make(map[string]int)
	publish := func(done bool) {
		if !done && len(batch) == 0 {
			return
		}
		values := batch
		batch = nil
		e.publish(func(e *Engine) {
			current := e.router.Plan().Index.Nodes
			for _, v := range values {
				id := v.node.ID
				delete(e.running, id)
				if current[id] == v.node {
					e.health[id] = v.health
				}
			}
			if len(values) > 0 {
				e.refresh()
			}
			if done {
				if failed > 0 {
					e.book.Log("core", "warning", "probe_failed")
				} else {
					e.book.Log("core", "info", "probe_done")
				}
				e.reply(tag, nil, event{"failed": failed, "reasons": reasons})
			}
		})
	}
	for {
		select {
		case <-e.ctx.Done():
			return
		case v, ok := <-results:
			if !ok {
				publish(true)
				return
			}
			if v.health.Error != "" {
				reasons[v.health.Error]++
				failed++
			}
			batch = append(batch, v)
		case <-ticker.C:
			publish(false)
		}
	}
}
