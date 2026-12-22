package engine

import (
	"strings"
	"time"

	"lanvia/internal/policy"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

type restoration struct {
	doc   store.Document
	until time.Time
	token string
}

func (e *Engine) stageRestore(d store.Document, encrypted bool) event {
	d.Policy.Scene = policy.Follow
	e.restore = &restoration{doc: d, until: time.Now().Add(5 * time.Minute), token: store.ID()}
	summary := event{"token": e.restore.token, "encrypted": encrypted, "profiles": len(d.Profiles), "rules": len(d.Policy.Local),
		"networks": len(d.Policy.Networks), "domains": len(d.Policy.Domains), "feeds": len(d.Feeds), "scene": d.Policy.Scene}
	var targets []event
	for _, profile := range d.Profiles {
		targets = append(targets, event{"name": profile.Name, "gateway": profile.Gateway, "privateCA": profile.CA != ""})
	}
	summary["targets"] = targets
	return summary
}

func (e *Engine) protectedBackup(c command) error {
	if !c.On {
		return store.Invalid
	}
	if e.running["backup"] {
		return vpn.Busy
	}
	tag := command{Op: c.Op, Ticket: c.Ticket}
	password := []byte(c.Password)
	blob := c.Text
	id := c.ID
	snapshot := e.doc.Clone()
	generation := e.generation
	e.running["backup"] = true
	go func() {
		defer clear(password)
		var value string
		var recovered store.Document
		var err error
		if tag.Op == "backupEncrypted" {
			value, err = snapshot.Backup(password)
		} else if tag.Op == "backupFeed" {
			value, err = snapshot.BackupFeed(id, password)
		} else {
			recovered, err = snapshot.RestoreBackup(blob, password)
		}
		e.publish(func(e *Engine) {
			delete(e.running, "backup")
			var result any
			if err == nil {
				if tag.Op == "backupEncrypted" || tag.Op == "backupFeed" {
					result = value
				} else if generation != e.generation {
					err = vpn.Stale
				} else {
					preview := e.stageRestore(recovered, true)
					if strings.HasPrefix(strings.TrimSpace(blob), store.FeedHeader) {
						preview["feedOnly"] = true
						preview["feedName"] = recovered.Feeds[len(recovered.Feeds)-1].Name
					}
					result = preview
				}
			}
			e.reply(tag, err, result)
		})
	}()
	return deferred
}
