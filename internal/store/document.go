// Package store persists exactly one versioned configuration. Keys arrive on
// the inherited private pipe. A backup intended for export never contains them.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"lanvia/internal/catalog"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

var Invalid = errors.New("invalid_config")
var idPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

const Schema = 2

type Preferences struct {
	Zoom             int    `json:"zoom,omitempty"`
	Scope            string `json:"scope,omitempty"`
	Space            int    `json:"space,omitempty"`
	Days             int    `json:"days"`
	Logs             int    `json:"logs"`
	History          bool   `json:"history"`
	Port             int    `json:"port"`
	Alerts           bool   `json:"alerts"`
	HideDock         bool   `json:"hideDock,omitempty"`
	HideMenu         bool   `json:"hideMenu,omitempty"`
	ShowRate         bool   `json:"showRate,omitempty"`
	ShowVPN          bool   `json:"showVPN,omitempty"`
	Hotkey           bool   `json:"hotkey,omitempty"`
	Appearance       string `json:"appearance,omitempty"`
	ProbeMode        string `json:"probeMode,omitempty"`
	AutoTakeover     bool   `json:"autoTakeover,omitempty"`
	DisableWiFiCheck bool   `json:"disableWiFiCheck,omitempty"`
	ClassicMenu      bool   `json:"classicMenu,omitempty"`
	PopoverMenu      bool   `json:"popoverMenu,omitempty"`
	ProxyIPv6        bool   `json:"proxyIPv6,omitempty"`
}
type Document struct {
	Schema      int               `json:"schema"`
	Policy      policy.Config     `json:"policy"`
	Profiles    []vpn.Profile     `json:"profiles,omitempty"`
	Feeds       []catalog.Feed    `json:"feeds,omitempty"`
	Current     string            `json:"current,omitempty"`
	Choices     map[string]string `json:"choices,omitempty"`
	Stars       map[string]bool   `json:"stars,omitempty"`
	Preferences Preferences       `json:"preferences"`
}
type source struct {
	URL  string `json:"url"`
	Text string `json:"text"`
}
type sealedDocument struct {
	Document
	Sources map[string]source `json:"sources,omitempty"`
}

func ID() string { var b [12]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func Default() Document {
	d := Document{Schema: Schema, Preferences: Preferences{Days: 31, Logs: 500, History: true, Scope: "all", Space: 8}, Stars: map[string]bool{}, Choices: map[string]string{}}
	policy.Normalize(&d.Policy)
	return d
}
func (d Document) Clone() Document {
	d.Policy.LAN = d.Policy.LAN.Clone()
	d.Policy.Domains = slices.Clone(d.Policy.Domains)
	d.Policy.Networks = slices.Clone(d.Policy.Networks)
	d.Policy.Local = slices.Clone(d.Policy.Local)
	d.Policy.Exceptions = slices.Clone(d.Policy.Exceptions)
	d.Policy.Learned = slices.Clone(d.Policy.Learned)
	d.Profiles = slices.Clone(d.Profiles)
	d.Feeds = slices.Clone(d.Feeds)
	d.Choices = maps.Clone(d.Choices)
	d.Stars = maps.Clone(d.Stars)
	return d
}
func (d Document) Profile(id string) int {
	return slices.IndexFunc(d.Profiles, func(p vpn.Profile) bool { return p.ID == id })
}
func (d Document) Feed(id string) int {
	return slices.IndexFunc(d.Feeds, func(f catalog.Feed) bool { return f.ID == id })
}
func (d Document) Marshal() ([]byte, error) {
	sealed := sealedDocument{d, make(map[string]source)}
	size := 0
	for _, f := range d.Feeds {
		safe, err := f.SealedSource()
		if err != nil {
			return nil, Invalid
		}
		size += len(safe)
		if size > 24<<20 {
			return nil, Invalid
		}
		sealed.Sources[f.ID] = source{f.URL, safe}
	}
	return json.Marshal(sealed)
}
func Decode(raw []byte) (Document, error) {
	var wrapper sealedDocument
	if len(raw) > maxFile || json.Unmarshal(raw, &wrapper) != nil {
		return Document{}, Invalid
	}
	d := wrapper.Document
	if d.Policy.LAN == nil {
		d.Policy.LAN = policy.DefaultLAN()
	}
	if d.Schema == 1 {
		d.Schema = Schema
		if d.Preferences.Days == 0 {
			d.Preferences = Default().Preferences
		}
		policy.Normalize(&d.Policy)
	}
	if d.Preferences.Scope == "" {
		d.Preferences.Scope = "all"
	}
	if d.Preferences.Space == 0 {
		d.Preferences.Space = 8
	}
	if d.Schema != Schema {
		return Document{}, Invalid
	}
	if d.Stars == nil {
		d.Stars = map[string]bool{}
	}
	if d.Choices == nil {
		d.Choices = map[string]string{}
	}
	for i := range d.Feeds {
		f := &d.Feeds[i]
		s, ok := wrapper.Sources[f.ID]
		if !ok {
			return Document{}, Invalid
		}
		f.URL = s.URL
		f.Text = s.Text
		if err := f.Validate(); err != nil {
			return Document{}, Invalid
		}
	}
	if _, _, _, e := d.Compile(nil); e != nil {
		return Document{}, e
	}
	return d, nil
}

func (d Document) Validate() error {
	p := d.Preferences
	if !slices.Contains([]int{0, 80, 90, 100, 110, 125, 150}, p.Zoom) {
		return Invalid
	}
	if p.HideDock && p.HideMenu || !slices.Contains([]string{"", "system", "light", "dark"}, p.Appearance) || !slices.Contains([]string{"", "first-hop", "url-test"}, p.ProbeMode) {
		return Invalid
	}
	if !slices.Contains([]string{"", "all", "exits", "summary"}, p.Scope) || p.Space < 0 || p.Space > 32 || d.Schema != Schema || len(d.Feeds) > 64 || len(d.Profiles) > 64 || p.Days < 1 || p.Days > 366 || p.Logs < 0 || p.Logs > 5000 || p.Port != 0 && p.Port < 1024 || p.Port > 65535 {
		return Invalid
	}
	seen := map[string]bool{}
	claim := func(id string) bool {
		if !idPattern.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
		return true
	}
	if d.Current != "" && d.Profile(d.Current) < 0 {
		return Invalid
	}
	for _, profile := range d.Profiles {
		if !claim(profile.ID) || vpn.ValidateProfile(profile) != nil {
			return Invalid
		}
	}
	total := 0
	for _, f := range d.Feeds {
		if !claim(f.ID) || len(f.Parsed.Nodes) == 0 || !f.ValidMetadata() {
			return Invalid
		}
		total += len(f.Text)
	}
	if total > 24<<20 {
		return Invalid
	}
	for _, r := range d.Policy.Local {
		if !claim(r.ID) {
			return Invalid
		}
	}
	if len(d.Policy.Exceptions) > policy.MaxExceptions {
		return Invalid
	}
	for _, x := range d.Policy.Exceptions {
		if !claim(x.ID) || d.Feed(x.Feed) < 0 || x.Category() == "" || len(x.PriorValue) > 512 || len(x.Value) > 253 {
			return Invalid
		}
	}
	return nil
}
func (d Document) Compile(health map[string]catalog.Health) (*policy.Table, catalog.Index, map[string]bool, error) {
	idx := catalog.Index{Nodes: map[string]catalog.Node{}, Groups: map[string]catalog.Group{}, Choices: maps.Clone(d.Choices), Health: maps.Clone(health)}
	remote := make(map[string]bool)
	if err := d.Validate(); err != nil {
		return nil, idx, nil, err
	}
	var sub []policy.Rule
	for _, f := range d.Feeds {
		if !f.Enabled {
			continue
		}
		remote[f.ID] = f.Remote
		for _, n := range f.Parsed.Nodes {
			// Project onto a value copy. Probes, UDP and stream forwarding all
			// share this index. The sealed provider data stays unchanged.
			if f.StrictTLS {
				n.Insecure = false
			}
			idx.Nodes[n.ID] = n
		}
		for _, group := range f.Parsed.Groups {
			idx.Groups[group.ID] = group
		}
		sub = append(sub, f.Parsed.Rules...)
	}
	config := d.Policy
	// A group may have been changed to REJECT since the review. Never use
	// an exception to override an explicit block or a missing exit.
	if len(config.Exceptions) > 0 {
		unavailable := map[string]bool{}
		config.Exceptions = slices.DeleteFunc(slices.Clone(config.Exceptions), func(x policy.Exception) bool {
			for _, target := range []string{x.PriorTarget, x.Target} {
				if _, ok := unavailable[target]; !ok {
					path := idx.Candidates(target)
					unavailable[target] = len(path) == 0 || slices.Contains(path, policy.Block)
				}
				if unavailable[target] {
					return true
				}
			}
			return false
		})
	}
	t, e := policy.Compile(config, sub)
	return t, idx, remote, e
}

// Export is deliberately unprivileged: portable routing and profile metadata,
// no remembered identity, private CA, learned network ranges, URLs, keys or node data.
func (d Document) Export() ([]byte, error) {
	out := d.Clone()
	out.Policy.Learned = nil
	out.Policy.Exceptions = nil
	out.Stars = nil
	out.Choices = nil
	for i := range out.Profiles {
		p := &out.Profiles[i]
		p.Username = ""
		p.CA = ""
		p.Automatic = false
	}
	for i := range out.Feeds {
		f := out.Feeds[i]
		out.Feeds[i] = catalog.Feed{ID: f.ID, Name: f.Name}
	}
	return json.MarshalIndent(out, "", "  ")
}
func (d Document) Restore(raw []byte) (Document, error) {
	if len(raw) > 4<<20 {
		return Document{}, Invalid
	}
	var imported Document
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if !json.Valid(raw) || dec.Decode(&imported) != nil || imported.Schema != Schema {
		return Document{}, Invalid
	}
	// Routing files cannot name a keychain entry or install a trust anchor.
	if imported.Policy.LAN == nil {
		imported.Policy.LAN = policy.DefaultLAN()
	}
	imported.resetIdentities()
	for i := range imported.Profiles {
		p := &imported.Profiles[i]
		p.Username = ""
		p.CA = ""
	}
	imported.Feeds = slices.Clone(d.Feeds)
	imported.Policy.Exceptions = slices.Clone(d.Policy.Exceptions)
	imported.Stars = maps.Clone(d.Stars)
	imported.Choices = maps.Clone(d.Choices)
	imported.Policy.Learned = nil
	imported.protectLocal(d)
	if _, _, _, err := imported.Compile(nil); err != nil {
		return Document{}, err
	}
	return imported, nil
}
func (d *Document) Learn(resources []vpn.Resource) bool {
	known := make(map[vpn.Resource]bool, len(d.Policy.Learned))
	for _, r := range d.Policy.Learned {
		known[r] = true
	}
	changed := false
	for _, r := range resources {
		if !known[r] {
			d.Policy.Learned = append(d.Policy.Learned, r)
			changed = true
			known[r] = true
		}
	}
	return changed
}
func (d *Document) SetInterval(id string, hours int) error {
	i := d.Feed(id)
	if i < 0 || hours < 0 || hours > 720 {
		return Invalid
	}
	f := &d.Feeds[i]
	f.Interval = hours
	f.Next = 0
	if hours > 0 && f.Enabled && f.Remote {
		f.Next = time.Now().Add(time.Duration(hours) * time.Hour).Unix()
	}
	return nil
}
