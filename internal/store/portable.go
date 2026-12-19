package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"lanvia/internal/catalog"
	"lanvia/internal/policy"
)

var BackupPassword = errors.New("backup_password")
var BackupInvalid = errors.New("backup_invalid")

// Version 1 fixes all work factors. An untrusted file cannot increase the
// Argon2 memory cost. The random salt and format identifier are authenticated.
const header = "LANVIA-BACKUP-1."
const FeedHeader = "LANVIA-SUBSCRIPTION-1."
const saltLength = 16
const maxEncoded = 56 << 20

func backupKey(password, salt []byte) (cipher.AEAD, error) {
	if len(password) > 1024 || !utf8.Valid(password) || utf8.RuneCount(password) < 12 || len(strings.TrimSpace(string(password))) == 0 {
		return nil, BackupPassword
	}
	key := argon2.IDKey(password, salt, 3, 64*1024, 4, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, BackupInvalid
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Backup is separate from default Export. It can include subscription links,
// supported node secrets and VPN profile metadata, never Keychain entries,
// transient credentials, login challenges, sessions, logs or traffic history.
func (d Document) Backup(password []byte) (string, error) { return d.encrypt(password, header) }

// A separate authenticated file type imports as a new, disabled source. It
// cannot replace profiles, preferences, routing rules or an existing feed.
func (d Document) BackupFeed(id string, password []byte) (string, error) {
	i := d.Feed(id)
	if i < 0 {
		clear(password)
		return "", Invalid
	}
	f := d.Feeds[i]
	f.Enabled = false
	f.Next = 0
	f.Interval = 0
	f.History = nil
	out := Default()
	out.Feeds = []catalog.Feed{f}
	return out.encrypt(password, FeedHeader)
}

func (d Document) encrypt(password []byte, header string) (string, error) {
	defer clear(password)
	d = d.Clone()
	for i := range d.Feeds {
		d.Feeds[i].ViaSystem = false
	}
	raw, err := d.Marshal()
	if err != nil {
		return "", Invalid
	}
	defer clear(raw)
	if len(raw) > maxFile {
		return "", Invalid
	}
	salt := make([]byte, saltLength)
	rand.Read(salt)
	aead, err := backupKey(password, salt)
	if err != nil {
		return "", err
	}
	aad := append([]byte(header), salt...)
	out := aead.Seal(nil, nil, raw, aad)
	return header + base64.RawStdEncoding.EncodeToString(append(salt, out...)), nil
}

func (d Document) RestoreBackup(encoded string, password []byte) (Document, error) {
	defer clear(password)
	label := header
	if strings.HasPrefix(strings.TrimSpace(encoded), FeedHeader) {
		label = FeedHeader
	}
	text, ok := strings.CutPrefix(strings.TrimSpace(encoded), label)
	if !ok || len(text) > maxEncoded || len(text) < 60 {
		return Document{}, BackupInvalid
	}
	blob, err := base64.RawStdEncoding.Strict().DecodeString(text)
	if err != nil || len(blob) < saltLength+28 || len(blob) > maxFile+saltLength+28 {
		return Document{}, BackupInvalid
	}
	salt := blob[:saltLength]
	aead, err := backupKey(password, salt)
	if err != nil {
		return Document{}, err
	}
	raw, err := aead.Open(nil, nil, blob[saltLength:], append([]byte(label), salt...))
	if err != nil {
		return Document{}, BackupInvalid
	}
	defer clear(raw)
	next, err := Decode(raw)
	if err != nil {
		return Document{}, BackupInvalid
	}
	if label == FeedHeader {
		if len(next.Feeds) != 1 {
			return Document{}, BackupInvalid
		}
		old := next.Feeds[0]
		f := catalog.Feed{ID: ID(), Name: old.Name, URL: old.URL, Text: old.Text, Usage: old.Usage, Updated: old.Updated,
			Skipped: old.Skipped, Issues: old.Issues, StrictTLS: old.StrictTLS}
		if err := f.Validate(); err != nil {
			return Document{}, BackupInvalid
		}
		merged := d.Clone()
		merged.Feeds = append(merged.Feeds, f)
		if _, _, _, err := merged.Compile(nil); err != nil {
			return Document{}, BackupInvalid
		}
		return merged, nil
	}
	next.resetIdentities()
	next.protectLocal(d)
	for i := range next.Feeds {
		f := &next.Feeds[i]
		f.Interval = 0
		f.ViaSystem = false
		f.Next = 0
	}
	if _, _, _, err = next.Compile(nil); err != nil {
		return Document{}, BackupInvalid
	}
	return next, nil
}

// Portable configuration must not inherit authentication or system privileges.
func (d *Document) resetIdentities() {
	original := d.Current
	seen := make(map[string]bool)
	for i := range d.Profiles {
		p := &d.Profiles[i]
		if p.ID == "" || seen[p.ID] {
			// Preserve invalid duplicates for Validate to reject.
			p.ID = ""
			continue
		}
		seen[p.ID] = true
		id := ID()
		if original == p.ID {
			d.Current = id
		}
		p.ID = id
		p.Automatic = false
	}
}

// Keep both locally protected and imported company resources. Only the
// explicit company editor is allowed to narrow the local protected range.
func (d *Document) protectLocal(local Document) {
	merge := func(a, b []string) []string {
		set := make(map[string]bool, len(a)+len(b))
		out := make([]string, 0, len(a)+len(b))
		for _, list := range [][]string{a, b} {
			for _, s := range list {
				if !set[s] {
					out = append(out, s)
					set[s] = true
				}
			}
		}
		return out
	}
	d.Preferences = local.Preferences
	d.Policy.Scene = policy.Personal
	d.Policy.Domains = merge(local.Policy.Domains, d.Policy.Domains)
	d.Policy.Networks = merge(local.Policy.Networks, d.Policy.Networks)
	d.Learn(local.Policy.Learned)
}
