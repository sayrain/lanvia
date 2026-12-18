package store

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"lanvia/internal/observe"
)

var (
	Locked  = errors.New("vault_locked")
	Missing = errors.New("no_backup")
	Review  = errors.New("review_recovery")
)

const maxFile = 40 << 20
const current = "settings.lv"
const backup = "previous.lv"
const history = "traffic.lv"

type Vault struct {
	mu   sync.Mutex
	dir  string
	aead cipher.AEAD
}

func private(st os.FileInfo, dir bool) bool {
	info, ok := st.Sys().(*syscall.Stat_t)
	if !ok || st.Mode().Perm()&0077 != 0 || info.Uid != uint32(os.Geteuid()) {
		return false
	}
	if dir {
		return st.IsDir()
	}
	return st.Mode().IsRegular() && info.Nlink == 1
}
func Open(dir string, key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, Locked
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, Locked
	}
	st, err := os.Lstat(dir)
	if err != nil || !private(st, true) {
		return nil, Locked
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, Locked
	}
	aead, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return nil, Locked
	}
	return &Vault{dir: dir, aead: aead}, nil
}
func (v *Vault) read(name string) ([]byte, error) {
	path := filepath.Join(v.dir, name)
	st, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return nil, Missing
	}
	if e != nil || !private(st, false) || st.Size() > maxFile+1024 {
		return nil, Locked
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, Locked
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !private(actual, false) || !os.SameFile(st, actual) {
		return nil, Locked
	}
	buf, e := io.ReadAll(io.LimitReader(f, maxFile+1024))
	if e != nil || len(buf) < v.aead.Overhead() {
		return nil, Locked
	}
	aad := "Lanvia config v1"
	if name == history {
		aad = "Lanvia traffic v1"
	}
	raw, e := v.aead.Open(nil, nil, buf, []byte(aad))
	if e != nil {
		return nil, Locked
	}
	return raw, nil
}
func (v *Vault) write(name string, data []byte) error {
	if len(data) > maxFile {
		return Invalid
	}
	tmp, e := os.CreateTemp(v.dir, ".pending-*")
	if e != nil {
		return Locked
	}
	defer os.Remove(tmp.Name())
	aad := "Lanvia config v1"
	if name == history {
		aad = "Lanvia traffic v1"
	}
	buf := v.aead.Seal(nil, nil, data, []byte(aad))
	_, e = tmp.Write(buf)
	if errors.Join(e, tmp.Sync(), tmp.Close()) != nil {
		return Locked
	}
	if os.Rename(tmp.Name(), filepath.Join(v.dir, name)) != nil {
		return Locked
	}
	return nil
}
func (v *Vault) load(name string) (Document, error) {
	data, e := v.read(name)
	if e != nil {
		return Document{}, e
	}
	defer clear(data)
	return Decode(data)
}
func (v *Vault) Load() (Document, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	d, err := v.load(current)
	if err == nil {
		return d, false, nil
	}
	previous, e := v.load(backup)
	if e == nil {
		return previous, true, nil
	}
	if err == Missing && e == Missing {
		return Default(), false, nil
	}
	return Document{}, false, Locked
}
func (v *Vault) Previous() (Document, error) { v.mu.Lock(); defer v.mu.Unlock(); return v.load(backup) }
func (v *Vault) Save(d Document) error       { return v.save(d, false) }

// SaveZoom commits the live document without consuming the previous network
// configuration. The same owner holds the settings lock for its lifetime.
func (v *Vault) SaveZoom(d Document) error { return v.save(d, true) }
func (v *Vault) save(d Document, keepPrevious bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := d.Validate(); err != nil {
		return err
	}
	bytes, err := d.Marshal()
	if err != nil {
		return Invalid
	}
	defer clear(bytes)
	if len(bytes) > maxFile {
		return Invalid
	}
	if prior, e := v.read(current); e == nil {
		defer clear(prior)
		if keepPrevious {
			return v.write(current, bytes)
		}
		if previous, err := Decode(prior); err == nil {
			// Rolling back to an older file must not silently unprotect the
			// resources that were learned immediately before the last save.
			sealed := prior
			if previous.Learn(d.Policy.Learned) {
				if _, _, _, err = previous.Compile(nil); err != nil {
					return Locked
				}
				sealed, err = previous.Marshal()
				if err != nil {
					return Locked
				}
				defer clear(sealed)
			}
			if v.write(backup, sealed) != nil {
				return Locked
			}
		}
	} else if e != Missing {
		if keepPrevious {
			return Locked
		}
		if _, e := v.load(backup); e != nil {
			return Locked
		}
	}
	return v.write(current, bytes)
}
func (v *Vault) SaveHistory(archive observe.Archive) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	bytes, e := json.Marshal(archive)
	if e != nil {
		return Invalid
	}
	defer clear(bytes)
	return v.write(history, bytes)
}
func (v *Vault) History() observe.Archive {
	v.mu.Lock()
	defer v.mu.Unlock()
	var a observe.Archive
	if raw, e := v.read(history); e == nil {
		defer clear(raw)
		if json.Unmarshal(raw, &a) != nil {
			return observe.Archive{}
		}
	}
	return a
}
func (v *Vault) ClearHistory() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	path := filepath.Join(v.dir, history)
	st, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || !private(st, false) {
		return Locked
	}
	e = os.Remove(path)
	if os.IsNotExist(e) {
		return nil
	}
	return e
}

func (v *Vault) HistorySize() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	st, err := os.Lstat(filepath.Join(v.dir, history))
	if err != nil || !private(st, false) {
		return 0
	}
	return int(st.Size())
}
