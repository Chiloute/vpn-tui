// Package evidence seals closed capture files: hash, age encryption, removal of the plaintext.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
)

const oNofollow = syscall.O_NOFOLLOW

// Sealed describes one encrypted file.
type Sealed struct {
	File         string    `json:"file,omitempty"` // base name of the .age file
	Kind         string    `json:"kind,omitempty"` // scope | blocked | flows
	SHA256Plain  string    `json:"sha256_plain,omitempty"`
	SHA256Sealed string    `json:"sha256_sealed,omitempty"`
	Bytes        int64     `json:"bytes,omitempty"` // size of the sealed file
	ClosedAt     time.Time `json:"closed_at,omitzero"`
}

// ParseRecipients accepts age1…, ssh-ed25519 … and ssh-rsa … public keys.
func ParseRecipients(keys []string) ([]age.Recipient, error) {
	var out []age.Recipient
	for _, k := range keys {
		k = strings.TrimSpace(k)
		var r age.Recipient
		var err error
		switch {
		case strings.HasPrefix(k, "age1"):
			r, err = age.ParseX25519Recipient(k)
		case strings.HasPrefix(k, "ssh-ed25519 "), strings.HasPrefix(k, "ssh-rsa "):
			r, err = agessh.ParseRecipient(k)
		default:
			err = fmt.Errorf("not an age1, ssh-ed25519 or ssh-rsa key")
		}
		if err != nil {
			return nil, fmt.Errorf("recipient %q: %w", k, err)
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no recipient")
	}
	return out, nil
}

// Seal encrypts path to path+".age" and removes the plaintext only after full success.
// The caller records the result with AppendManifest.
func Seal(path, kind string, recipients []age.Recipient) (s Sealed, err error) {
	in, err := os.OpenFile(path, os.O_RDONLY|oNofollow, 0)
	if err != nil {
		return s, err
	}
	defer in.Close()
	dst := path + ".age"
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|oNofollow, 0o640)
	if err != nil {
		return s, err
	}
	defer func() {
		if err != nil {
			out.Close()
			os.Remove(dst)
		}
	}()

	plain, sealed := sha256.New(), sha256.New()
	cw := &countWriter{w: io.MultiWriter(out, sealed)}
	w, err := age.Encrypt(cw, recipients...)
	if err != nil {
		return s, err
	}
	if _, err = io.Copy(w, io.TeeReader(in, plain)); err != nil {
		return s, err
	}
	if err = w.Close(); err != nil {
		return s, err
	}
	if err = out.Sync(); err != nil {
		return s, err
	}
	if err = out.Close(); err != nil {
		return s, err
	}
	if err = syncDir(filepath.Dir(path)); err != nil {
		return s, err
	}
	if err = os.Remove(path); err != nil {
		return s, err
	}
	_ = syncDir(filepath.Dir(path))
	return Sealed{
		File:         filepath.Base(dst),
		Kind:         kind,
		SHA256Plain:  hex.EncodeToString(plain.Sum(nil)),
		SHA256Sealed: hex.EncodeToString(sealed.Sum(nil)),
		Bytes:        cw.n,
		ClosedAt:     time.Now().UTC(),
	}, nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Purge removes sealed files older than their retention (by mtime) under root, never following
// symlinks, and appends a "purged" line to the manifest of each affected directory.
func Purge(root string, now time.Time, pcapDays, flowDays int) (removed []string, err error) {
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(p, ".age") {
			return nil // WalkDir does not follow symlinks; non-regular entries are skipped
		}
		base := filepath.Base(p)
		days := -1
		switch {
		case strings.HasPrefix(base, "scope-"), strings.HasPrefix(base, "blocked-"):
			days = pcapDays
		case strings.HasPrefix(base, "flows-"):
			days = flowDays
		}
		if days < 0 {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if !info.ModTime().Before(now.AddDate(0, 0, -days)) {
			return nil
		}
		if rerr := os.Remove(p); rerr != nil {
			return rerr
		}
		removed = append(removed, p)
		return AppendManifest(filepath.Dir(p), Entry{Event: "purged", Sealed: Sealed{File: base}, PurgedAt: now.UTC()})
	})
	return removed, err
}
