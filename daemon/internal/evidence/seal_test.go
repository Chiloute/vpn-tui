package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
)

func TestParseRecipients(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	sshKey := string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(sp)))
	if r, err := ParseRecipients([]string{id.Recipient().String(), sshKey}); err != nil || len(r) != 2 {
		t.Fatalf("valid: %v %v", r, err)
	}
	for _, bad := range []string{"", "age1zzz", "ssh-dss AAAA", "ssh-ed25519 notbase64", "hello"} {
		if _, err := ParseRecipients([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParseRecipients(nil); err == nil {
		t.Error("empty list accepted")
	}
}

func TestSealRoundTrip(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	dir := t.TempDir()
	p := filepath.Join(dir, "scope-1.pcap")
	data := bytes.Repeat([]byte("packet"), 100000)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Seal(p, "scope", []age.Recipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("plaintext still there")
	}
	enc, err := os.ReadFile(p + ".age")
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(enc), id)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	if !bytes.Equal(got, data) {
		t.Fatal("content differs")
	}
	hp, hs := sha256.Sum256(data), sha256.Sum256(enc)
	if s.SHA256Plain != hex.EncodeToString(hp[:]) || s.SHA256Sealed != hex.EncodeToString(hs[:]) ||
		s.Bytes != int64(len(enc)) || s.File != "scope-1.pcap.age" || s.Kind != "scope" || s.ClosedAt.IsZero() {
		t.Fatalf("bad Sealed: %+v", s)
	}
	if fi, _ := os.Stat(p + ".age"); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestSealFailureKeepsPlain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	id, _ := age.GenerateX25519Identity()
	dir := t.TempDir()
	p := filepath.Join(dir, "scope-1.pcap")
	os.WriteFile(p, []byte("x"), 0o600)
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if _, err := Seal(p, "scope", []age.Recipient{id.Recipient()}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("plaintext lost")
	}
	if _, err := os.Stat(p + ".age"); !os.IsNotExist(err) {
		t.Fatal(".age left behind")
	}
}

func TestSealExistingDestKept(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	dir := t.TempDir()
	p := filepath.Join(dir, "a.pcap")
	os.WriteFile(p, []byte("x"), 0o600)
	os.WriteFile(p+".age", []byte("old"), 0o640)
	if _, err := Seal(p, "scope", []age.Recipient{id.Recipient()}); err == nil {
		t.Fatal("expected error")
	}
	if b, _ := os.ReadFile(p + ".age"); string(b) != "old" {
		t.Fatal("existing .age clobbered")
	}
}

func TestPurge(t *testing.T) {
	root := t.TempDir()
	d := filepath.Join(root, "prof", "s1")
	os.MkdirAll(d, 0o700)
	now := time.Now()
	mk := func(name string, age time.Duration) {
		p := filepath.Join(d, name)
		os.WriteFile(p, []byte("x"), 0o640)
		mt := now.Add(-age)
		os.Chtimes(p, mt, mt)
	}
	day := 24 * time.Hour
	mk("scope-old.pcap.age", 40*day)
	mk("blocked-old.pcap.age", 40*day)
	mk("scope-new.pcap.age", 10*day)
	mk("flows-mid.jsonl.age", 100*day) // kept: flow retention is 365
	mk("flows-old.jsonl.age", 400*day)
	mk("other.age", 900*day) // unknown kind: kept
	outside := filepath.Join(t.TempDir(), "scope-ext.pcap.age")
	os.WriteFile(outside, []byte("x"), 0o640)
	os.Chtimes(outside, now.Add(-900*day), now.Add(-900*day))
	os.Symlink(outside, filepath.Join(d, "scope-link.pcap.age"))

	removed, err := Purge(root, now, 30, 365)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 3 {
		t.Fatalf("removed %v", removed)
	}
	for _, n := range []string{"scope-new.pcap.age", "flows-mid.jsonl.age", "other.age", "scope-link.pcap.age"} {
		if _, err := os.Lstat(filepath.Join(d, n)); err != nil {
			t.Errorf("%s removed", n)
		}
	}
	if _, err := os.Stat(outside); err != nil {
		t.Error("symlink target removed")
	}
	es, err := ReadManifest(d)
	if err != nil || len(es) != 3 || es[0].Event != "purged" || es[0].PurgedAt.IsZero() {
		t.Fatalf("manifest %+v %v", es, err)
	}
}
