package evidence

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
)

type recEnv struct {
	cfg    RecorderConfig
	id     *age.X25519Identity
	raw    string // where the fake tcpdump writes: set once the session exists
	mu     sync.Mutex
	events []string
	errs   []string
	lines  func(Line)
}

func newRecEnv(t *testing.T) *recEnv {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	e := &recEnv{id: id}
	root := t.TempDir()
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	// The session dir name comes from Now, so the fake tcpdump knows where .raw is.
	e.raw = filepath.Join(root, "p1", now.Format(sessionTimeFormat), ".raw")
	bin := fake(t, `[ "$1" = --version ] && { echo "tcpdump version 9.9" >&2; exit 0; }
case "$*" in *nflog*) exec sleep 60;; esac
echo one > `+e.raw+`/scope-20261208T100000.pcap
echo two > `+e.raw+`/scope-20261208T100100.pcap
exec sleep 60`)
	e.cfg = RecorderConfig{Root: root, Profile: "p1", Iface: "tun0", Scope: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		Settings:   Settings{Recipients: []string{id.Recipient().String()}, RotateMinutes: 15, RotateMB: 100, MaxMB: 10},
		TcpdumpBin: bin, Now: func() time.Time { return now },
		OnEvent:     func(k, d string) { e.mu.Lock(); e.events = append(e.events, k+" "+d); e.mu.Unlock() },
		OnError:     func(m string) { e.mu.Lock(); e.errs = append(e.errs, m); e.mu.Unlock() },
		startFlows:  func(_ context.Context, o FlowOpts) (func(), error) { e.lines = o.Writer; return func() {}, nil },
		blockedFn:   func(ctx context.Context, _ BlockedOpts) { <-ctx.Done() },
		rotateEvery: time.Hour,
	}
	return e
}

func (e *recEnv) errList() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.errs...)
}
func (e *recEnv) evCount() int { e.mu.Lock(); defer e.mu.Unlock(); return len(e.events) }

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timeout: " + what)
}

func decrypt(t *testing.T, id age.Identity, p string) string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := age.Decrypt(f, id)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	return string(b)
}

func TestRecorderCycle(t *testing.T) {
	e := newRecEnv(t)
	// the session dir must exist before tcpdump writes: Start creates it before launching tcpdump
	rec, err := Start(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	st := rec.Status()
	if !st.Recording || !strings.HasSuffix(st.Dir, "20261208T100000Z") {
		t.Fatalf("status %+v", st)
	}
	e.lines(Line{Event: "note", Msg: "hello"})
	rec.rotateFlows()
	waitFor(t, "3 seals", func() bool { return e.evCount() >= 2 })
	rec.Stop()
	rec.Stop() // idempotent
	if rec.Status().Recording {
		t.Fatal("still recording")
	}
	ents, err := ReadManifest(st.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var sealed, stopped int
	for _, en := range ents {
		switch en.Event {
		case "sealed":
			sealed++
			if en.TcpdumpVersion != "tcpdump version 9.9" || en.Profile != "p1" || en.Start.IsZero() {
				t.Errorf("meta %+v", en.Meta)
			}
			if en.Kind == "scope" && (en.Iface != "tun0" || !strings.Contains(en.Filter, "10.0.0.0/24") || en.Snaplen != 256) {
				t.Errorf("scope meta %+v", en.Meta)
			}
		case "stopped":
			stopped++
		}
	}
	if sealed != 3 || stopped != 1 || ents[len(ents)-1].Event != "stopped" {
		t.Fatalf("manifest sealed=%d stopped=%d: %+v", sealed, stopped, ents)
	}
	got := map[string]string{}
	for _, en := range ents {
		if en.Event == "sealed" {
			got[en.File] = decrypt(t, e.id, filepath.Join(st.Dir, en.File))
			fi, _ := os.Stat(filepath.Join(st.Dir, en.File))
			if fi.Mode().Perm() != 0o640 {
				t.Errorf("%s mode %v", en.File, fi.Mode())
			}
		}
	}
	if got["scope-20261208T100000.pcap.age"] != "one\n" || got["scope-20261208T100100.pcap.age"] != "two\n" {
		t.Fatalf("contents %v", got)
	}
	flows := 0
	for n, c := range got {
		if strings.HasPrefix(n, "flows-") {
			flows++
			if !bytes.Contains([]byte(c), []byte(`"msg":"hello"`)) {
				t.Errorf("flows %q", c)
			}
		}
	}
	if flows != 1 {
		t.Fatalf("flows files %d", flows)
	}
	if raw, _ := os.ReadDir(filepath.Join(st.Dir, ".raw")); len(raw) != 0 {
		t.Fatalf(".raw not empty: %v", raw)
	}
	for p, want := range map[string]os.FileMode{st.Dir: 0o750, filepath.Join(st.Dir, ".raw"): 0o700} {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode %v want %v", p, fi.Mode().Perm(), want)
		}
	}
	if e.evCount() != 3 || !strings.HasPrefix(e.events[0], "evidence file=") || !strings.Contains(e.events[0], "sha256_sealed=") {
		t.Fatalf("events %v", e.events)
	}
	if len(e.errList()) != 0 {
		t.Fatalf("errors %v", e.errs)
	}
}

type badRecipient struct{}

func (badRecipient) Wrap([]byte) ([]*age.Stanza, error) { return nil, errors.New("boom") }

func TestRecorderSealFailureKeepsPlain(t *testing.T) {
	e := newRecEnv(t)
	e.cfg.recipients = []age.Recipient{badRecipient{}}
	rec, err := Start(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "seal error", func() bool { return len(e.errList()) > 0 })
	rec.Stop()
	raw, _ := os.ReadDir(filepath.Join(rec.Status().Dir, ".raw"))
	if len(raw) != 2 {
		t.Fatalf(".raw: %v", raw)
	}
	if !strings.Contains(strings.Join(e.errList(), "\n"), "unsealed files left") || rec.Status().LastError == "" {
		t.Fatalf("errors %v", e.errList())
	}
	ents, _ := ReadManifest(rec.Status().Dir)
	if len(ents) != 1 || ents[0].Event != "stopped" {
		t.Fatalf("manifest %+v", ents)
	}
}

func TestRecorderQuota(t *testing.T) {
	e := newRecEnv(t)
	prev := filepath.Join(e.cfg.Root, "p1", "old")
	os.MkdirAll(prev, 0o750)
	os.WriteFile(filepath.Join(prev, "x.age"), make([]byte, 100), 0o640)
	e.cfg.maxBytes = 100
	if _, err := Start(context.Background(), e.cfg); err == nil || !strings.Contains(err.Error(), "quota") {
		t.Fatalf("want quota refusal, got %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.cfg.Root, "p1")); len(ents) != 1 {
		t.Fatalf("session left behind: %v", ents)
	}
	e.cfg.maxBytes = 101 // first sealed file crosses it
	rec, err := Start(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "quota error", func() bool { return strings.Contains(strings.Join(e.errList(), "|"), "evidence quota reached") })
	if rec.Status().Recording {
		t.Fatal("still recording after quota")
	}
	rec.Stop()
	if _, err := os.Stat(filepath.Join(prev, "x.age")); err != nil {
		t.Fatal("quota must not delete anything")
	}
}

func TestRecorderStopBounded(t *testing.T) {
	e := newRecEnv(t)
	rec, err := Start(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { rec.Stop(); rec.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("Stop blocked")
	}
}

func TestRecorderNoRecipient(t *testing.T) {
	e := newRecEnv(t)
	e.cfg.Settings.Recipients = nil
	if _, err := Start(context.Background(), e.cfg); err == nil {
		t.Fatal("want error")
	}
}

func TestPurgeAll(t *testing.T) {
	root := t.TempDir()
	d := filepath.Join(root, "p1", "s")
	os.MkdirAll(d, 0o750)
	f := filepath.Join(d, "scope-x.pcap.age")
	os.WriteFile(f, []byte("x"), 0o640)
	old := time.Now().AddDate(0, 0, -40)
	os.Chtimes(f, old, old)
	rm, err := PurgeAll(root, time.Now(), map[string][2]int{"p1": {30, 365}, "absent": {1, 1}})
	if err != nil || len(rm) != 1 {
		t.Fatalf("%v %v", rm, err)
	}
}

func TestRecoverOrphans(t *testing.T) {
	e := newRecEnv(t)
	old := filepath.Join(e.cfg.Root, "p1", "20260101T000000Z")
	os.MkdirAll(filepath.Join(old, ".raw"), 0o700)
	os.WriteFile(filepath.Join(old, ".raw", "scope-20260101T000000.pcap"), []byte("a"), 0o600)
	os.WriteFile(filepath.Join(old, ".raw", "flows-20260101T000000.jsonl"), []byte("b"), 0o600)
	rec, err := Start(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec.Stop()
	ents, err := ReadManifest(old)
	if err != nil || len(ents) != 2 || ents[0].Event != "recovered" || ents[1].Event != "recovered" {
		t.Fatalf("%v %+v", err, ents)
	}
	if raw, _ := os.ReadDir(filepath.Join(old, ".raw")); len(raw) != 0 {
		t.Fatalf("plaintext left: %v", raw)
	}
	if decrypt(t, e.id, filepath.Join(old, "scope-20260101T000000.pcap.age")) != "a" {
		t.Fatal("content")
	}
}

func TestRecoverFailureKeepsPlain(t *testing.T) {
	root := t.TempDir()
	raw := filepath.Join(root, "p1", "s", ".raw")
	os.MkdirAll(raw, 0o700)
	p := filepath.Join(raw, "scope-x.pcap")
	os.WriteFile(p, []byte("a"), 0o600)
	var msgs []string
	got, _ := RecoverOrphans(root, "p1", []age.Recipient{badRecipient{}}, func(m string) { msgs = append(msgs, m) })
	if _, err := os.Stat(p); err != nil || len(got) != 0 || len(msgs) != 1 {
		t.Fatalf("%v %v %v", err, got, msgs)
	}
}

func TestRecorderSameSecondStart(t *testing.T) {
	e := newRecEnv(t)
	e.cfg.TcpdumpBin = fake(t, `[ "$1" = --version ] && exit 0
exec sleep 60`)
	a, err := Start(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Stop()
	b, err := Start(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Stop()
	if b.Status().Dir != a.Status().Dir+"-2" {
		t.Fatalf("%s %s", a.Status().Dir, b.Status().Dir)
	}
}

func TestRecorderStopDeadlineOnStuckCounters(t *testing.T) {
	old := stopDeadline
	stopDeadline = 300 * time.Millisecond
	defer func() { stopDeadline = old }()
	e := newRecEnv(t)
	block := make(chan struct{})
	defer close(block)
	e.cfg.blockedFn = func(context.Context, BlockedOpts) { <-block }
	rec, err := Start(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { rec.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop blocked")
	}
	if !strings.Contains(strings.Join(e.errList(), "|"), "stop timed out") {
		t.Fatalf("%v", e.errList())
	}
}
