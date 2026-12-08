package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/events"
	"github.com/Chiloute/vpn-tui/daemon/internal/netinfo"
	"github.com/Chiloute/vpn-tui/daemon/internal/nft"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/daemon/internal/rpc"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
	"github.com/vishvananda/netlink"
)

func testOpts(t *testing.T) opts {
	d := t.TempDir()
	return opts{stateDir: d, runDir: filepath.Join(d, "run"), cacheDir: filepath.Join(d, "cache"),
		marker: filepath.Join(d, "armed.json"), maxAttempts: 1}
}

func TestRestoreLockNoMarker(t *testing.T) {
	if err := restoreLockCmd(testOpts(t)); err != nil {
		t.Fatal(err)
	}
}

func TestPanicOffNetns(t *testing.T) {
	la := netlink.NewLinkAttrs()
	la.Name = "vpntui0"
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: la}); err != nil {
		t.Skipf("no CAP_NET_ADMIN/wireguard: %v", err)
	}
	t.Cleanup(func() { nft.DeleteTable() })
	o := testOpts(t)
	os.MkdirAll(o.runDir, 0o700)
	spec := state.Spec{Profile: &profile.Profile{ID: "x", Killswitch: profile.Killswitch{Enabled: true}}}
	if err := nft.New().Lock(spec); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(o.marker, []byte("{}"), 0o600)
	// pid of a live process that is not openvpn: must be left alone
	os.WriteFile(filepath.Join(o.runDir, "state.json"), []byte(`{"state":"armed","pid":`+strconv.Itoa(os.Getpid())+`}`), 0o600)

	var out bytes.Buffer
	if err := panicOffCmd(o, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if ok, _ := nft.TableExists(); ok || netinfo.Exists("vpntui0") {
		t.Fatal("table or interface still present")
	}
	for _, f := range []string{o.marker, filepath.Join(o.runDir, "state.json")} {
		if _, err := os.Stat(f); err == nil {
			t.Fatalf("%s still present", f)
		}
	}
	if b, _ := os.ReadFile(o.journal()); !strings.Contains(string(b), `"panic_off"`) {
		t.Fatalf("journal: %s", b)
	}
	if !strings.Contains(out.String(), "skip") {
		t.Fatalf("non-openvpn pid not ignored:\n%s", out.String())
	}
	if err := panicOffCmd(o, &out); err != nil { // idempotent
		t.Fatal(err)
	}
}

type fakeFW struct{ calls []string }

func (f *fakeFW) Lock(state.Spec) error        { f.calls = append(f.calls, "Lock"); return nil }
func (f *fakeFW) Arm(state.Spec) error         { f.calls = append(f.calls, "Arm"); return nil }
func (f *fakeFW) Disarm() error                { f.calls = append(f.calls, "Disarm"); return nil }
func (f *fakeFW) LockResolve(state.Spec) error { f.calls = append(f.calls, "LockResolve"); return nil }

type fakeTun struct{ dead chan struct{} }

func (f fakeTun) Down() error             { f.calls(); return nil }
func (f fakeTun) Dead() <-chan struct{}   { return f.dead }
func (f fakeTun) Stats() (uint64, uint64) { return 0, 0 }
func (f fakeTun) calls()                  { downs.Add(1) }

var downs atomic.Int32

type fakeDrv struct{}

func (fakeDrv) Endpoints(context.Context, *profile.Profile) ([]state.Endpoint, error) {
	return []state.Endpoint{{IP: netip.MustParseAddr("192.0.2.1"), Port: 51820, Proto: "udp"}}, nil
}
func (fakeDrv) Up(context.Context, *profile.Profile, state.Secrets, []state.Endpoint) (state.Tunnel, state.Info, error) {
	return fakeTun{make(chan struct{})}, state.Info{Iface: "vpntui0"}, nil
}

// Stopping the daemon (SIGTERM path) must leave everything armed: no Disarm, no tunnel Down.
func TestExitNeverDisarms(t *testing.T) {
	fw := &fakeFW{}
	m := &state.Manager{Drivers: map[string]state.Driver{"wireguard": fakeDrv{}}, FW: fw}
	p := &profile.Profile{ID: "x", Type: "wireguard", Killswitch: profile.Killswitch{Enabled: true}}
	if err := m.Up(context.Background(), p, state.Secrets{}); err != nil {
		t.Fatal(err)
	}
	srv, _ := rpc.New()
	srv.Mgr = m
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, srv, ln) }()
	cancel() // SIGTERM
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve does not return")
	}
	if slices.Contains(fw.calls, "Disarm") || downs.Load() != 0 || m.Status().State != state.Armed {
		t.Fatalf("calls=%v downs=%d state=%s", fw.calls, downs.Load(), m.Status().State)
	}
}

func TestVerifyJournalCmd(t *testing.T) {
	o := testOpts(t)
	os.MkdirAll(o.cacheDir, 0o750)
	b := events.NewBus(o.journal())
	b.Publish(events.Event{Kind: "up"})
	b.Publish(events.Event{Kind: "down"})
	var out bytes.Buffer
	if err := verifyJournalCmd(o, &out); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(o.journal())
	os.WriteFile(o.journal(), bytes.Replace(data, []byte(`"up"`), []byte(`"xx"`), 1), 0o640)
	if err := verifyJournalCmd(o, &out); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("got %v", err)
	}
}

func TestEgressFetch(t *testing.T) {
	var bound []string
	bind := func(iface string) func(string, string, syscall.RawConn) error {
		bound = append(bound, iface)
		return nil
	}
	body, code := "203.0.113.7\n", 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		io.WriteString(w, body)
	}))
	defer srv.Close()
	f := egressFetch(srv.URL, bind)
	if ip, err := f(context.Background(), "vpntui0"); err != nil || ip != "203.0.113.7" || !slices.Equal(bound, []string{"vpntui0"}) {
		t.Fatalf("%q %v %v", ip, err, bound)
	}
	for name, c := range map[string]struct {
		body string
		code int
	}{"not an ip": {"hello", 200}, "too long": {strings.Repeat("1", 65), 200}, "status": {"203.0.113.7", 500}} {
		body, code = c.body, c.code
		if ip, err := f(context.Background(), "vpntui0"); err == nil {
			t.Errorf("%s: accepted %q", name, ip)
		}
	}
}

func TestValidateEgressURL(t *testing.T) {
	for _, u := range []string{"", "https://1.1.1.1/ip", "https://[2606:4700::1]/", "http://203.0.113.7:8080/"} {
		if err := validateEgressURL(u); err != nil {
			t.Errorf("%q rejected: %v", u, err)
		}
	}
	for _, u := range []string{"https://ifconfig.me/ip", "http://localhost/", "ftp://1.1.1.1/", "https://[::1"} {
		if err := validateEgressURL(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestPurgeEvidence(t *testing.T) {
	o := testOpts(t)
	store := &profile.Store{Root: o.stateDir}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(o.stateDir, "evidence")
	purgeEvidence(store, root, time.Now()) // no profile, no root: nothing happens
	if _, err := store.Import(profile.TypeOpenVPN, "corp", "corp", "client\ndev tun\nremote 192.0.2.1 1194\n"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "corp", "20200101T000000Z")
	os.MkdirAll(dir, 0o750)
	old := time.Now().AddDate(0, 0, -40) // default retention: pcap 30 days, flows 365
	for _, n := range []string{"scope-1.pcap.age", "flows-1.jsonl.age"} {
		p := filepath.Join(dir, n)
		os.WriteFile(p, []byte("x"), 0o640)
		os.Chtimes(p, old, old)
	}
	purgeEvidence(store, root, time.Now())
	if _, err := os.Stat(filepath.Join(dir, "scope-1.pcap.age")); err == nil {
		t.Error("old pcap kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "flows-1.jsonl.age")); err != nil {
		t.Errorf("flows within retention removed: %v", err)
	}
	// a profile deleted from the store falls back to the default retention
	gone := filepath.Join(root, "deleted", "20200101T000000Z")
	os.MkdirAll(gone, 0o750)
	p := filepath.Join(gone, "scope-1.pcap.age")
	os.WriteFile(p, []byte("x"), 0o640)
	os.Chtimes(p, old, old)
	purgeEvidence(store, root, time.Now())
	if _, err := os.Stat(p); err == nil {
		t.Error("evidence of a deleted profile kept")
	}
}
