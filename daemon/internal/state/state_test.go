package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/events"
	"github.com/Chiloute/vpn-tui/daemon/internal/netinfo"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
)

const marker = "S3CR3T-MARKER"

type log struct {
	mu sync.Mutex
	c  []string
}

func (l *log) add(s string) { l.mu.Lock(); l.c = append(l.c, s); l.mu.Unlock() }
func (l *log) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.c...)
}

type fakeFW struct {
	l      *log
	failOn string
}

func ips(s Spec) string {
	var o []string
	for _, e := range s.Endpoints {
		o = append(o, e.IP.String())
	}
	return s.Profile.ID + ":" + strings.Join(o, "+")
}
func (f *fakeFW) call(n, a string) error {
	f.l.add(n + "(" + a + ")")
	if f.failOn == n {
		return errors.New("fw " + n)
	}
	return nil
}
func (f *fakeFW) Lock(s Spec) error        { return f.call("Lock", ips(s)) }
func (f *fakeFW) LockResolve(s Spec) error { return f.call("LockResolve", ips(s)) }
func (f *fakeFW) Arm(s Spec) error         { return f.call("Arm", ips(s)+"@"+s.Iface) }
func (f *fakeFW) Disarm() error            { return f.call("Disarm", "") }

type fakeTun struct {
	id   string
	l    *log
	dead chan struct{}
	err  error
}

func (t *fakeTun) Down() error {
	t.l.add(t.id + ".Down")
	if t.err != nil {
		return t.err
	}
	select {
	case <-t.dead:
	default:
		close(t.dead)
	}
	return nil
}
func (t *fakeTun) Dead() <-chan struct{}   { return t.dead }
func (t *fakeTun) Stats() (uint64, uint64) { return 1, 2 }

type fakeDrv struct {
	l       *log
	ip      string
	fail    bool
	learned []netip.Prefix
	last    *fakeTun
	lhost6  netip.Addr
	warn    []string
	secs    []Secrets
}

func (d *fakeDrv) Endpoints(context.Context, *profile.Profile) ([]Endpoint, error) {
	return []Endpoint{{IP: netip.MustParseAddr(d.ip), Port: 1, Proto: "udp"}}, nil
}
func (d *fakeDrv) Up(_ context.Context, p *profile.Profile, s Secrets, _ []Endpoint) (Tunnel, Info, error) {
	if d.fail {
		return nil, Info{}, errors.New("up failed")
	}
	d.secs = append(d.secs, s)
	d.last = &fakeTun{id: p.ID, l: d.l, dead: make(chan struct{})}
	return d.last, Info{Iface: "tun-" + p.ID, LHOST: netip.MustParseAddr("10.0.0.2"), LHOST6: d.lhost6, Warnings: d.warn, Learned: d.learned}, nil
}

func prof(id string, ks bool) *profile.Profile {
	return &profile.Profile{ID: id, Type: "openvpn", Killswitch: profile.Killswitch{Enabled: ks}}
}

type env struct {
	m   *Manager
	l   *log
	fw  *fakeFW
	drv map[string]*fakeDrv
	ch  <-chan events.Event
	dir string
}

func setup(t *testing.T) *env {
	l := &log{}
	dir := t.TempDir()
	e := &env{l: l, fw: &fakeFW{l: l}, dir: dir, drv: map[string]*fakeDrv{}}
	bus := events.NewBus(filepath.Join(dir, "j.jsonl"))
	e.ch, _ = bus.Subscribe()
	d := &fakeDrv{l: l, ip: "1.1.1.1"}
	e.drv["openvpn"] = d
	e.m = &Manager{Drivers: map[string]Driver{"openvpn": d}, FW: e.fw, Bus: bus, StatePath: filepath.Join(dir, "state.json")}
	return e
}

// ipFor makes endpoints differ per profile in switch tests.
type perProfileDrv struct{ *fakeDrv }

func (d perProfileDrv) Endpoints(_ context.Context, p *profile.Profile) ([]Endpoint, error) {
	ip := map[string]string{"a": "1.1.1.1", "b": "2.2.2.2"}[p.ID]
	return []Endpoint{{IP: netip.MustParseAddr(ip), Port: 1, Proto: "udp"}}, nil
}

func kinds(ch <-chan events.Event) []string {
	var k []string
	for len(ch) > 0 {
		e := <-ch
		k = append(k, e.Kind)
	}
	return k
}

func eq(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestUpSimple(t *testing.T) {
	e := setup(t)
	e.drv["openvpn"].learned = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("10.2.0.0/24")}
	sec := Secrets{Password: marker, PrivateKey: marker}
	if err := e.m.Up(context.Background(), prof("a", true), sec); err != nil {
		t.Fatal(err)
	}
	eq(t, e.l.get(), []string{"Lock(a:1.1.1.1)", "Arm(a:1.1.1.1@tun-a)"})
	st := e.m.Status()
	if st.State != Armed || !st.Killswitch || st.Iface != "tun-a" || st.LHOST != "10.0.0.2" || st.Rx != 1 || !e.m.Active() {
		t.Fatalf("%+v", st)
	}
	eq(t, kinds(e.ch), []string{"up", "scope_learned"})
	if err := e.m.Up(context.Background(), prof("a", true), sec); !errors.Is(err, ErrAlreadyActive) {
		t.Fatal(err)
	}
	p, err := Load(e.m.StatePath)
	if err != nil || p.State != Armed || p.Profile != "a" || p.Iface != "tun-a" {
		t.Fatalf("%+v %v", p, err)
	}
	if fi, _ := os.Stat(e.m.StatePath); fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
	for _, f := range []string{e.m.StatePath, filepath.Join(e.dir, "j.jsonl")} {
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), marker) {
			t.Fatalf("secret leaked in %s", f)
		}
	}
	if fmt.Sprintf("%v %+v", sec, sec) != "[redacted] [redacted]" {
		t.Fatal("secrets printable")
	}
}

func TestSwitch(t *testing.T) {
	e := setup(t)
	e.m.Drivers["openvpn"] = perProfileDrv{e.drv["openvpn"]}
	ctx := context.Background()
	if err := e.m.Up(ctx, prof("a", true), Secrets{}); err != nil {
		t.Fatal(err)
	}
	e.l.c = nil
	if err := e.m.Up(ctx, prof("b", true), Secrets{}); err != nil {
		t.Fatal(err)
	}
	eq(t, e.l.get(), []string{"Lock(a:1.1.1.1+2.2.2.2)", "a.Down", "Lock(b:2.2.2.2)", "Arm(b:2.2.2.2@tun-b)"})
	if st := e.m.Status(); st.Profile != "b" || st.State != Armed {
		t.Fatalf("%+v", st)
	}
	time.Sleep(20 * time.Millisecond) // A's watcher must not report a drop
	eq(t, kinds(e.ch), []string{"up", "up"})
}

func TestUpFailure(t *testing.T) {
	e := setup(t)
	e.drv["openvpn"].fail = true
	if err := e.m.Up(context.Background(), prof("a", true), Secrets{}); err == nil {
		t.Fatal("want error")
	}
	eq(t, e.l.get(), []string{"Lock(a:1.1.1.1)"})
	if st := e.m.Status(); st.State != Locked || st.Profile != "a" {
		t.Fatalf("%+v", st)
	}
	eq(t, kinds(e.ch), []string{"error"})

	// without kill switch: Disarm, never locked
	e = setup(t)
	e.drv["openvpn"].fail = true
	_ = e.m.Up(context.Background(), prof("a", false), Secrets{})
	eq(t, e.l.get(), []string{"Disarm()"})
	if e.m.Status().State != Disarmed || e.m.Active() {
		t.Fatal("want disarmed")
	}
}

func TestFirewallErrors(t *testing.T) {
	for _, on := range []string{"Lock", "Arm"} {
		e := setup(t)
		e.fw.failOn = on
		if err := e.m.Up(context.Background(), prof("a", true), Secrets{}); err == nil {
			t.Fatal("want error")
		}
		if e.m.Status().State != Locked {
			t.Fatalf("%s: %+v", on, e.m.Status())
		}
		for _, c := range e.l.get() {
			if c == "Disarm()" {
				t.Fatal("disarmed on error")
			}
		}
	}
}

func TestDrop(t *testing.T) {
	e := setup(t)
	if err := e.m.Up(context.Background(), prof("a", true), Secrets{}); err != nil {
		t.Fatal(err)
	}
	e.l.c = nil
	close(e.drv["openvpn"].last.dead)
	deadline := time.Now().Add(2 * time.Second)
	for e.m.Status().State != Locked && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	eq(t, e.l.get(), []string{"Lock(a:1.1.1.1)", "Lock(a:1.1.1.1)"}) // drop, then exhausted (no attempts configured)
	eq(t, kinds(e.ch), []string{"up", "drop", "lock"})
}

func TestDown(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if err := e.m.Up(ctx, prof("a", true), Secrets{}); err != nil {
		t.Fatal(err)
	}
	e.l.c = nil
	e.drv["openvpn"].last.err = errors.New("boom")
	if err := e.m.Down(); err == nil || e.m.Status().State != Locked {
		t.Fatal("down failure must stay locked")
	}
	e.drv["openvpn"].last.err = nil
	if err := e.m.Down(); err != nil {
		t.Fatal(err)
	}
	eq(t, e.l.get(), []string{"a.Down", "Lock(a:1.1.1.1)", "a.Down", "Disarm()"}) // a failed down locks for real
	if e.m.Status().State != Disarmed || e.m.Active() {
		t.Fatal("want disarmed")
	}
	eq(t, kinds(e.ch), []string{"up", "error", "down"})
}

// failEpsDrv fails Endpoints for profile b only.
type failEpsDrv struct{ *fakeDrv }

func (d failEpsDrv) Endpoints(ctx context.Context, p *profile.Profile) ([]Endpoint, error) {
	if p.ID == "b" {
		return nil, errors.New("no server address resolved")
	}
	return d.fakeDrv.Endpoints(ctx, p)
}

func TestFailedSwitchKeepsWatchingA(t *testing.T) {
	e := setup(t)
	e.m.Drivers["openvpn"] = failEpsDrv{e.drv["openvpn"]}
	ctx := context.Background()
	if err := e.m.Up(ctx, prof("a", true), Secrets{}); err != nil {
		t.Fatal(err)
	}
	if err := e.m.Up(ctx, prof("b", true), Secrets{}); err == nil {
		t.Fatal("want error")
	}
	e.l.c = nil
	close(e.drv["openvpn"].last.dead) // A drops after the failed switch: it must still lock
	deadline := time.Now().Add(2 * time.Second)
	for e.m.Status().State != Locked && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if st := e.m.Status(); st.State != Locked || st.Profile != "a" {
		t.Fatalf("%+v", st)
	}
}

func TestUpFromLockedReusesEndpoints(t *testing.T) {
	e := setup(t)
	e.m.Drivers["openvpn"] = failEpsDrv{e.drv["openvpn"]}
	e.drv["openvpn"].fail = true
	ctx := context.Background()
	p := prof("b", true)
	if err := e.m.Up(ctx, p, Secrets{}); err == nil {
		t.Fatal("want error")
	}
	if e.m.Status().State != Disarmed {
		t.Fatalf("%+v", e.m.Status())
	}
	// locked with known endpoints (restore-lock marker): a retry of the same profile must not need DNS
	s, spec := markerSession(&markerFile{Profile: "b", Endpoints: []Endpoint{{IP: netip.MustParseAddr("2.2.2.2"), Port: 1, Proto: "udp"}}})
	e.m.lockdown(spec, s)
	e.drv["openvpn"].fail = false
	e.l.c = nil
	if err := e.m.Up(ctx, p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	eq(t, e.l.get(), []string{"LockResolve(b:2.2.2.2)", "Lock(b:2.2.2.2)", "Lock(b:2.2.2.2)", "Lock(b:2.2.2.2)", "Arm(b:2.2.2.2@tun-b)"}) // resolve lock, relock, union lock, then B's lock
	// and a failure under lock never records disarmed over the live table
	e.m.lockdown(spec, nil)
	e.m.Drivers["openvpn"] = failEpsDrv{e.drv["openvpn"]}
	if err := e.m.Up(ctx, prof("b", true), Secrets{}); err == nil || e.m.Status().State != Locked {
		t.Fatalf("%v %+v", err, e.m.Status())
	}
}

func TestNoKillswitch(t *testing.T) {
	e := setup(t)
	if err := e.m.Up(context.Background(), prof("a", false), Secrets{}); err != nil {
		t.Fatal(err)
	}
	eq(t, e.l.get(), nil)
	if st := e.m.Status(); st.State != Armed || st.Killswitch {
		t.Fatalf("%+v", st)
	}
}

// nextEv returns the next event of the given kind, skipping the others.
func nextEv(t *testing.T, ch <-chan events.Event, kind string) events.Event {
	t.Helper()
	for {
		select {
		case e := <-ch:
			if e.Kind == kind {
				return e
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("no %q event", kind)
		}
	}
}

func noEvent(t *testing.T, ch <-chan events.Event, kind string) {
	t.Helper()
	time.Sleep(50 * time.Millisecond)
	for len(ch) > 0 {
		if e := <-ch; e.Kind == kind {
			t.Fatalf("unexpected %q event: %s", kind, e.Detail)
		}
	}
}

func TestUpRefusals(t *testing.T) {
	e := setup(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	e.m.Now = func() time.Time { return now }
	ctx := context.Background()
	p := prof("a", true)
	p.Killswitch.RequireScope = true
	if err := e.m.Up(ctx, p, Secrets{}); !errors.Is(err, ErrScopeRequired) {
		t.Fatal(err)
	}
	p.Scope.CIDRs = []string{"10.0.0.0/8"}
	p.Engagement.NotBefore = "2026-06-02T00:00:00Z"
	if err := e.m.Up(ctx, p, Secrets{}); !errors.Is(err, ErrOutsideEngagement) {
		t.Fatal(err)
	}
	p.Engagement = profile.Engagement{NotAfter: "2026-05-31T00:00:00Z"}
	if err := e.m.Up(ctx, p, Secrets{}); !errors.Is(err, ErrOutsideEngagement) {
		t.Fatal(err)
	}
	if len(e.l.get()) != 0 || e.m.Status().State != Disarmed || e.m.Active() {
		t.Fatalf("state touched: %v %+v", e.l.get(), e.m.Status())
	}
	p.Engagement = profile.Engagement{NotBefore: "2026-06-01T00:00:00Z", NotAfter: "2026-06-02T00:00:00Z"}
	e.m.RouteLeaks = func([]netip.Prefix, string) []netinfo.Leak { return nil }
	e.m.WatchRoutes = func(ctx context.Context) <-chan struct{} { return make(chan struct{}) }
	if err := e.m.Up(ctx, p, Secrets{}); err != nil {
		t.Fatal(err)
	}
}

func TestUpDetailWarningsLHOST6(t *testing.T) {
	e := setup(t)
	e.drv["openvpn"].lhost6 = netip.MustParseAddr("fd00::2")
	e.drv["openvpn"].warn = []string{"dns not applied"}
	p := prof("a", true)
	p.Scope.CIDRs = []string{"10.2.0.0/16", "10.1.0.0/16"}
	e.m.RouteLeaks = func([]netip.Prefix, string) []netinfo.Leak { return nil }
	e.m.WatchRoutes = func(ctx context.Context) <-chan struct{} { return make(chan struct{}) }
	if err := e.m.Up(context.Background(), p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("10.1.0.0/16,10.2.0.0/16"))
	want := "profile a active on tun-a lhost=10.0.0.2 lhost6=fd00::2 scope_sha256=" + hex.EncodeToString(h[:]) + " endpoints=1.1.1.1:1/udp"
	if d := nextEv(t, e.ch, "up").Detail; d != want {
		t.Fatalf("%q", d)
	}
	if d := nextEv(t, e.ch, "error").Detail; d != "dns not applied" {
		t.Fatal(d)
	}
	if st := e.m.Status(); st.LHOST6 != "fd00::2" {
		t.Fatalf("%+v", st)
	}
}

func TestRouteLeaks(t *testing.T) {
	e := setup(t)
	var mu sync.Mutex
	leaks := []netinfo.Leak{{Prefix: netip.MustParsePrefix("10.10.0.0/16"), Via: "wlan0"}}
	sig := make(chan struct{})
	e.m.RouteLeaks = func(_ []netip.Prefix, iface string) []netinfo.Leak {
		mu.Lock()
		defer mu.Unlock()
		if iface != "tun-a" {
			t.Error(iface)
		}
		return leaks
	}
	e.m.WatchRoutes = func(context.Context) <-chan struct{} { return sig }
	p := prof("a", true)
	p.Scope.CIDRs = []string{"10.10.0.0/16"}
	if err := e.m.Up(context.Background(), p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	if d := nextEv(t, e.ch, "route_leak").Detail; d != "10.10.0.0/16 via wlan0" {
		t.Fatal(d)
	}
	if st := e.m.Status(); len(st.RouteLeaks) != 1 {
		t.Fatalf("%+v", st)
	}
	sig <- struct{}{} // unchanged: deduplicated
	noEvent(t, e.ch, "route_leak")
	mu.Lock()
	leaks = nil
	mu.Unlock()
	sig <- struct{}{}
	if d := nextEv(t, e.ch, "route_leak").Detail; d != "cleared" {
		t.Fatal(d)
	}
	if st := e.m.Status(); len(st.RouteLeaks) != 0 {
		t.Fatalf("%+v", st)
	}
	close(sig) // watcher dies without cancellation
	if d := nextEv(t, e.ch, "error").Detail; !strings.Contains(d, "route watcher") {
		t.Fatal(d)
	}
}

func TestEgress(t *testing.T) {
	e := setup(t)
	p := prof("a", true)
	p.Engagement.RecordEgress = true
	if err := e.m.Up(context.Background(), p, Secrets{}); err != nil { // Egress nil: disabled
		t.Fatal(err)
	}
	noEvent(t, e.ch, "egress")
	e.m.Down()
	e.m.Egress = func(_ context.Context, iface string) (string, error) { return "203.0.113.7", nil }
	if err := e.m.Up(context.Background(), p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	if d := nextEv(t, e.ch, "egress").Detail; d != "203.0.113.7" {
		t.Fatal(d)
	}
	e.m.Down()
	e.m.Egress = func(ctx context.Context, _ string) (string, error) { return "", errors.New("boom") }
	if err := e.m.Up(context.Background(), p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	if d := nextEv(t, e.ch, "error").Detail; !strings.Contains(d, "boom") {
		t.Fatal(d)
	}
}

// logEpsDrv logs Endpoints into the firewall log and can fail it.
type logEpsDrv struct {
	*fakeDrv
	failEps bool
}

func (d logEpsDrv) Endpoints(ctx context.Context, p *profile.Profile) ([]Endpoint, error) {
	d.l.add("Endpoints")
	if d.failEps {
		return nil, errors.New("dns down")
	}
	return d.fakeDrv.Endpoints(ctx, p)
}

func TestUpFromLockedResolvesUnderLockResolve(t *testing.T) {
	e := setup(t)
	d := logEpsDrv{fakeDrv: e.drv["openvpn"]}
	e.m.Drivers["openvpn"] = d
	s, spec := markerSession(&markerFile{Profile: "a", Endpoints: []Endpoint{{IP: netip.MustParseAddr("9.9.9.9"), Port: 1, Proto: "udp"}}})
	e.m.lockdown(spec, s)
	e.l.c = nil
	if err := e.m.Up(context.Background(), prof("b", true), Secrets{}); err != nil {
		t.Fatal(err)
	}
	eq(t, e.l.get()[:3], []string{"LockResolve(a:9.9.9.9)", "Endpoints", "Lock(a:9.9.9.9+1.1.1.1)"})
	noDisarm(t, e.l)

	// resolution failure: relocked, still locked, never disarmed
	e.m.lockdown(spec, s)
	e.l.c = nil
	d.failEps = true
	e.m.Drivers["openvpn"] = d
	if err := e.m.Up(context.Background(), prof("c", true), Secrets{}); err == nil {
		t.Fatal("want error")
	}
	eq(t, e.l.get(), []string{"LockResolve(a:9.9.9.9)", "Endpoints", "Lock(a:9.9.9.9)"})
	if e.m.Status().State != Locked {
		t.Fatalf("%+v", e.m.Status())
	}
}

func TestOTPNotKeptNoReconnect(t *testing.T) {
	for _, ks := range []bool{true, false} {
		r := newRig(t, 3)
		if err := r.m.Up(context.Background(), prof("a", ks), Secrets{OTP: "123456"}); err != nil {
			t.Fatal(err)
		}
		if r.d.secs[0].OTP != "123456" || r.m.sess.sec.OTP != "" {
			t.Fatal("OTP must reach the driver and not be stored")
		}
		r.d.last().Down()
		if d := nextEv(t, r.ch, "lock").Detail; d != "OTP required: run up again" {
			t.Fatal(d)
		}
		want := Locked
		if !ks {
			want = Disarmed
		}
		wait(t, func() bool { return r.m.Status().State == want })
		if n := r.d.ups.Load(); n != 1 {
			t.Fatalf("ks=%v: %d ups", ks, n)
		}
		noDisarm(t, r.l)
	}
}

func TestReconnectMonitorsAndWarnings(t *testing.T) {
	r := newRig(t, 3)
	r.d.warn = []string{"w1"}
	leak := netinfo.Leak{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Via: "eth0"}
	var runs sync.WaitGroup
	r.m.RouteLeaks = func([]netip.Prefix, string) []netinfo.Leak { return []netinfo.Leak{leak} }
	r.m.WatchRoutes = func(ctx context.Context) <-chan struct{} {
		runs.Add(1)
		c := make(chan struct{})
		go func() { <-ctx.Done(); runs.Done(); close(c) }()
		return c
	}
	p := prof("a", true)
	p.Scope.CIDRs = []string{"10.0.0.0/8"}
	r.up(t, p)
	nextEv(t, r.ch, "route_leak")
	r.d.last().Down()
	e := nextEv(t, r.ch, "up")
	for !strings.Contains(e.Detail, "reconnected") {
		e = nextEv(t, r.ch, "up")
	}
	if !strings.Contains(e.Detail, "reconnected on tun-a") || !strings.Contains(e.Detail, "scope_sha256=") {
		t.Fatal(e.Detail)
	}
	nextEv(t, r.ch, "route_leak") // the new tunnel has its own monitor
	r.m.Down()
	runs.Wait() // every monitor stopped with its tunnel/session
}

// slowEpsDrv blocks Endpoints until released or cancelled; skip makes NeedsResolve false (literal IPs).
type slowEpsDrv struct {
	*fakeDrv
	in      chan struct{}
	release chan struct{}
	skip    bool
}

func (d slowEpsDrv) Endpoints(ctx context.Context, p *profile.Profile) ([]Endpoint, error) {
	if d.in != nil {
		close(d.in)
		select {
		case <-d.release:
		case <-ctx.Done():
		}
	}
	return d.fakeDrv.Endpoints(ctx, p)
}
func (d slowEpsDrv) NeedsResolve(*profile.Profile) bool { return !d.skip }

func (m *Manager) cur() *session { m.smu.Lock(); defer m.smu.Unlock(); return m.sess }

func TestPanicOffDuringLockedResolve(t *testing.T) {
	e := setup(t)
	d := slowEpsDrv{fakeDrv: e.drv["openvpn"], in: make(chan struct{}), release: make(chan struct{})}
	e.m.Drivers["openvpn"] = d
	s, spec := markerSession(&markerFile{Profile: "a", Endpoints: []Endpoint{{IP: netip.MustParseAddr("9.9.9.9"), Port: 1, Proto: "udp"}}})
	e.m.lockdown(spec, s)
	e.l.c = nil
	res := make(chan error, 1)
	go func() { res <- e.m.Up(context.Background(), prof("b", true), Secrets{}) }()
	<-d.in
	if err := e.m.PanicOff(); err != nil {
		t.Fatal(err)
	}
	if err := <-res; !errors.Is(err, ErrCancelled) {
		t.Fatal(err)
	}
	eq(t, e.l.get(), []string{"LockResolve(a:9.9.9.9)", "Disarm()"})
	if e.m.Status().State != Disarmed {
		t.Fatalf("%+v", e.m.Status())
	}
}

func TestUpFromLockedSkipsResolveForLiteralIPs(t *testing.T) {
	e := setup(t)
	e.m.Drivers["openvpn"] = slowEpsDrv{fakeDrv: e.drv["openvpn"], skip: true}
	s, spec := markerSession(&markerFile{Profile: "a", Endpoints: []Endpoint{{IP: netip.MustParseAddr("9.9.9.9"), Port: 1, Proto: "udp"}}})
	e.m.lockdown(spec, s)
	e.l.c = nil
	if err := e.m.Up(context.Background(), prof("b", true), Secrets{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.l.get() {
		if strings.HasPrefix(c, "LockResolve") {
			t.Fatal("unexpected LockResolve", e.l.get())
		}
	}
	// the lock is still re-applied (never a residual LockResolve), before anything else
	if g := e.l.get(); len(g) == 0 || !strings.HasPrefix(g[0], "Lock(a:9.9.9.9") {
		t.Fatal(g)
	}
}

func TestRouteLeaksNotStoredWhenLocked(t *testing.T) {
	e := setup(t)
	e.m.RouteLeaks = func([]netip.Prefix, string) []netinfo.Leak {
		e.m.set(Locked, e.m.cur()) // state flips between the lookup and the write
		return []netinfo.Leak{{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Via: "eth0"}}
	}
	e.m.WatchRoutes = func(context.Context) <-chan struct{} { return make(chan struct{}) }
	p := prof("a", true)
	p.Scope.CIDRs = []string{"10.0.0.0/8"}
	if err := e.m.Up(context.Background(), p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	nextEv(t, e.ch, "route_leak")
	if st := e.m.Status(); st.State != Locked || len(st.RouteLeaks) != 0 {
		t.Fatalf("%+v", st)
	}
}

type fakeExec struct {
	l       *log
	failing bool
	tdErr   bool
	off     bool
}

func (f *fakeExec) Setup(tun string, dns []string) error {
	f.l.add("Setup(" + tun + "," + strings.Join(dns, "+") + ")")
	if f.failing {
		return errors.New("setup")
	}
	return nil
}
func (f *fakeExec) Teardown() error {
	f.l.add("Teardown")
	if f.tdErr {
		return errors.New("stuck")
	}
	return nil
}
func (f *fakeExec) DisableForwarding(i string) error { f.l.add("NoFwd(" + i + ")"); return nil }
func (f *fakeExec) Available() bool                  { return !f.off }

type specFW struct {
	*fakeFW
	last, lastLock Spec
}

func (f *specFW) Lock(s Spec) error { f.lastLock = s; return f.fakeFW.Lock(s) }

func (f *specFW) Arm(s Spec) error { f.last = s; return f.fakeFW.Arm(s) }

func TestExecPrepare(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	if _, err := e.m.ExecPrepare(); !errors.Is(err, ErrExecUnavailable) {
		t.Fatalf("no ExecHost: %v", err)
	}
	fx := &fakeExec{l: e.l}
	sfw := &specFW{fakeFW: e.fw}
	e.m.Exec, e.m.FW = fx, sfw
	if _, err := e.m.ExecPrepare(); !errors.Is(err, ErrExecNotArmed) {
		t.Fatalf("disarmed: %v", err)
	}
	p := prof("a", false)
	if err := e.m.Up(ctx, p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ExecPrepare(); !errors.Is(err, ErrExecNotArmed) {
		t.Fatalf("armed without kill switch: %v", err)
	}
	if err := e.m.Down(); err != nil {
		t.Fatal(err)
	}

	p = prof("a", true)
	p.DNS.Servers = []string{"10.0.0.53"}
	if err := e.m.Up(ctx, p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	e.l.c = nil
	dns, err := e.m.ExecPrepare()
	if err != nil || len(dns) != 1 || dns[0] != "10.0.0.53" || sfw.last.ExecIface != ExecIface {
		t.Fatalf("prepare: %v %v %+v", dns, err, sfw.last)
	}
	eq(t, e.l.get(), []string{"Arm(a:1.1.1.1@" + e.m.Status().Iface + ")", "Setup(" + e.m.Status().Iface + ",10.0.0.53)"}) // rules before the namespace
	if in := e.m.Inspect(); in.Spec.ExecIface != ExecIface {
		t.Errorf("Inspect hides the exec rules: %+v", in.Spec)
	}
	e.l.c = nil
	if d2, err := e.m.ExecPrepare(); err != nil || len(d2) != 1 || len(e.l.get()) != 0 { // already prepared: nothing redone
		t.Fatalf("second prepare: %v %v %v", d2, err, e.l.get())
	}

	// the namespace goes with the armed state: drop (lock), down, panic-off, reconcile
	e.l.c = nil
	close(e.drv["openvpn"].last.dead)
	for deadline := time.Now().Add(2 * time.Second); e.m.Status().State != Locked && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if got := strings.Join(e.l.get(), " "); !strings.Contains(got, "Teardown") {
		t.Errorf("lock kept the namespace: %s", got)
	}
	if in := e.m.Inspect(); in.Spec.ExecIface != "" {
		t.Error("locked spec still carries ExecIface")
	}
	e.l.c = nil
	if err := e.m.Down(); err != nil {
		t.Fatal(err)
	}
	if got := e.l.get(); got[len(got)-1] != "Disarm()" || !strings.Contains(strings.Join(got, " "), "Teardown Disarm") {
		t.Errorf("down must tear the namespace down before disarming: %v", got)
	}
	e.l.c = nil
	if err := e.m.PanicOff(); err != nil || !strings.Contains(strings.Join(e.l.get(), " "), "Teardown Disarm") {
		t.Errorf("panic-off: %v %v", err, e.l.get())
	}
	e.l.c = nil
	e.m.Reconcile(ctx, fakeKernel{}, nil)
	if got := e.l.get(); len(got) == 0 || got[0] != "Teardown" {
		t.Errorf("reconcile must remove an orphan namespace first: %v", got)
	}

	// a failing Setup is rolled back: namespace removed, plain rules restored
	fx.failing = true
	if err := e.m.Up(ctx, p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	e.l.c = nil
	if _, err := e.m.ExecPrepare(); err == nil {
		t.Fatal("setup error not reported")
	}
	ifc := e.m.Status().Iface
	eq(t, e.l.get(), []string{"Arm(a:1.1.1.1@" + ifc + ")", "Setup(" + ifc + ",10.0.0.53)", "Teardown", "Arm(a:1.1.1.1@" + ifc + ")"})
	if sfw.last.ExecIface != "" || e.m.Inspect().Spec.ExecIface != "" {
		t.Error("plain rules not restored after a failed Setup")
	}

	// a namespace that cannot be removed keeps the lock: down and panic-off never disarm over it
	fx.failing = false
	if _, err := e.m.ExecPrepare(); err != nil {
		t.Fatal(err)
	}
	fx.tdErr = true
	e.l.c = nil
	if err := e.m.Down(); err == nil || e.m.Status().State != Locked {
		t.Fatalf("down over a stuck namespace: %v %s", err, e.m.Status().State)
	}
	if strings.Contains(strings.Join(e.l.get(), " "), "Disarm") {
		t.Errorf("disarmed over a stuck namespace: %v", e.l.get())
	}
	e.l.c = nil
	if err := e.m.PanicOff(); err == nil || e.m.Status().State != Locked || strings.Contains(strings.Join(e.l.get(), " "), "Disarm") {
		t.Errorf("panic-off over a stuck namespace: %v %s %v", err, e.m.Status().State, e.l.get())
	}
	fx.tdErr = false
	if err := e.m.Down(); err != nil {
		t.Fatal(err)
	}

	// no capability: unavailable
	fx.off = true
	if _, err := e.m.ExecPrepare(); !errors.Is(err, ErrExecUnavailable) {
		t.Errorf("without CAP_SYS_ADMIN: %v", err)
	}
}

func TestExecStuckKeepsRules(t *testing.T) {
	e := setup(t)
	fx := &fakeExec{l: e.l, failing: true, tdErr: true}
	sfw := &specFW{fakeFW: e.fw}
	e.m.Exec, e.m.FW = fx, sfw
	p := prof("a", true)
	if err := e.m.Up(context.Background(), p, Secrets{}); err != nil {
		t.Fatal(err)
	}
	e.l.c = nil
	if _, err := e.m.ExecPrepare(); err == nil || e.m.Status().State != Locked {
		t.Fatalf("setup+teardown failure must lock: %v %s", err, e.m.Status().State)
	}
	if got := strings.Join(e.l.get(), " "); strings.Contains(got, "Arm(") && strings.LastIndex(got, "Arm(") > strings.Index(got, "Teardown") {
		t.Errorf("plain rules re-armed over a namespace that could not be removed: %s", got)
	}
	if !e.m.execStuck.Load() {
		t.Error("stuck namespace not remembered")
	}
	if sfw.lastLock.ExecIface != ExecIface {
		t.Errorf("lock lost the vpte0 rules while the namespace is stuck: %+v", sfw.lastLock)
	}
}
