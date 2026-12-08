// Package state is the state machine of the single active VPN profile.
// Rule: on any doubt or error we stay locked, never disarmed.
package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/events"
	"github.com/Chiloute/vpn-tui/daemon/internal/evidence"
	"github.com/Chiloute/vpn-tui/daemon/internal/health"
	"github.com/Chiloute/vpn-tui/daemon/internal/netinfo"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
)

const (
	Disarmed     = "disarmed"
	Armed        = "armed"
	Reconnecting = "reconnecting"
	Locked       = "locked"
)

var (
	ErrAlreadyActive = errors.New("already active")
	ErrCancelled     = errors.New("cancelled by panic-off/down")

	ErrScopeRequired     = errors.New("scope required: killswitch.require_scope is set and scope.cidrs is empty")
	ErrOutsideEngagement = errors.New("outside the engagement window")

	ErrEvidenceUnavailable = errors.New("evidence recording is enabled for this profile but tcpdump is not available (set --tcpdump)")
)

type Endpoint struct {
	IP    netip.Addr
	Port  int
	Proto string // "udp"|"tcp"
}

// Secrets is never logged nor persisted.
type Secrets struct {
	Username, Password, PrivateKey, PresharedKey, OTP string
	Inline                                            InlineSecrets // OpenVPN <key>/<tls-*> blocks; kept for reconnection like the password
}

// InlineSecrets holds the private OpenVPN blocks replaced by "@keyring" in the stored profile.
type InlineSecrets struct{ Key, TLSAuth, TLSCrypt, TLSCryptV2 string }

func (Secrets) String() string   { return "[redacted]" }
func (Secrets) GoString() string { return "[redacted]" }

type Info struct {
	PID     int // OpenVPN process, 0 for WireGuard
	Iface   string
	LHOST   netip.Addr
	LHOST6  netip.Addr
	Learned []netip.Prefix
	// Warnings are user-facing, secret-free notices raised while bringing the tunnel up (e.g. DNS not applied).
	Warnings []string
}

type Spec struct {
	Profile   *profile.Profile
	Iface     string
	Endpoints []Endpoint
	ExecIface string // host end of the exec namespace veth ("" = no exec isolation)
}

type Firewall interface {
	Lock(Spec) error
	LockResolve(Spec) error // lock that still lets DNS resolution through
	Arm(Spec) error
	Disarm() error
}

// ExecHost builds and removes the isolated namespace of `vpn-tui exec` (package isolate).
type ExecHost interface {
	Setup(tunIface string, dns []string) error
	Teardown() error // idempotent; also turns the forwarding Setup enabled off
	Available() bool // false: the daemon cannot create namespaces (no CAP_SYS_ADMIN)
}

// ExecIface is the host end of the exec namespace veth; ExecNetns the namespace name.
const (
	ExecIface = "vpte0"
	ExecNetns = "vpntui-exec"
)

var (
	ErrExecUnavailable = errors.New("exec isolation is not available on this daemon")
	ErrExecNotArmed    = errors.New("exec needs an armed tunnel with the kill switch enabled")
)

type Tunnel interface {
	Down() error
	Dead() <-chan struct{}
	Stats() (rx, tx uint64)
}

type Driver interface {
	Endpoints(ctx context.Context, p *profile.Profile) ([]Endpoint, error)
	Up(ctx context.Context, p *profile.Profile, s Secrets, eps []Endpoint) (Tunnel, Info, error)
}

type Status struct {
	State      string
	Profile    string
	Killswitch bool
	LHOST      string
	LHOST6     string
	RouteLeaks []string
	Scope      []string
	Since      *time.Time
	Attempt    int
	Max        int
	Iface      string
	Rx, Tx     uint64
	Evidence   evidence.Status
}

// Recorder is one evidence session (satisfied by *evidence.Recorder).
type Recorder interface {
	Stop()
	Status() evidence.Status
}

// EvidenceStarter starts a Recorder; the default is evidence.Start.
type EvidenceStarter interface {
	Start(context.Context, evidence.RecorderConfig) (Recorder, error)
}

type realEvidence struct{}

func (realEvidence) Start(ctx context.Context, c evidence.RecorderConfig) (Recorder, error) {
	r, err := evidence.Start(ctx, c)
	if err != nil {
		return nil, err // never a typed-nil Recorder
	}
	return r, nil
}

// NeedsResolver is optionally implemented by a Driver: false when no DNS resolution is needed (literal IPs only).
type NeedsResolver interface{ NeedsResolve(*profile.Profile) bool }

// DNSInfo is what a tunnel really applied (never secrets).
type DNSInfo struct {
	Backend          string
	Servers, Domains []string
}

// TunnelDiag is optionally reported by a Tunnel (Diagnoser).
type TunnelDiag struct {
	DNS          DNSInfo
	HandshakeAge *time.Duration // WireGuard only, nil if unknown
}

type Diagnoser interface{ Diag() TunnelDiag }

// Inspection is a consistent snapshot for the diagnostics RPC.
type Inspection struct {
	Rules bool   // a firewall table should exist
	Spec  Spec   // valid when Rules
	Mode  string // Armed or Locked, valid when Rules
	TunnelDiag
}

// Inspect returns the current firewall spec/mode and tunnel diagnostics under the state lock.
func (m *Manager) Inspect() Inspection {
	m.smu.Lock()
	defer m.smu.Unlock()
	var in Inspection
	s := m.sess
	switch {
	case m.state == Locked:
		in.Rules, in.Mode, in.Spec = true, Locked, Spec{Profile: lockStub("")}
	case s != nil && s.ks() && (m.state == Armed || m.state == Reconnecting):
		in.Rules, in.Mode = true, Armed
		if m.state == Reconnecting {
			in.Mode = Locked
		}
	}
	if s != nil {
		if in.Rules {
			in.Spec = Spec{Profile: s.p, Iface: s.iface, Endpoints: s.eps}
			if m.execOn && in.Mode == Armed {
				in.Spec.ExecIface = ExecIface
			}
		}
		if d, ok := s.tun.(Diagnoser); ok {
			in.TunnelDiag = d.Diag()
		}
	}
	return in
}

// Adopter is optionally implemented by a Driver to re-attach to a tunnel that survived a daemon restart.
type Adopter interface {
	Adopt(ctx context.Context, p *profile.Profile, iface string, pid int) (Tunnel, Info, error)
}

// NoopFirewall does nothing (real nftables arrives in phase 4).
type NoopFirewall struct{}

func (NoopFirewall) Lock(Spec) error        { return nil }
func (NoopFirewall) LockResolve(Spec) error { return nil }
func (NoopFirewall) Arm(Spec) error         { return nil }
func (NoopFirewall) Disarm() error          { return nil }

type session struct {
	p       *profile.Profile
	eps     []Endpoint
	iface   string
	lhost   string
	lhost6  string
	otp     bool // the initial Up used a one-time password: no automatic reconnection
	scope   []string
	pid     int
	tun     Tunnel // nil when the tunnel never came up or is dead
	closing atomic.Bool
	done    chan struct{}   // closed when the reconnection loop run on this session has returned; nil if none
	ctx     context.Context // cancelled by Down/PanicOff/Up of another profile: stops reconnection
	cancel  context.CancelFunc
	sec     *Secrets // memory only; nil once wiped or after a daemon restart
}

func newSession(p *profile.Profile, eps []Endpoint) *session {
	s := &session{p: p, eps: eps}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s
}

func (s *session) stop() { s.cancel() }

// derive copies s with another tunnel (nil = dead), sharing ctx and secrets.
func (s *session) derive(tun Tunnel) *session {
	return &session{p: s.p, eps: s.eps, iface: s.iface, lhost: s.lhost, lhost6: s.lhost6, otp: s.otp, scope: s.scope, pid: s.pid,
		tun: tun, ctx: s.ctx, cancel: s.cancel, sec: s.sec, done: s.done}
}

func (s *session) ks() bool { return s.p.Killswitch.Enabled }

type Manager struct {
	Drivers   map[string]Driver
	FW        Firewall
	Bus       *events.Bus
	StatePath string

	Reconnect struct {
		MaxAttempts int
		Backoff     health.Backoff
	}
	Sleep        func(ctx context.Context, d time.Duration) error // injectable; default is a ctx-aware timer
	MarkerPath   string                                           // persistent armed marker (no secrets)
	DeleteIface  func(string) error                               // used by Reconcile for orphan interfaces
	Exec         ExecHost                                         // nil: exec_prepare unavailable
	PanicTimeout time.Duration                                    // bound on tunnel Down in PanicOff (default 3s)

	Now         func() time.Time                                        // injectable clock (default time.Now)
	RouteLeaks  func([]netip.Prefix, string) []netinfo.Leak             // default netinfo.RouteLeaks
	WatchRoutes func(context.Context) <-chan struct{}                   // default netinfo.WatchRoutes
	Egress      func(ctx context.Context, iface string) (string, error) // nil = disabled

	Evidence     EvidenceStarter // nil = evidence.Start
	TcpdumpBin   string          // required to Up a profile with evidence.enabled
	EvidenceRoot string          // e.g. /var/lib/vpn-tui/evidence

	attempt, max int                // protected by smu
	gen          atomic.Int64       // bumped by every Up/Down/PanicOff; stale commits are dropped
	upCancel     context.CancelFunc // protected by smu; aborts the driver Up in flight (Down/PanicOff)

	mu    sync.Mutex // serializes Up/Down
	smu   sync.Mutex // protects the fields below
	sess  *session
	state string
	since time.Time
	leaks []string // current route leaks; protected by smu

	// Evidence recorder, protected by smu. Stop can take up to 30 s, so it never runs under mu/smu: set()
	// detaches the recorder and stops it in a goroutine; recDone is closed when the last such stop is over
	// (stops are chained, and a new recorder waits for it: one active at a time).
	rec     Recorder
	recDone chan struct{}
	recErr  string     // last evidence error when no recorder is running
	shut    bool       // Shutdown ran: no new recorder
	evMu    sync.Mutex // serializes startEvidence; never held with mu or smu while waiting

	execOn  bool     // the exec namespace exists and the firewall lets it out; protected by smu
	execDNS []string // resolvers written for it
	// execStuck: the last teardown failed, the namespace may still exist: locks keep the vpte0 rules.
	execStuck atomic.Bool
}

func (m *Manager) Active() bool {
	m.smu.Lock()
	defer m.smu.Unlock()
	return m.sess != nil
}

func (m *Manager) Status() Status {
	m.smu.Lock()
	defer m.smu.Unlock()
	st := Status{State: m.state, Scope: []string{}}
	if m.state == Reconnecting {
		st.Attempt, st.Max = m.attempt, m.max
	}
	if st.State == "" {
		st.State = Disarmed
	}
	if !m.since.IsZero() {
		t := m.since
		st.Since = &t
	}
	if s := m.sess; s != nil {
		st.Profile, st.Killswitch, st.LHOST, st.Iface = s.p.ID, s.ks(), s.lhost, s.iface
		st.LHOST6, st.RouteLeaks = s.lhost6, slices.Clone(m.leaks)
		st.Scope = append(st.Scope, s.scope...)
		if s.tun != nil {
			st.Rx, st.Tx = s.tun.Stats()
		}
	}
	st.Evidence.LastError = m.recErr
	if m.rec != nil {
		st.Evidence = m.rec.Status()
	}
	return st
}

func (m *Manager) set(state string, s *session) {
	m.smu.Lock()
	defer m.smu.Unlock()
	if m.state != state || m.since.IsZero() {
		m.since = time.Now().UTC()
	}
	m.state, m.sess = state, s
	if state != Armed {
		m.leaks = nil
		m.detachRecLocked()
		if m.execOn { // the namespace never outlives the armed tunnel
			m.execOn = false
			if err := m.execTeardown(); err != nil {
				m.emitLocked("error", "exec teardown: "+err.Error())
				if state == Locked { // Locked mode also drops vpte0 towards the host (input)
					sp := Spec{Profile: lockStub(""), ExecIface: ExecIface}
					if s != nil {
						sp = Spec{Profile: s.p, Iface: s.iface, Endpoints: s.eps, ExecIface: ExecIface}
					}
					if lerr := m.FW.Lock(sp); lerr != nil {
						m.emitLocked("error", lerr.Error())
					}
				}
			}
		}
	}
	if state != Reconnecting { // counters are set by the reconnect loop before it enters this state
		m.attempt, m.max = 0, 0
	}
	pe := Persisted{State: state, Since: &m.since, Updated: time.Now().UTC()}
	if s != nil {
		pe.Profile, pe.Iface, pe.LHOST, pe.LHOST6, pe.PID = s.p.ID, s.iface, s.lhost, s.lhost6, s.pid
	}
	if m.StatePath != "" {
		if err := writeAtomic(m.StatePath, pe); err != nil {
			m.emitLocked("error", "persist state: "+err.Error())
		}
	}
}

// detachRecLocked (smu held) takes the recorder out of the manager and stops it in the background.
func (m *Manager) detachRecLocked() {
	m.recErr = ""
	if rec := m.rec; rec != nil {
		m.rec = nil
		m.chainStopLocked(rec)
	}
}

// chainStopLocked (smu held) stops rec in a goroutine, after the previous such stop: Stop can take
// 30 s, so it never runs under mu or smu. recDone is closed when the last queued stop is over.
func (m *Manager) chainStopLocked(rec Recorder) {
	prev, done := m.recDone, make(chan struct{})
	m.recDone = done
	go func() {
		if prev != nil {
			<-prev
		}
		rec.Stop()
		close(done)
	}()
}

// startEvidence runs in its own goroutine (afterArm), holding neither mu nor smu while it waits or
// starts: evidence.Start recovers orphans, walks the quota and may wait 30 s for the previous recorder.
// evMu serializes starts (one recorder at a time); the result is committed under smu only if the
// session is still the armed one, else the new recorder is stopped. A failure is reported (event and
// status) but never cuts the tunnel: recording must not interrupt a test in progress.
func (m *Manager) startEvidence(s *session) {
	if !s.p.Evidence.Enabled {
		return
	}
	m.evMu.Lock()
	defer m.evMu.Unlock()
	current := func() bool { // smu held
		return !m.shut && m.state == Armed && m.sess != nil && m.sess.ctx == s.ctx
	}
	m.smu.Lock()
	if !current() {
		m.smu.Unlock()
		return
	}
	m.detachRecLocked()
	wait := m.recDone
	m.smu.Unlock()
	if wait != nil {
		<-wait // the previous recorder is fully stopped
	}
	var scope, excl []netip.Prefix
	for _, c := range s.p.Scope.CIDRs {
		if pf, err := netip.ParsePrefix(c); err == nil {
			scope = append(scope, pf)
		}
	}
	for _, c := range s.p.Scope.Exclude {
		if pf, err := netip.ParsePrefix(c); err == nil {
			excl = append(excl, pf)
		}
	}
	l4, _ := netip.ParseAddr(s.lhost)
	l6, _ := netip.ParseAddr(s.lhost6)
	e := s.p.Evidence
	onErr := func(msg string) {
		if !strings.HasPrefix(msg, "evidence:") {
			msg = "evidence: " + msg
		}
		m.emit("error", msg)
	}
	st := m.Evidence
	if st == nil {
		st = realEvidence{}
	}
	rec, err := st.Start(context.Background(), evidence.RecorderConfig{
		Root: m.EvidenceRoot, Profile: s.p.ID, Iface: s.iface, Scope: scope, Exclude: excl, LHOST4: l4, LHOST6: l6,
		Settings: evidence.Settings{FullPayload: e.FullPayload, Recipients: e.Recipients, RotateMinutes: e.RotateMinutes,
			RotateMB: e.RotateMB, MaxMB: e.MaxMB},
		TcpdumpBin: m.TcpdumpBin, Now: m.Now, OnEvent: m.emit, OnError: onErr,
	})
	m.smu.Lock()
	defer m.smu.Unlock()
	switch {
	case err != nil:
		if current() {
			m.recErr = "evidence: " + err.Error()
			m.emitLocked("error", m.recErr)
		}
	case !current(): // Down/PanicOff/lock/Shutdown ran meanwhile
		m.chainStopLocked(rec)
	default:
		m.rec = rec
	}
}

// Shutdown stops the evidence recorder (sealing what it holds) at daemon exit. It never touches the
// firewall or the tunnel, and waits at most shutdownWait.
func (m *Manager) Shutdown() {
	m.smu.Lock()
	m.shut = true // a start in flight stops its recorder instead of committing it
	m.detachRecLocked()
	done := m.recDone
	m.smu.Unlock()
	t := time.NewTimer(shutdownWait)
	defer t.Stop()
	if done != nil {
		select {
		case <-done:
		case <-t.C:
			return
		}
	}
	locked := make(chan struct{})
	go func() { m.evMu.Lock(); m.evMu.Unlock(); close(locked) }() // a start in flight has stopped its recorder
	select {
	case <-locked:
	case <-t.C:
	}
	m.smu.Lock()
	done = m.recDone
	m.smu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-t.C:
		}
	}
}

const shutdownWait = 35 * time.Second

// checkTcpdump refuses to record without an executable tcpdump.
func (m *Manager) checkTcpdump() error {
	fi, err := os.Stat(m.TcpdumpBin)
	if m.TcpdumpBin == "" || err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return ErrEvidenceUnavailable
	}
	return nil
}

// execTeardown removes the exec namespace; callable with or without smu held.
func (m *Manager) execTeardown() error {
	if m.Exec == nil {
		return nil
	}
	err := m.Exec.Teardown()
	if err != nil {
		slog.Error("exec teardown", "err", err)
	}
	m.execStuck.Store(err != nil)
	return err
}

func (m *Manager) emit(kind, detail string) {
	m.smu.Lock()
	defer m.smu.Unlock()
	m.emitLocked(kind, detail)
}

func (m *Manager) emitLocked(kind, detail string) {
	if m.Bus == nil {
		return
	}
	e := events.Event{State: m.state, Kind: kind, Detail: detail}
	if e.State == "" { // before the first transition (reconcile clean)
		e.State = Disarmed
	}
	if m.sess != nil {
		e.Profile = m.sess.p.ID
	}
	m.Bus.Publish(e)
}

// fail records the error and stays locked (or keeps the given state when no lock applies).
func (m *Manager) fail(state string, s *session, err error) error {
	m.set(state, s)
	m.emit("error", err.Error())
	return err
}

// lockFail applies the lock for s (in doubt, lock for real), records the error and returns it.
func (m *Manager) lockFail(s *session, err error) error {
	m.lockdown(Spec{Profile: s.p, Iface: s.iface, Endpoints: s.eps}, s)
	m.emit("error", err.Error())
	return err
}

func union(a, b []Endpoint) []Endpoint {
	out := slices.Clone(a)
	for _, e := range b {
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// checkUp refuses a profile whose scope or engagement window forbids connecting.
func (m *Manager) checkUp(p *profile.Profile) error {
	if p.Evidence.Enabled {
		if err := m.checkTcpdump(); err != nil {
			return err
		}
	}
	if p.Killswitch.RequireScope && len(p.Scope.CIDRs) == 0 {
		return ErrScopeRequired
	}
	now := m.now()
	for i, v := range []string{p.Engagement.NotBefore, p.Engagement.NotAfter} {
		if v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return fmt.Errorf("%w: bad bound %q", ErrOutsideEngagement, v)
		}
		if (i == 0 && now.Before(t)) || (i == 1 && now.After(t)) {
			return fmt.Errorf("%w (not_before=%q not_after=%q)", ErrOutsideEngagement, p.Engagement.NotBefore, p.Engagement.NotAfter)
		}
	}
	return nil
}

// upDetail is the journaled description of a tunnel that came up.
func upDetail(verb string, p *profile.Profile, info Info, eps []Endpoint) string {
	addr := func(a netip.Addr) string {
		if a.IsValid() {
			return a.String()
		}
		return "-"
	}
	var es []string
	for _, e := range eps {
		es = append(es, fmt.Sprintf("%s/%s", netip.AddrPortFrom(e.IP, uint16(e.Port)), e.Proto))
	}
	cidrs := slices.Clone(p.Scope.CIDRs)
	sort.Strings(cidrs)
	h := sha256.Sum256([]byte(strings.Join(cidrs, ",")))
	// scope_sha256 precedes endpoints: truncation can only cut the endpoint list.
	d := fmt.Sprintf("profile %s %s on %s lhost=%s lhost6=%s scope_sha256=%s endpoints=%s",
		p.ID, verb, info.Iface, addr(info.LHOST), addr(info.LHOST6), hex.EncodeToString(h[:]), strings.Join(es, ","))
	if len(d) > 1024 {
		d = d[:1024]
	}
	return d
}

// afterArm starts the per-tunnel route-leak monitor, the optional egress recording and the evidence recorder.
func (m *Manager) afterArm(s *session) {
	go m.startEvidence(s) // async: Start is slow and must not run under mu
	ctx, cancel := context.WithCancel(s.ctx)
	go func() { // bound to the tunnel: a reconnection starts its own
		select {
		case <-s.tun.Dead():
		case <-ctx.Done():
		}
		cancel()
	}()
	if m.Egress != nil && s.p.Engagement.RecordEgress {
		go func() {
			ectx, ecancel := context.WithTimeout(ctx, 5*time.Second)
			defer ecancel()
			ip, err := m.Egress(ectx, s.iface)
			switch {
			case ctx.Err() != nil:
			case err != nil:
				m.emit("error", "egress: "+err.Error())
			default:
				m.emit("egress", ip)
			}
		}()
	}
	var prefixes []netip.Prefix
	for _, c := range s.p.Scope.CIDRs {
		if pf, err := netip.ParsePrefix(c); err == nil {
			prefixes = append(prefixes, pf)
		}
	}
	if len(prefixes) > 0 {
		go m.monitorRoutes(ctx, s, prefixes)
	}
}

func (m *Manager) monitorRoutes(ctx context.Context, s *session, prefixes []netip.Prefix) {
	iface := s.iface
	rl, wr := m.RouteLeaks, m.WatchRoutes
	if rl == nil {
		rl = netinfo.RouteLeaks
	}
	if wr == nil {
		wr = netinfo.WatchRoutes
	}
	var last string
	check := func() {
		var cur []string
		for _, l := range rl(prefixes, iface) {
			cur = append(cur, l.Prefix.String()+" via "+l.Via)
		}
		sort.Strings(cur)
		key := strings.Join(cur, ", ")
		if key == last || ctx.Err() != nil {
			return
		}
		last = key
		m.smu.Lock()
		if m.state == Armed && m.sess != nil && m.sess.ctx == s.ctx { // never show leaks of a locked/replaced session
			m.leaks = cur
		}
		m.smu.Unlock()
		if key == "" {
			key = "cleared"
		} else if len(key) > 1024 {
			key = key[:1024]
		}
		m.emit("route_leak", key)
	}
	w := wr(ctx)
	check()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-w:
			if !ok { // closed on subscription failure or end of ctx: callers must check ok
				if ctx.Err() == nil {
					m.emit("error", "route watcher stopped: route leaks are no longer monitored")
				}
				return
			}
			check()
		}
	}
}

func (m *Manager) Up(ctx context.Context, p *profile.Profile, sec Secrets) error {
	if err := m.checkUp(p); err != nil {
		m.emit("error", err.Error())
		return err
	}
	gen := m.gen.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gen.Load() != gen { // Down/PanicOff ran while we waited for mu
		return ErrCancelled
	}

	m.smu.Lock()
	prev, cur := m.sess, m.state
	m.smu.Unlock()
	if prev != nil && cur == Armed && prev.p.ID == p.ID {
		return ErrAlreadyActive
	}
	drv, ok := m.Drivers[p.Type]
	if !ok {
		return fmt.Errorf("no driver for type %q", p.Type)
	}
	var (
		eps []Endpoint
		err error
	)
	ns, hasNS := drv.(NeedsResolver)
	if cur == Locked {
		// M2: resolve through a lock that lets DNS out, never through a disarm
		base := Spec{Profile: p}
		if prev != nil {
			base = Spec{Profile: prev.p, Iface: prev.iface, Endpoints: prev.eps}
		}
		rctx, rcancel := ctx, context.CancelFunc(func() {})
		if !hasNS || ns.NeedsResolve(p) {
			if lerr := m.FW.LockResolve(base); lerr != nil {
				m.emit("error", lerr.Error())
				return lerr
			}
			rctx, rcancel = context.WithTimeout(ctx, 10*time.Second)
		}
		m.smu.Lock()
		m.upCancel = rcancel // Down/PanicOff cut the resolution short
		m.smu.Unlock()
		eps, err = drv.Endpoints(rctx, p)
		m.smu.Lock()
		m.upCancel = nil
		m.smu.Unlock()
		rcancel()
		if m.gen.Load() != gen { // PanicOff/Down ran meanwhile: never re-lock over their Disarm
			return ErrCancelled
		}
		if err == nil {
			base.Endpoints = union(base.Endpoints, eps)
		}
		// always re-applied, even when LockResolve was skipped: never leave a residual resolve lock
		if lerr := m.FW.Lock(base); lerr != nil {
			m.emit("error", lerr.Error())
			return lerr
		}
	} else {
		eps, err = drv.Endpoints(ctx, p)
	}
	if err != nil && prev != nil && prev.p.ID == p.ID && len(prev.eps) > 0 {
		eps, err = prev.eps, nil // the lock blocks DNS: reuse the endpoints resolved before it
	}
	if err != nil {
		if prev != nil || cur == Locked { // nothing touched; never record disarmed over a live table
			m.emit("error", err.Error())
			return err
		}
		return m.fail(Disarmed, nil, err)
	}
	next := newSession(p, eps)
	stored := sec
	stored.OTP = "" // single use: never kept for reconnection
	next.sec, next.otp = &stored, sec.OTP != ""
	locked := cur == Locked // did we leave a firewall lock in place?

	if prev != nil {
		prev.stop()           // end any reconnection loop before touching the firewall
		if prev.done != nil { // let an attempt in flight release vpntui0 and the OpenVPN files
			select {
			case <-prev.done:
			case <-time.After(loopStopWait):
			}
		}
		if m.gen.Load() != gen {
			return ErrCancelled
		}
		if prev.ks() {
			a := Spec{Profile: prev.p, Iface: prev.iface, Endpoints: union(prev.eps, eps)}
			if err := m.FW.Lock(a); err != nil {
				m.set(Locked, prev)
				m.emit("error", err.Error())
				return err
			}
			locked = true
		}
		if prev.tun != nil {
			prev.closing.Store(true)
			if err := prev.tun.Down(); err != nil {
				prev.closing.Store(false)
				return m.lockFail(prev, err)
			}
		}
		if locked {
			m.set(Locked, nil)
		} else {
			m.set(Disarmed, nil)
		}
	}

	if next.ks() {
		if err := m.FW.Lock(Spec{Profile: p, Endpoints: eps}); err != nil {
			return m.fail(Locked, next, err)
		}
		locked = true
		m.set(Locked, next)
	}

	dctx, dcancel := context.WithCancel(ctx)
	m.smu.Lock()
	m.upCancel = dcancel
	m.smu.Unlock()
	tun, info, err := drv.Up(dctx, p, sec, eps)
	m.smu.Lock()
	m.upCancel = nil
	m.smu.Unlock()
	dcancel()
	if m.gen.Load() != gen { // PanicOff/Down/another Up ran meanwhile: touch nothing
		if err == nil {
			if derr := tun.Down(); derr != nil {
				m.emit("error", "tunnel cancelled: "+derr.Error())
			}
		}
		return ErrCancelled
	}
	if err != nil {
		if next.ks() || locked {
			return m.fail(Locked, next, err)
		}
		if derr := m.FW.Disarm(); derr != nil {
			return m.fail(Locked, next, errors.Join(err, derr))
		}
		return m.fail(Disarmed, nil, err)
	}
	next = next.derive(tun) // never mutate a published session: Status reads it under smu only
	next.iface, next.pid = info.Iface, info.PID
	if info.LHOST.IsValid() {
		next.lhost = info.LHOST.String()
	}
	if info.LHOST6.IsValid() {
		next.lhost6 = info.LHOST6.String()
	}
	for _, l := range info.Learned {
		next.scope = append(next.scope, l.String())
	}
	if next.ks() {
		if err := m.FW.Arm(Spec{Profile: p, Iface: info.Iface, Endpoints: eps}); err != nil {
			go m.watch(next)
			return m.fail(Locked, next, err)
		}
	} else if locked { // user chose a profile without kill switch: release A's lock
		if err := m.FW.Disarm(); err != nil {
			go m.watch(next)
			return m.fail(Locked, next, err)
		}
	}
	m.set(Armed, next)
	m.writeMarker(next)
	m.emit("up", upDetail("active", p, info, eps))
	if len(next.scope) > 0 {
		m.emit("scope_learned", strings.Join(next.scope, ","))
	}
	for _, w := range info.Warnings {
		m.emit("error", w)
	}
	m.afterArm(next)
	go m.watch(next)
	return nil
}

// ExecPrepare makes the exec namespace ready and lets it out through the tunnel only: it re-arms
// the firewall with ExecIface. It returns the resolvers written to the namespace's resolv.conf
// (the ones the tunnel applied, else the profile's). Idempotent while armed; the namespace
// disappears with the armed state (Down, PanicOff, lock, profile switch).
func (m *Manager) ExecPrepare() ([]string, error) {
	if m.Exec == nil || !m.Exec.Available() {
		return nil, ErrExecUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.smu.Lock()
	s, st, on, dns := m.sess, m.state, m.execOn, slices.Clone(m.execDNS)
	m.smu.Unlock()
	if st != Armed || s == nil || s.tun == nil || !s.ks() {
		return nil, ErrExecNotArmed
	}
	if on { // already prepared: nothing to redo
		return append([]string{}, dns...), nil
	}
	dns = slices.Clone(s.p.DNS.Servers)
	if d, ok := s.tun.(Diagnoser); ok {
		if p := d.Diag().DNS.Servers; len(p) > 0 {
			dns = slices.Clone(p)
		}
	}
	base := Spec{Profile: s.p, Iface: s.iface, Endpoints: s.eps}
	// Rules first: the namespace must never exist without its firewall.
	if err := m.FW.Arm(Spec{Profile: s.p, Iface: s.iface, Endpoints: s.eps, ExecIface: ExecIface}); err != nil {
		m.emit("error", "exec: "+err.Error())
		return nil, err
	}
	if err := m.Exec.Setup(s.iface, dns); err != nil {
		if terr := m.execTeardown(); terr != nil { // cannot remove it: lock (rules keep vpte0 dropped), no re-arm
			return nil, m.lockFail(s, errors.Join(err, terr))
		}
		if aerr := m.FW.Arm(base); aerr != nil { // cannot restore the plain rules: lock for real
			return nil, m.lockFail(s, errors.Join(err, aerr))
		}
		m.emit("error", "exec: "+err.Error())
		return nil, err
	}
	m.smu.Lock()
	m.execOn, m.execDNS = true, slices.Clone(dns)
	m.smu.Unlock()
	return append([]string{}, dns...), nil
}

func (m *Manager) Down() error {
	m.gen.Add(1)
	m.smu.Lock()
	if m.sess != nil {
		m.sess.stop() // unblock a reconnection loop before waiting for mu
	}
	if m.upCancel != nil {
		m.upCancel() // and a connection in progress
	}
	m.smu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.smu.Lock()
	s, st := m.sess, m.state
	m.smu.Unlock()
	if s == nil && st != Locked {
		return nil
	}
	if s != nil {
		s.stop()
		if s.tun != nil {
			s.closing.Store(true)
			if err := s.tun.Down(); err != nil {
				s.closing.Store(false)
				return m.lockFail(s, err)
			}
		}
	}
	// Before the table disappears: the namespace must never get a route out. If it cannot be removed,
	// stay locked (never disarm over a live namespace) and say so.
	if err := m.execTeardown(); err != nil {
		err = fmt.Errorf("exec namespace not removed, staying locked: %w", err)
		if s == nil {
			return m.fail(Locked, nil, err)
		}
		return m.lockFail(s, err)
	}
	if err := m.FW.Disarm(); err != nil {
		if s == nil {
			return m.fail(Locked, nil, err)
		}
		return m.lockFail(s, err)
	}
	m.removeMarker()
	m.emitDown(s)
	return nil
}

func (m *Manager) emitDown(s *session) {
	m.set(Disarmed, nil)
	if m.Bus != nil {
		e := events.Event{State: Disarmed, Kind: "down"}
		if s != nil {
			e.Profile = s.p.ID
		}
		m.Bus.Publish(e)
	}
}

// Persisted is the content of state.json; never contains secrets.
type Persisted struct {
	Profile string     `json:"profile"`
	State   string     `json:"state"`
	Iface   string     `json:"iface"`
	LHOST   string     `json:"lhost"`
	LHOST6  string     `json:"lhost6,omitempty"`
	PID     int        `json:"pid"`
	Since   *time.Time `json:"since"`
	Updated time.Time  `json:"updated"`
}

func Load(path string) (*Persisted, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Persisted
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func writeAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*") // created 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil { // the marker must survive a power loss: it drives --restore-lock
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
