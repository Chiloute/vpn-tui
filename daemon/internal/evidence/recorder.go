package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"net/netip"

	"filippo.io/age"
	"github.com/google/nftables"
)

// Settings mirrors profile.Evidence (profile imports this package, so it cannot be imported here).
type Settings struct {
	FullPayload   bool
	Recipients    []string
	RotateMinutes int
	RotateMB      int
	MaxMB         int
}

// RecorderConfig configures one recording session.
type RecorderConfig struct {
	Root     string // e.g. /var/lib/vpn-tui/evidence
	Profile  string
	Settings Settings
	Iface    string
	Scope    []netip.Prefix
	Exclude  []netip.Prefix
	LHOST4   netip.Addr
	LHOST6   netip.Addr

	TcpdumpBin string
	Now        func() time.Time
	OnEvent    func(kind, detail string)
	OnError    func(msg string)

	// tests only
	recipients  []age.Recipient
	maxBytes    int64
	rotateEvery time.Duration
	startFlows  func(ctx context.Context, o FlowOpts) (stop func(), err error)
	blockedFn   func(ctx context.Context, o BlockedOpts)
}

// Status is what the daemon reports to clients.
type Status struct {
	Recording bool
	Dir       string
	LastError string
}

// Names duplicated from package nft (which imports this package); nft's tests check they match.
const (
	NftTable           = "vpn_tui"
	CounterScope       = "ev_blocked_scope"
	CounterForbidden   = "ev_blocked_forbidden"
	kindFlows          = "flows"
	sessionTimeFormat  = "20060102T150405Z"
	flowFileTimeFormat = "20060102T150405"
)

var stopDeadline = 30 * time.Second

type stage struct {
	s     Sealed
	moved bool
}

// Recorder runs a capture, a flow log and the blocked counters, and seals every file they close.
type Recorder struct {
	c                  RecorderConfig
	session            string
	raw                string
	recips             []age.Recipient
	maxB               int64
	cp                 *Capture
	cancel             context.CancelFunc
	meta               map[string]Meta
	wake               chan struct{}
	sealDone, feedDone chan struct{}

	mu        sync.Mutex // everything below
	pending   []string
	failed    []string
	stuck     map[string]stage
	total     int64
	capDone   bool
	flowsDone bool
	quotaHit  bool
	recording bool
	lastErr   string
	stopFlows func()
	stopWait  sync.WaitGroup // blocked counters
	flowFile  *os.File
	flowErr   bool
	stopOnce  sync.Once
}

func (r *Recorder) now() time.Time {
	if r.c.Now != nil {
		return r.c.Now()
	}
	return time.Now()
}

func (r *Recorder) fail(msg string) {
	r.mu.Lock()
	r.lastErr = msg
	r.mu.Unlock()
	if r.c.OnError != nil {
		r.c.OnError(msg)
	}
}

func profileUsage(dir string) (n int64) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		fs, _ := os.ReadDir(filepath.Join(dir, e.Name()))
		for _, f := range fs {
			if info, err := f.Info(); err == nil && f.Type().IsRegular() && strings.HasSuffix(f.Name(), ".age") {
				n += info.Size()
			}
		}
	}
	return n
}

func mkdirMode(p string, perm os.FileMode) error {
	if err := os.Mkdir(p, perm); err != nil {
		return err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	if fi.Mode().Perm() != perm { // umask: keep a setgid bit inherited from the parent
		return os.Chmod(p, perm|fi.Mode()&os.ModeSetgid)
	}
	return nil
}

// Start creates the session directory and starts capture, flow log and blocked counters.
func Start(ctx context.Context, cfg RecorderConfig) (*Recorder, error) {
	if cfg.Profile == "" || strings.ContainsAny(cfg.Profile, "/\x00") || cfg.Profile == "." || cfg.Profile == ".." {
		return nil, fmt.Errorf("invalid profile name %q", cfg.Profile)
	}
	r := &Recorder{c: cfg, stuck: map[string]stage{}, wake: make(chan struct{}, 1), meta: map[string]Meta{},
		sealDone: make(chan struct{}), feedDone: make(chan struct{})}
	r.recips = cfg.recipients
	if r.recips == nil {
		var err error
		if r.recips, err = ParseRecipients(cfg.Settings.Recipients); err != nil {
			return nil, err
		}
	}
	r.maxB = int64(cfg.Settings.MaxMB) << 20
	if cfg.maxBytes > 0 {
		r.maxB = cfg.maxBytes
	}
	pdir := filepath.Join(cfg.Root, cfg.Profile)
	if _, err := RecoverOrphans(cfg.Root, cfg.Profile, r.recips, cfg.OnError); err != nil {
		return nil, fmt.Errorf("recovering previous sessions: %w", err)
	}
	r.total = profileUsage(pdir)
	if r.total >= r.maxB {
		return nil, fmt.Errorf("evidence quota reached for profile %q (%d of %d bytes)", cfg.Profile, r.total, r.maxB)
	}
	start := r.now().UTC()
	if err := os.MkdirAll(pdir, 0o750); err != nil {
		return nil, err
	}
	for i := 1; ; i++ {
		r.session = filepath.Join(pdir, start.Format(sessionTimeFormat))
		if i > 1 {
			r.session += "-" + strconv.Itoa(i)
		}
		err := mkdirMode(r.session, 0o750)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || i >= 1000 {
			return nil, err
		}
	}
	r.raw = filepath.Join(r.session, ".raw")
	ok := false
	defer func() {
		if !ok {
			r.cancelAll()
			os.RemoveAll(r.session)
		}
	}()
	if err := mkdirMode(r.raw, 0o700); err != nil {
		return nil, err
	}

	filter, err := BuildFilter(cfg.Scope, cfg.Exclude)
	if err != nil {
		return nil, err
	}
	snap := 256
	if cfg.Settings.FullPayload {
		snap = 0
	}
	var lhost []string
	for _, a := range []netip.Addr{cfg.LHOST4, cfg.LHOST6} {
		if a.IsValid() {
			lhost = append(lhost, a.String())
		}
	}
	base := Meta{Snaplen: snap, TcpdumpVersion: tcpdumpVersion(cfg.TcpdumpBin), Profile: cfg.Profile,
		LHost: strings.Join(lhost, ","), Start: start}
	r.meta[kindScope] = withCapture(base, cfg.Iface, filter)
	r.meta[kindBlocked] = withCapture(base, fmt.Sprintf("nflog:%d", NflogGroup), "")
	fm := base
	fm.Snaplen = 0
	r.meta[kindFlows] = fm

	var rctx context.Context
	rctx, r.cancel = context.WithCancel(ctx)
	r.cp, err = New(Config{Bin: cfg.TcpdumpBin, Iface: cfg.Iface, CIDRs: cfg.Scope, Exclude: cfg.Exclude, Dir: r.raw,
		Full: cfg.Settings.FullPayload, RotateMinutes: cfg.Settings.RotateMinutes, RotateMB: cfg.Settings.RotateMB,
		OnError: r.fail})
	if err != nil {
		return nil, err
	}
	if err = r.cp.Start(rctx); err != nil {
		return nil, err
	}
	fo := FlowOpts{Scope: cfg.Scope, Exclude: cfg.Exclude, LHOST4: cfg.LHOST4, LHOST6: cfg.LHOST6, Writer: r.writeLine}
	startFlows := cfg.startFlows
	if startFlows == nil {
		startFlows = func(ctx context.Context, o FlowOpts) (func(), error) {
			f := &FlowLog{}
			return f.Stop, f.Start(ctx, o)
		}
	}
	if r.stopFlows, err = startFlows(rctx, fo); err != nil {
		r.cp.Stop()
		return nil, err
	}
	bf := cfg.blockedFn
	if bf == nil {
		bf = BlockedCounters
	}
	bo := BlockedOpts{Family: nftables.TableFamilyINet, Table: NftTable, Counters: []string{CounterScope, CounterForbidden}, Writer: r.writeLine}
	r.stopWait.Add(1)
	go func() { defer r.stopWait.Done(); bf(rctx, bo) }()

	every := cfg.rotateEvery
	if every <= 0 {
		every = time.Duration(cfg.Settings.RotateMinutes) * time.Minute
	}
	if every > 0 {
		r.stopWait.Add(1)
		go func() {
			defer r.stopWait.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-rctx.Done():
					return
				case <-t.C:
					r.rotateFlows()
				}
			}
		}()
	}
	go r.feed()
	go r.sealLoop()
	r.mu.Lock()
	r.recording = true
	r.mu.Unlock()
	ok = true
	return r, nil
}

func (r *Recorder) cancelAll() {
	if r.cancel != nil {
		r.cancel()
	}
	if r.cp != nil {
		r.cp.Stop()
	}
	if r.stopFlows != nil {
		r.stopFlows()
	}
	r.stopWait.Wait()
}

func withCapture(m Meta, iface, filter string) Meta {
	m.Iface, m.Filter = iface, filter
	return m
}

func tcpdumpVersion(bin string) string {
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("tcpdump"); err != nil {
			return ""
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, bin, "--version").CombinedOutput() // tcpdump prints its version on stderr
	return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
}

// writeLine is the flow log writer: one JSONL line in the current flows file.
func (r *Recorder) writeLine(l Line) {
	if l.T == "" {
		l.T = r.now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(l)
	if err == nil {
		b = append(b, '\n')
		r.mu.Lock()
		if r.flowFile == nil && !r.flowsDone {
			name := "flows-" + r.now().UTC().Format(flowFileTimeFormat) + ".jsonl"
			r.flowFile, err = os.OpenFile(filepath.Join(r.raw, name), os.O_WRONLY|os.O_APPEND|os.O_CREATE|oNofollow, 0o600)
		}
		if err == nil && r.flowFile != nil {
			_, err = r.flowFile.Write(b)
		}
		bad := err != nil && !r.flowErr
		r.flowErr = err != nil
		r.mu.Unlock()
		if bad {
			r.fail("flow log write failed: " + err.Error())
		}
		return
	}
	r.fail("flow log encode failed: " + err.Error())
}

// rotateFlows closes the current flows file and queues it for sealing.
func (r *Recorder) rotateFlows() {
	r.mu.Lock()
	if f := r.flowFile; f != nil {
		r.flowFile = nil
		if err := f.Sync(); err == nil {
			err = f.Close()
		} else {
			f.Close()
		}
		r.pending = append(r.pending, f.Name())
	}
	r.mu.Unlock()
	r.poke()
}

func (r *Recorder) poke() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *Recorder) feed() {
	defer close(r.feedDone)
	for p := range r.cp.Closed() {
		r.mu.Lock()
		r.pending = append(r.pending, p)
		r.mu.Unlock()
		r.poke()
	}
	r.mu.Lock()
	r.capDone = true
	r.mu.Unlock()
	r.poke()
}

func (r *Recorder) sealLoop() {
	defer close(r.sealDone)
	for range r.wake {
		r.mu.Lock()
		work := append(r.failed, r.pending...)
		r.failed, r.pending = nil, nil
		r.mu.Unlock()
		for _, p := range work {
			r.sealOne(p)
		}
		r.mu.Lock()
		done := r.capDone && r.flowsDone && len(r.pending) == 0
		r.mu.Unlock()
		if done {
			return
		}
	}
}

func (r *Recorder) sealOne(path string) {
	r.mu.Lock()
	st, resumed := r.stuck[path]
	r.mu.Unlock()
	name := filepath.Base(path)
	kind := strings.SplitN(name, "-", 2)[0]
	retry := func(err error) {
		r.mu.Lock()
		r.stuck[path] = st
		r.failed = append(r.failed, path)
		r.mu.Unlock()
		r.fail(fmt.Sprintf("evidence: cannot seal %s (kept, retried at next rotation): %v", name, err))
	}
	if !resumed {
		s, err := Seal(path, kind, r.recips)
		if err != nil {
			retry(err)
			return
		}
		st = stage{s: s}
	}
	if !st.moved {
		dst := filepath.Join(r.session, st.s.File)
		if err := os.Rename(path+".age", dst); err != nil {
			retry(err)
			return
		}
		_ = syncDir(r.raw)
		_ = syncDir(r.session)
		st.moved = true
	}
	m := r.meta[kind]
	m.End = st.s.ClosedAt
	if err := AppendManifest(r.session, Entry{Event: "sealed", Sealed: st.s, Meta: m}); err != nil {
		retry(err)
		return
	}
	r.mu.Lock()
	delete(r.stuck, path)
	r.total += st.s.Bytes
	hit := r.total >= r.maxB && !r.quotaHit
	if hit {
		r.quotaHit = true
		r.recording = false
	}
	r.mu.Unlock()
	if r.c.OnEvent != nil {
		r.c.OnEvent("evidence", fmt.Sprintf("file=%s kind=%s sha256_plain=%s sha256_sealed=%s bytes=%d",
			st.s.File, st.s.Kind, st.s.SHA256Plain, st.s.SHA256Sealed, st.s.Bytes))
	}
	if hit {
		r.fail("evidence quota reached")
		go r.cp.Stop()
	}
}

// Status reports whether the session is recording.
func (r *Recorder) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Status{Recording: r.recording, Dir: r.session, LastError: r.lastErr}
}

// Stop ends the session, seals what remains and writes the "stopped" manifest line. It is idempotent
// and gives up after 30 s, reporting the files left unsealed.
func (r *Recorder) Stop() {
	r.stopOnce.Do(r.stop)
}

func (r *Recorder) stop() {
	deadline := time.After(stopDeadline)
	timedOut := false
	wait := func(ch <-chan struct{}) {
		if timedOut {
			return
		}
		select {
		case <-ch:
		case <-deadline:
			timedOut = true
		}
	}
	r.mu.Lock()
	r.recording = false
	r.mu.Unlock()

	r.cp.Stop()
	wait(r.feedDone)
	r.cancel()
	if r.stopFlows != nil {
		r.stopFlows()
	}
	bc := make(chan struct{})
	go func() { r.stopWait.Wait(); close(bc) }() // blocked counters and flow rotation end with the context
	wait(bc)
	r.rotateFlows()
	r.mu.Lock()
	r.flowsDone = true
	r.mu.Unlock()
	r.poke()
	wait(r.sealDone)

	if timedOut {
		r.fail("evidence: stop timed out after " + stopDeadline.String())
	}
	end := r.now().UTC()
	m := r.meta[kindScope]
	m = withCapture(m, "", "")
	m.End = end
	if err := AppendManifest(r.session, Entry{Event: "stopped", Meta: m}); err != nil {
		r.fail("evidence: manifest stopped line: " + err.Error())
	}
	if left := r.unsealed(); len(left) > 0 {
		r.fail("evidence: unsealed files left in " + r.raw + ": " + strings.Join(left, ", "))
	}
}

func (r *Recorder) unsealed() (out []string) {
	ents, _ := os.ReadDir(r.raw)
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return
}

// PurgeAll applies each profile's retention (pcap days, flow days) under root/<profile>.
func PurgeAll(root string, now time.Time, retention map[string][2]int) (removed []string, err error) {
	var errs []error
	for p, d := range retention {
		if p == "" || strings.ContainsAny(p, "/\x00") || p == "." || p == ".." {
			errs = append(errs, fmt.Errorf("invalid profile name %q", p))
			continue
		}
		dir := filepath.Join(root, p)
		if _, e := os.Lstat(dir); errors.Is(e, os.ErrNotExist) {
			continue
		}
		rm, e := Purge(dir, now, d[0], d[1])
		removed = append(removed, rm...)
		if e != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, e))
		}
	}
	return removed, errors.Join(errs...)
}

// RecoverOrphans seals what a crashed daemon left in root/profile/*/.raw: plaintext files are sealed,
// finished .age files are moved to their session dir, each with a "recovered" manifest line.
// On failure the plaintext is kept and onError is told; nothing is ever deleted except a stale .age
// that sits next to its still-present plaintext (it may be incomplete).
func RecoverOrphans(root, profile string, recipients []age.Recipient, onError func(string)) (sealed []string, err error) {
	if profile == "" || strings.ContainsAny(profile, "/\x00") || profile == "." || profile == ".." {
		return nil, fmt.Errorf("invalid profile name %q", profile)
	}
	pdir := filepath.Join(root, profile)
	sessions, rerr := os.ReadDir(pdir)
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			return nil, nil
		}
		return nil, rerr
	}
	report := func(m string) {
		if onError != nil {
			onError(m)
		}
	}
	for _, se := range sessions {
		if !se.IsDir() {
			continue
		}
		session := filepath.Join(pdir, se.Name())
		raw := filepath.Join(session, ".raw")
		files, rerr := os.ReadDir(raw)
		if rerr != nil {
			continue
		}
		names := map[string]bool{}
		for _, f := range files {
			names[f.Name()] = true
		}
		for _, f := range files {
			name := f.Name()
			kind := strings.SplitN(name, "-", 2)[0]
			if !f.Type().IsRegular() || (kind != kindScope && kind != kindBlocked && kind != kindFlows) {
				continue
			}
			p := filepath.Join(raw, name)
			var s Sealed
			var e error
			if base, isAge := strings.CutSuffix(name, ".age"); isAge {
				if names[base] {
					continue // plaintext still there: handled (and the stale .age replaced) on its own entry
				}
				s, e = describeAge(p, kind)
			} else {
				if names[name+".age"] {
					if e = os.Remove(p + ".age"); e != nil {
						report(fmt.Sprintf("evidence: recover %s: %v", p, e))
						continue
					}
				}
				s, e = Seal(p, kind, recipients)
			}
			if e == nil {
				e = finishRecovered(raw, session, profile, s)
			}
			if e != nil {
				report(fmt.Sprintf("evidence: recover %s (kept): %v", p, e))
				continue
			}
			sealed = append(sealed, filepath.Join(session, s.File))
		}
	}
	return sealed, nil
}

func describeAge(p, kind string) (Sealed, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return Sealed{}, err
	}
	sum := sha256.Sum256(b)
	return Sealed{File: filepath.Base(p), Kind: kind, SHA256Sealed: hex.EncodeToString(sum[:]), Bytes: int64(len(b)), ClosedAt: time.Now().UTC()}, nil
}

func finishRecovered(raw, session, profile string, s Sealed) error {
	dst := filepath.Join(session, s.File)
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%s already exists", dst)
	}
	if err := os.Rename(filepath.Join(raw, s.File), dst); err != nil {
		return err
	}
	_ = syncDir(raw)
	_ = syncDir(session)
	return AppendManifest(session, Entry{Event: "recovered", Sealed: s, Meta: Meta{Profile: profile, End: s.ClosedAt}})
}
