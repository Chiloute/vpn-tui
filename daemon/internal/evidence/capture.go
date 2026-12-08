package evidence

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// NflogGroup is the NFLOG group used by the nft log rules for blocked attempts.
const NflogGroup = 7351

const (
	kindScope   = "scope"
	kindBlocked = "blocked"
)

var (
	stopGrace  = 3 * time.Second
	baseBack   = time.Second
	maxBack    = 30 * time.Second
	pollEvery  = time.Second
	ifaceRe    = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	pcapNameRe = regexp.MustCompile(`^(scope|blocked)-(\d{8}T\d{6})\.pcap(\d*)$`)
)

func checkPrefix(p netip.Prefix) error {
	if !p.IsValid() || p.Addr().Zone() != "" || p.Addr().Is4In6() || p != p.Masked() {
		return fmt.Errorf("invalid or non-canonical prefix %v", p)
	}
	return nil
}

func netList(ps []netip.Prefix) (string, error) {
	parts := make([]string, len(ps))
	for i, p := range ps {
		if err := checkPrefix(p); err != nil {
			return "", err
		}
		parts[i] = "net " + p.String()
	}
	return "(" + strings.Join(parts, " or ") + ")", nil
}

// BuildFilter returns the tcpdump BPF filter "(net A or net B) and not (net X)".
// Only validated canonical prefixes enter the string; `net` handles both IPv4 and IPv6.
func BuildFilter(cidrs, exclude []netip.Prefix) (string, error) {
	if len(cidrs) == 0 {
		return "", errors.New("empty scope")
	}
	f, err := netList(cidrs)
	if err != nil || len(exclude) == 0 {
		return f, err
	}
	x, err := netList(exclude)
	return f + " and not " + x, err
}

// Opts describes one tcpdump process.
type Opts struct {
	Kind           string // "scope" or "blocked"
	Iface          string // scope only: tunnel interface
	CIDRs, Exclude []netip.Prefix
	Dir            string // absolute, no ".." and no "%" (strftime)
	Full           bool   // -s 0 instead of -s 256
	RotateSec      int
	RotateMB       int
}

// Args builds the tcpdump argv (without the binary). -Z root keeps tcpdump from dropping privileges (it could not write the root-only dir).
func Args(o Opts) ([]string, error) {
	if !filepath.IsAbs(o.Dir) || strings.Contains(o.Dir, "%") || strings.ContainsRune(o.Dir, 0) {
		return nil, fmt.Errorf("invalid capture dir %q", o.Dir)
	}
	for _, s := range strings.Split(o.Dir, "/") {
		if s == ".." {
			return nil, fmt.Errorf("invalid capture dir %q", o.Dir)
		}
	}
	if o.RotateSec <= 0 || o.RotateMB <= 0 {
		return nil, errors.New("rotation bounds must be positive")
	}
	snap := "256"
	if o.Full {
		snap = "0"
	}
	var iface, filter string
	switch o.Kind {
	case kindScope:
		if !ifaceRe.MatchString(o.Iface) {
			return nil, fmt.Errorf("invalid interface %q", o.Iface)
		}
		iface = o.Iface
		var err error
		if filter, err = BuildFilter(o.CIDRs, o.Exclude); err != nil {
			return nil, err
		}
	case kindBlocked:
		iface = "nflog:" + strconv.Itoa(NflogGroup)
	default:
		return nil, fmt.Errorf("unknown kind %q", o.Kind)
	}
	a := []string{"-i", iface, "-n", "-U", "-Z", "root", "-s", snap, "-G", strconv.Itoa(o.RotateSec), "-C", strconv.Itoa(o.RotateMB),
		"-w", filepath.Join(o.Dir, o.Kind+"-%Y%m%dT%H%M%S.pcap")}
	if filter != "" {
		a = append(a, filter)
	}
	return a, nil
}

// Config configures a Capture.
type Config struct {
	Bin            string // exec.LookPath("tcpdump") if empty
	Iface          string
	CIDRs, Exclude []netip.Prefix
	Dir            string // keep it root-only (0700): tcpdump creates files with the umask
	Full           bool
	RotateMinutes  int
	RotateMB       int
	OnError        func(msg string) // tcpdump died outside Stop (it is restarted with backoff)
	rotateSec      int              // tests only: overrides RotateMinutes
}

// Capture supervises the scope and blocked tcpdump processes.
// The consumer of Closed should drain it until it is closed; if it does not, paths wait in memory.
type Capture struct {
	c        Config
	args     map[string][]string
	mu       sync.Mutex // pids, stopping
	pids     map[string]int
	stopping bool
	scanMu   sync.Mutex // emitted + queue
	emitted  map[string]bool
	queue    []string   // closed paths not yet handed to the consumer (unbounded: Stop never blocks on it)
	qdone    bool       // no more paths will be queued
	qcond    *sync.Cond // on scanMu
	closed   chan string
	dead     chan struct{}
	quit     chan struct{}
	wg       sync.WaitGroup
	stopOnce sync.Once
}

// New validates the configuration and builds both argument vectors.
func New(c Config) (*Capture, error) {
	cp := &Capture{c: c, args: map[string][]string{}, pids: map[string]int{}, emitted: map[string]bool{},
		closed: make(chan string), dead: make(chan struct{}), quit: make(chan struct{})}
	for _, k := range []string{kindScope, kindBlocked} {
		sec := c.RotateMinutes * 60
		if c.rotateSec > 0 {
			sec = c.rotateSec
		}
		a, err := Args(Opts{Kind: k, Iface: c.Iface, CIDRs: c.CIDRs, Exclude: c.Exclude, Dir: c.Dir, Full: c.Full,
			RotateSec: sec, RotateMB: c.RotateMB})
		if err != nil {
			return nil, err
		}
		cp.args[k] = a
	}
	cp.qcond = sync.NewCond(&cp.scanMu)
	go cp.pump()
	return cp, nil
}

// pump hands queued paths to Closed, then closes it once Stop has flushed.
func (cp *Capture) pump() {
	cp.scanMu.Lock()
	for {
		for len(cp.queue) == 0 && !cp.qdone {
			cp.qcond.Wait()
		}
		if len(cp.queue) == 0 {
			cp.scanMu.Unlock()
			close(cp.closed)
			return
		}
		p := cp.queue[0]
		cp.queue = cp.queue[1:]
		cp.scanMu.Unlock()
		cp.closed <- p
		cp.scanMu.Lock()
	}
}

// Closed emits the path of each finished pcap file once; it is closed after Stop.
func (cp *Capture) Closed() <-chan string { return cp.closed }

// Dead is closed once everything is stopped.
func (cp *Capture) Dead() <-chan struct{} { return cp.dead }

func (cp *Capture) onError(msg string) {
	slog.Error("tcpdump", "err", msg)
	if cp.c.OnError != nil {
		cp.c.OnError(msg)
	}
}

// launch starts one tcpdump; the returned channel yields its exit status.
func (cp *Capture) launch(kind string) (<-chan error, error) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.stopping {
		return nil, errors.New("stopping")
	}
	cmd := exec.Command(cp.c.Bin, cp.args[kind]...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	// Pdeathsig: tcpdump must not outlive the daemon. It fires when the OS thread that forked it dies, not the
	// process; Go keeps unlocked threads alive, and RecoverOrphans seals whatever a hard kill leaves.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	cp.pids[kind] = cmd.Process.Pid
	exit := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 0, 4096), 64<<10)
		for sc.Scan() {
			slog.Info("tcpdump", "kind", kind, "line", sc.Text())
		}
		exit <- cmd.Wait()
	}()
	return exit, nil
}

// Start launches both tcpdump processes; it fails if either cannot start. Cancelling ctx stops the capture.
func (cp *Capture) Start(ctx context.Context) error {
	if cp.c.Bin == "" {
		bin, err := exec.LookPath("tcpdump")
		if err != nil {
			return err
		}
		cp.c.Bin = bin
	}
	if fi, err := os.Stat(cp.c.Dir); err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("capture dir %q must be an existing directory with mode 0700 or stricter", cp.c.Dir)
	}
	exits := map[string]<-chan error{}
	for _, k := range []string{kindScope, kindBlocked} {
		e, err := cp.launch(k)
		if err != nil {
			cp.Stop()
			return fmt.Errorf("tcpdump %s: %w", k, err)
		}
		exits[k] = e
	}
	for k, e := range exits {
		cp.wg.Add(1)
		go cp.supervise(k, e)
	}
	cp.wg.Add(1)
	go cp.poll()
	go func() {
		select {
		case <-ctx.Done():
			cp.Stop()
		case <-cp.dead:
		}
	}()
	return nil
}

func (cp *Capture) supervise(kind string, exit <-chan error) {
	defer cp.wg.Done()
	back := baseBack
	for {
		began := time.Now()
		err := <-exit
		cp.mu.Lock()
		delete(cp.pids, kind)
		stopping := cp.stopping
		cp.mu.Unlock()
		cp.scan(kind, true) // the process is gone: every file of this kind is closed
		if stopping {
			return
		}
		cp.onError(fmt.Sprintf("tcpdump %s exited: %v", kind, err))
		if time.Since(began) > maxBack {
			back = baseBack
		}
		for {
			select {
			case <-cp.quit:
				return
			case <-time.After(back):
			}
			if back *= 2; back > maxBack {
				back = maxBack
			}
			var lerr error
			if exit, lerr = cp.launch(kind); lerr == nil {
				break
			}
			if cp.isStopping() {
				return
			}
			cp.onError(fmt.Sprintf("tcpdump %s restart failed: %v", kind, lerr))
		}
	}
}

func (cp *Capture) isStopping() bool {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return cp.stopping
}

func (cp *Capture) poll() {
	defer cp.wg.Done()
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	for {
		select {
		case <-cp.quit:
			return
		case <-t.C:
			cp.scan(kindScope, false)
			cp.scan(kindBlocked, false)
		}
	}
}

// scan emits the closed files of one kind: all but the newest, or all of them when the process is gone.
// Order is by timestamp, then by the numeric suffix tcpdump adds with -C.
func (cp *Capture) scan(kind string, all bool) {
	ents, err := os.ReadDir(cp.c.Dir)
	if err != nil {
		return
	}
	type f struct {
		name, ts string
		n        int
	}
	var fs []f
	for _, e := range ents {
		if m := pcapNameRe.FindStringSubmatch(e.Name()); m != nil && m[1] == kind {
			n, _ := strconv.Atoi(m[3])
			fs = append(fs, f{e.Name(), m[2], n})
		}
	}
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].ts != fs[j].ts {
			return fs[i].ts < fs[j].ts
		}
		return fs[i].n < fs[j].n
	})
	if !all && len(fs) > 0 {
		fs = fs[:len(fs)-1]
	}
	cp.scanMu.Lock()
	defer cp.scanMu.Unlock()
	for _, x := range fs {
		if p := filepath.Join(cp.c.Dir, x.name); !cp.emitted[p] {
			cp.emitted[p] = true
			cp.queue = append(cp.queue, p)
		}
	}
	cp.qcond.Signal()
}

// Stop sends SIGTERM to both process groups, SIGKILL after the grace period, flushes the remaining
// files to Closed, then closes Dead (Closed once its queue is drained). Idempotent and never blocked by the consumer.
func (cp *Capture) Stop() {
	cp.stopOnce.Do(func() {
		cp.mu.Lock()
		cp.stopping = true
		close(cp.quit)
		cp.signal(syscall.SIGTERM)
		cp.mu.Unlock()
		done := make(chan struct{})
		go func() { cp.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(stopGrace):
			cp.mu.Lock()
			cp.signal(syscall.SIGKILL)
			cp.mu.Unlock()
			<-done
		}
		cp.scan(kindScope, true)
		cp.scan(kindBlocked, true)
		cp.scanMu.Lock()
		cp.qdone = true
		cp.scanMu.Unlock()
		cp.qcond.Signal()
		close(cp.dead)
	})
}

func (cp *Capture) signal(sig syscall.Signal) {
	for _, pid := range cp.pids {
		syscall.Kill(-pid, sig)
	}
}
