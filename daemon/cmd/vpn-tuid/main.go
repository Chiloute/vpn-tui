// Command vpn-tuid is the privileged VPN daemon.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/dns"
	"github.com/Chiloute/vpn-tui/daemon/internal/driver"
	"github.com/Chiloute/vpn-tui/daemon/internal/events"
	"github.com/Chiloute/vpn-tui/daemon/internal/evidence"
	"github.com/Chiloute/vpn-tui/daemon/internal/health"
	"github.com/Chiloute/vpn-tui/daemon/internal/isolate"
	"github.com/Chiloute/vpn-tui/daemon/internal/kernel"
	"github.com/Chiloute/vpn-tui/daemon/internal/nft"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/daemon/internal/rpc"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
	"golang.org/x/sys/unix"
)

var version = "dev"

func main() {
	socket := flag.String("socket", "/run/vpn-tui/vpn-tuid.sock", "unix socket path (ignored under systemd activation)")
	group := flag.String("group", "vpn-tui", "group allowed to connect")
	idle := flag.Duration("idle-timeout", 60*time.Second, "exit after this long without connection")
	stateDir := flag.String("state-dir", "/var/lib/vpn-tui", "state directory (profiles live in <state-dir>/profiles)")
	runDir := flag.String("run-dir", "/run/vpn-tui", "runtime directory (state.json, openvpn runtime files; created 0700)")
	cacheDir := flag.String("cache-dir", "/var/cache/vpn-tui", "cache directory (events.jsonl journal)")
	openvpn := flag.String("openvpn", "", "openvpn binary (default: looked up in PATH)")
	ovpnUser := flag.String("ovpn-user", "nobody", "user openvpn drops to (empty: no drop)")
	ovpnGroup := flag.String("ovpn-group", "nogroup", "group openvpn drops to (empty: no drop)")
	connTimeout := flag.Duration("connect-timeout", 60*time.Second, "openvpn connection timeout")
	maxAttempts := flag.Int("reconnect-max-attempts", 10, "reconnection attempts before staying locked")
	maxBackoff := flag.Duration("reconnect-max-backoff", 60*time.Second, "cap of the reconnection backoff")
	hsTimeout := flag.Duration("handshake-timeout", 180*time.Second, "WireGuard: tunnel considered dead after this long without handshake")
	marker := flag.String("marker", "", "armed marker file (default <state-dir>/armed.json)")
	journalAge := flag.Duration("journal-max-age", 168*time.Hour, "events journal retention")
	panicOff := flag.Bool("panic-off", false, "tear everything down (firewall, tunnel, markers) and exit; needs no daemon")
	restoreLock := flag.Bool("restore-lock", false, "oneshot at boot: re-apply the kill switch lock if the armed marker exists, then exit")
	resolvectl := flag.String("resolvectl", "", "resolvectl binary (default: looked up in PATH; none found: profile DNS disabled)")
	resolvconf := flag.String("resolvconf", "", "resolvconf binary (default: looked up in PATH; fallback when resolvectl is unusable)")
	egressURL := flag.String("egress-url", "", "URL answering the caller's public IP (<= 64 bytes), fetched through the tunnel when a profile records egress; host must be an IP literal; empty: disabled")
	tcpdump := flag.String("tcpdump", "", "tcpdump binary for evidence recording (default: looked up in PATH; none found: profiles with evidence.enabled cannot go up)")
	evDir := flag.String("evidence-dir", "", "evidence directory (default <state-dir>/evidence)")
	verifyJ := flag.Bool("verify-journal", false, "check the events journal hash chain (uses --cache-dir); exit 1 at the first altered line")
	ver := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *ver {
		fmt.Println(version)
		return
	}
	if err := validateEgressURL(*egressURL); err != nil {
		slog.Error("vpn-tuid", "err", err)
		os.Exit(1)
	}
	if *marker == "" {
		*marker = filepath.Join(*stateDir, "armed.json")
	}
	if *resolvectl == "" {
		*resolvectl, _ = exec.LookPath("resolvectl") // empty: DNS disabled, warned at Up if a profile needs it
	}
	if *resolvconf == "" {
		*resolvconf, _ = exec.LookPath("resolvconf")
	}
	if *tcpdump == "" {
		*tcpdump, _ = exec.LookPath("tcpdump")
	}
	if *evDir == "" {
		*evDir = filepath.Join(*stateDir, "evidence")
	}
	o := opts{tcpdump: *tcpdump, evidenceDir: *evDir, resolvectl: *resolvectl, resolvconf: *resolvconf, socket: *socket, group: *group, stateDir: *stateDir, runDir: *runDir, cacheDir: *cacheDir, openvpn: *openvpn,
		ovpnUser: *ovpnUser, ovpnGroup: *ovpnGroup, marker: *marker, connTimeout: *connTimeout, idle: *idle,
		maxBackoff: *maxBackoff, hsTimeout: *hsTimeout, journalAge: *journalAge, maxAttempts: *maxAttempts, egressURL: *egressURL}
	var err error
	switch {
	case *panicOff:
		err = panicOffCmd(o, os.Stdout)
	case *verifyJ:
		err = verifyJournalCmd(o, os.Stdout)
	case *restoreLock:
		err = restoreLockCmd(o)
	default:
		err = run(o)
	}
	if err != nil {
		slog.Error("vpn-tuid", "err", err)
		os.Exit(1)
	}
}

type opts struct {
	resolvectl, resolvconf, socket, group, stateDir, runDir, cacheDir, openvpn, ovpnUser, ovpnGroup, marker, egressURL, tcpdump, evidenceDir string
	connTimeout, idle, maxBackoff, hsTimeout, journalAge                                                                                     time.Duration
	maxAttempts                                                                                                                              int
}

func (o opts) journal() string { return filepath.Join(o.cacheDir, "events.jsonl") }

// manager builds the Manager shared by the daemon and --restore-lock.
func (o opts) manager(store *profile.Store, be dns.Backend) *state.Manager {
	m := &state.Manager{
		Drivers: map[string]state.Driver{
			profile.TypeWireGuard: driver.WireGuard{Store: store, HandshakeTimeout: o.hsTimeout, DNS: be},
			profile.TypeOpenVPN: driver.OpenVPN{Store: store, RunDir: o.runDir, Bin: o.openvpn,
				User: o.ovpnUser, Group: o.ovpnGroup, ConnectTimeout: o.connTimeout, DNS: be},
		},
		FW:          nft.New(),
		Bus:         events.NewBus(o.journal()),
		StatePath:   filepath.Join(o.runDir, "state.json"),
		MarkerPath:  o.marker,
		DeleteIface: kernel.DeleteIface,
		Exec:        isolate.New(),
		TcpdumpBin:  o.tcpdump, EvidenceRoot: o.evidenceDir,
	}
	if o.egressURL != "" {
		m.Egress = egressFetch(o.egressURL, bindToDevice)
	}
	m.Reconnect.MaxAttempts = o.maxAttempts
	m.Reconnect.Backoff = health.Backoff{Initial: time.Second, Max: o.maxBackoff}
	return m
}

// verifyJournalCmd reports the first altered journal line as an error (exit 1).
func verifyJournalCmd(o opts, out io.Writer) error {
	n, err := events.Verify(o.journal())
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("journal altered at line %d", n)
	}
	fmt.Fprintln(out, "journal intact")
	return nil
}

// restoreLockCmd re-applies the lock from the marker (nothing to do without marker).
func restoreLockCmd(o opts) error {
	if err := os.MkdirAll(o.runDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(o.cacheDir, 0o750); err != nil {
		return err
	}
	return o.manager(&profile.Store{Root: o.stateDir}, nil).RestoreLock() // no DNS probe on the boot path
}

func run(o opts) error {
	store := &profile.Store{Root: o.stateDir}
	if err := store.Init(); err != nil {
		return err
	}
	if err := os.MkdirAll(o.runDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(o.cacheDir, 0o750); err != nil {
		return err
	}
	mgr := o.manager(store, dns.Detect(o.resolvectl, o.resolvconf, nil))
	srv, err := rpc.New()
	if err != nil {
		return err
	}
	srv.Store, srv.Mgr = store, mgr
	srv.Busy = func() bool { return mgr.Active() || mgr.Status().State != state.Disarmed } // a lock keeps the daemon alive
	srv.Member = rpc.GroupMember(o.group)
	srv.IdleTimeout = o.idle

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go mgr.Bus.RunPurge(ctx, o.journalAge, time.Hour) // purges immediately, then hourly
	go purgeEvidenceLoop(ctx, store, o.evidenceDir, time.Hour)
	// Align with the host before accepting any connection; on error Reconcile has already locked.
	outcome, rerr := mgr.Reconcile(ctx, kernel.Kernel{}, store.Get)
	if rerr != nil {
		slog.Error("reconcile", "outcome", outcome, "err", rerr)
	} else {
		slog.Info("reconcile", "outcome", outcome)
	}
	ln, owned, err := listen(o.socket)
	if err != nil {
		return err
	}
	if owned {
		defer os.Remove(o.socket)
	}
	err = serve(ctx, srv, ln)
	mgr.Shutdown() // seal the evidence; firewall and tunnel stay as they are
	return err
}

// purgeEvidence applies a retention to every profile directory under root: the profile's own when the
// store still has it, else the defaults (a deleted profile's evidence must not stay forever).
func purgeEvidence(store *profile.Store, root string, now time.Time) {
	ents, err := os.ReadDir(root)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Error("evidence purge", "err", err)
		}
		return
	}
	def := profile.DefaultEvidence()
	ret := map[string][2]int{}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		r := [2]int{def.RetentionDaysPcap, def.RetentionDaysFlows}
		if p, err := store.Get(e.Name()); err == nil {
			r = [2]int{p.Evidence.RetentionDaysPcap, p.Evidence.RetentionDaysFlows}
		}
		ret[e.Name()] = r
	}
	if _, err := evidence.PurgeAll(root, now, ret); err != nil {
		slog.Error("evidence purge", "err", err)
	}
}

// purgeEvidenceLoop purges immediately, then every period, until ctx is done.
func purgeEvidenceLoop(ctx context.Context, store *profile.Store, root string, period time.Duration) {
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		purgeEvidence(store, root, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// serve runs until ctx is done. It never disarms on exit (restart, rebuild): firewall, tunnel and
// marker stay in place and Reconcile picks them up. Only the down / panic_off RPCs and --panic-off disarm.
func serve(ctx context.Context, srv *rpc.Server, ln net.Listener) error {
	return srv.Serve(ctx, ln)
}

// listen uses the systemd-passed fd 3 when LISTEN_PID/LISTEN_FDS say so,
// otherwise creates the socket itself (owned=true).
func listen(path string) (ln net.Listener, owned bool, err error) {
	if os.Getenv("LISTEN_PID") == fmt.Sprint(os.Getpid()) && os.Getenv("LISTEN_FDS") != "" {
		var n int
		if _, e := fmt.Sscan(os.Getenv("LISTEN_FDS"), &n); e == nil && n >= 1 {
			f := os.NewFile(3, "systemd-socket")
			defer f.Close()
			ln, err = net.FileListener(f)
			return ln, false, err
		}
	}
	os.Remove(path) // stale socket from a previous run
	if ln, err = net.Listen("unix", path); err != nil {
		return nil, false, err
	}
	if err = os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, true, err
	}
	return ln, true, nil
}

// bindToDevice pins a socket to iface (SO_BINDTODEVICE, needs CAP_NET_RAW or root).
func bindToDevice(iface string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = unix.BindToDevice(int(fd), iface) }); err != nil {
			return err
		}
		return serr
	}
}

// validateEgressURL accepts an empty URL (disabled) or an http(s) URL whose host is an IP literal: a name
// would be resolved outside the tunnel.
func validateEgressURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("--egress-url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("--egress-url: scheme must be http or https")
	}
	if _, err := netip.ParseAddr(u.Hostname()); err != nil {
		return errors.New("--egress-url: host must be an IP literal (a name would be resolved outside the tunnel)")
	}
	return nil
}

// egressFetch returns a Manager.Egress: GET url through the socket bound by bind(iface), 5 s, at most
// 64 bytes, no redirect; the body must be an IP address.
func egressFetch(url string, bind func(iface string) func(network, address string, c syscall.RawConn) error) func(context.Context, string) (string, error) {
	return func(ctx context.Context, iface string) (string, error) {
		d := &net.Dialer{Control: bind(iface)}
		cl := &http.Client{Timeout: 5 * time.Second,
			Transport:     &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", err
		}
		resp, err := cl.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("egress: HTTP %d", resp.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 65))
		if err != nil {
			return "", err
		}
		if len(b) > 64 {
			return "", errors.New("egress: response too long")
		}
		a, err := netip.ParseAddr(strings.TrimSpace(string(b)))
		if err != nil {
			return "", errors.New("egress: response is not an IP address")
		}
		return a.String(), nil
	}
}
