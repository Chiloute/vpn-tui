package ovpn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/netinfo"
)

var stopGrace = 5 * time.Second

// Resolved is an already-resolved server address.
type Resolved struct {
	IP    netip.Addr
	Port  int
	Proto string
}

// Resolve resolves each remote (IPv4 and IPv6) and deduplicates.
func Resolve(ctx context.Context, c *Config) ([]Resolved, error) {
	var out []Resolved
	seen := map[Resolved]bool{}
	var errs []error
	for _, r := range c.Remotes {
		ips := []netip.Addr{}
		if a, err := netip.ParseAddr(r.Host); err == nil {
			ips = append(ips, a)
		} else if ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", r.Host); err != nil {
			errs = append(errs, err)
			continue
		}
		for _, ip := range ips {
			x := Resolved{ip.Unmap(), r.Port, r.Proto}
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.Join(append([]error{errors.New("no server address resolved")}, errs...)...)
	}
	return out, nil
}

// StartOpts describes the OpenVPN launch.
type StartOpts struct {
	Bin                string // exec.LookPath("openvpn") if empty
	RunDir             string // e.g. /run/vpn-tui (0700)
	ID                 string // already-validated profile id
	Iface              string
	Config             *Config
	Remotes            []Resolved        // only these IPs are written to the runtime config
	Username, Password string            // empty if no auth-user-pass
	Inline             map[string]string // block name -> validated content replacing the @keyring markers (memory only)
	User, Group        string            // empty = no privilege drop
	ConnectTimeout     time.Duration
	// OTP answers a static-challenge through the management interface (SCRV1); the auth file is then not used.
	OTP string
}

// Pushed is the DNS configuration pushed by the server (PUSH_REPLY dhcp-options).
type Pushed struct {
	DNS     []netip.Addr
	Domains []string
}

var domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// parsePush extracts DNS/domains from a line containing PUSH_REPLY; invalid entries are ignored.
func parsePush(line string) (Pushed, bool) {
	_, rest, ok := strings.Cut(line, "PUSH_REPLY,")
	if !ok {
		return Pushed{}, false
	}
	var pu Pushed
	for _, it := range strings.Split(strings.TrimSuffix(strings.TrimSpace(rest), "'"), ",") {
		f := strings.Fields(it)
		if len(f) != 3 || f[0] != "dhcp-option" {
			continue
		}
		switch strings.ToUpper(f[1]) {
		case "DNS", "DNS6":
			if a, err := netip.ParseAddr(f[2]); err == nil {
				a = a.WithZone("").Unmap()
				if !slices.Contains(pu.DNS, a) {
					pu.DNS = append(pu.DNS, a)
				}
			}
		case "DOMAIN", "DOMAIN-SEARCH":
			d := strings.ToLower(strings.TrimSuffix(f[2], "."))
			if len(d) <= 253 && domainRe.MatchString(d) && !slices.Contains(pu.Domains, d) {
				pu.Domains = append(pu.Domains, d)
			}
		}
	}
	return pu, true
}

// Process is a running OpenVPN.
type Process struct {
	o                   StartOpts
	conf, auth, sock    string
	cmd                 *exec.Cmd
	m                   *mgmt
	states              chan string
	dead, exited        chan struct{}
	connected, consumed chan struct{}
	deadOnce, connOnce  sync.Once
	stopOnce            sync.Once
	stopErr             error
	mu                  sync.Mutex
	localIP             netip.Addr
	pushed              Pushed
	failErr, waitErr    error
	pid                 int      // adopted process only (cmd == nil)
	files               []string // adopted process: runtime files removed by Stop
}

// Pid returns the OpenVPN process id (0 if unknown).
func (p *Process) Pid() int {
	if p.cmd != nil {
		return p.cmd.Process.Pid
	}
	return p.pid
}

func (p *Process) Dead() <-chan struct{} { return p.dead }
func (p *Process) States() <-chan string { return p.states }
func (p *Process) Iface() string         { return p.o.Iface }
func (p *Process) markDead()             { p.deadOnce.Do(func() { close(p.dead) }) }
func (p *Process) LocalIP() netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.localIP
}

// Pushed returns a copy of the last DNS configuration pushed by the server.
func (p *Process) Pushed() Pushed {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Pushed{slices.Clone(p.pushed.DNS), slices.Clone(p.pushed.Domains)}
}

func (p *Process) fail(err error) {
	p.mu.Lock()
	if p.failErr == nil {
		p.failErr = err
	}
	p.mu.Unlock()
	p.markDead()
}

// runtimeConf removes remote/remote-random/dev/dev-type (outside blocks) and adds the resolved IPs.
// "@keyring" markers are replaced by inline (the file is 0600 in the run dir and removed at Stop).
func runtimeConf(san []byte, rs []Resolved, inline map[string]string) []byte {
	var out bytes.Buffer
	block := ""
	for _, l := range strings.Split(string(san), "\n") {
		t := strings.TrimSpace(l)
		switch {
		case t == "":
			continue
		case block != "":
			if t == KeyringMarker && inline[block] != "" {
				out.WriteString(inline[block])
				continue
			}
			if t == "</"+block+">" {
				block = ""
			}
		case strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">"):
			block = t[1 : len(t)-1]
		default:
			switch strings.Fields(t)[0] {
			case "remote", "remote-random", "dev", "dev-type":
				continue
			}
		}
		out.WriteString(t + "\n")
	}
	for _, r := range rs {
		fmt.Fprintf(&out, "remote %s %d %s\n", r.IP, r.Port, r.Proto)
	}
	return out.Bytes()
}

// buildArgs: never a shell; the daemon's options follow --config so they take precedence.
func buildArgs(o StartOpts, conf, sock, auth string) []string {
	a := []string{"--config", conf, "--dev", o.Iface, "--dev-type", "tun", "--script-security", "1",
		"--management", sock, "unix", "--management-hold", "--management-query-passwords"}
	if o.Username != "" && o.OTP == "" {
		a = append(a, "--auth-user-pass", auth)
	}
	a = append(a, "--auth-nocache", "--auth-retry", "none", "--verb", "3")
	if o.User != "" {
		a = append(a, "--user", o.User)
	}
	if o.Group != "" {
		a = append(a, "--group", o.Group)
	}
	return a
}

// redact masks the secrets in an OpenVPN log line.
func redact(line, user, pass string, more ...string) string {
	if strings.Contains(line, "SCRV1:") {
		return "[redacted]"
	}
	for _, s := range append([]string{user, pass}, more...) {
		if s != "" && strings.Contains(line, s) {
			return "[redacted]"
		}
	}
	if strings.Contains(line, "PUSH_REPLY") {
		f := strings.Split(line, ",")
		for i, x := range f {
			if strings.Contains(x, "auth-token") {
				f[i] = "auth-token [redacted]"
			}
		}
		return strings.Join(f, ",")
	}
	if strings.Contains(line, "auth-token") {
		return "[redacted]"
	}
	return line
}

func writeNew(path string, data []byte) error {
	os.Remove(path) // possible leftover; O_EXCL prevents following a link
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (p *Process) logLines(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		l := sc.Text()
		if pu, ok := parsePush(l); ok {
			p.mu.Lock()
			p.pushed = pu
			p.mu.Unlock()
		}
		slog.Info("openvpn", "line", redact(l, p.o.Username, p.o.Password, p.o.OTP))
	}
	io.Copy(io.Discard, r) // never block OpenVPN on a full pipe
}

func (p *Process) consume() {
	defer close(p.consumed)
	for n := range p.m.notifs {
		switch n.Kind {
		case "STATE":
			select {
			case p.states <- n.State.Name:
			default:
			}
			switch n.State.Name {
			case "CONNECTED":
				p.mu.Lock()
				p.localIP = n.State.LocalIP
				p.mu.Unlock()
				p.connOnce.Do(func() { close(p.connected) })
			case "RECONNECTING", "EXITING":
				p.markDead()
			}
		case "PASSWORD":
			if p.o.OTP != "" && strings.HasPrefix(n.Text, "Need 'Auth' username/password SC:") {
				sc := "SCRV1:" + base64.StdEncoding.EncodeToString([]byte(p.o.Password)) + ":" + base64.StdEncoding.EncodeToString([]byte(p.o.OTP))
				err := p.m.command("username " + mgmtQuote("Auth") + " " + mgmtQuote(p.o.Username))
				if err == nil {
					err = p.m.command("password " + mgmtQuote("Auth") + " " + mgmtQuote(sc))
				}
				if err != nil {
					p.fail(errors.New("static-challenge answer failed"))
				}
				continue
			}
			if p.o.OTP == "" && strings.Contains(n.Text, "SC:") {
				p.fail(errors.New("OTP required (static-challenge)"))
			} else {
				p.fail(errors.New("authentication required"))
			}
		case "FATAL":
			p.fail(fmt.Errorf("openvpn fatal: %s", n.Text))
		}
	}
	p.markDead()
}

func (p *Process) deadErr() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failErr != nil {
		return p.failErr
	}
	select {
	case <-p.exited:
		return fmt.Errorf("openvpn exited before CONNECTED: %v", p.waitErr)
	default:
		return errors.New("management broken before CONNECTED")
	}
}

// Start launches OpenVPN and blocks until CONNECTED; on failure everything is cleaned up.
// testEnv lets tests reach the fake openvpn; always empty in the daemon.
var testEnv []string

func Start(ctx context.Context, o StartOpts) (_ *Process, err error) {
	if o.Bin == "" {
		if o.Bin, err = exec.LookPath("openvpn"); err != nil {
			return nil, err
		}
	}
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = 60 * time.Second
	}
	if o.Config == nil || len(o.Remotes) == 0 || o.RunDir == "" || o.ID == "" || o.Iface == "" {
		return nil, errors.New("incomplete launch options")
	}
	if strings.ContainsAny(o.Username+o.Password+o.OTP, "\n\r\x00") {
		return nil, errors.New("invalid credentials (newline)")
	}
	p := &Process{
		o: o, conf: filepath.Join(o.RunDir, "ovpn-"+o.ID+".conf"), auth: filepath.Join(o.RunDir, "auth-"+o.ID),
		sock:   filepath.Join(o.RunDir, "ovpn-mgmt.sock"),
		states: make(chan string, 16), dead: make(chan struct{}), exited: make(chan struct{}),
		connected: make(chan struct{}), consumed: make(chan struct{}),
	}
	defer func() {
		if o.Username != "" && o.OTP == "" {
			os.Remove(p.auth)
		}
		if err != nil {
			err = errors.Join(err, p.Stop())
		}
	}()
	if err = os.MkdirAll(o.RunDir, 0o700); err != nil {
		return nil, err
	}
	if err = writeNew(p.conf, runtimeConf(o.Config.Sanitized, o.Remotes, o.Inline)); err != nil {
		return nil, err
	}
	if o.Username != "" && o.OTP == "" {
		if err = writeNew(p.auth, []byte(o.Username+"\n"+o.Password+"\n")); err != nil {
			return nil, err
		}
	}
	os.Remove(p.sock)

	cmd := exec.Command(o.Bin, buildArgs(o, p.conf, p.sock, p.auth)...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, testEnv...) // nothing else leaks to OpenVPN
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}               // survives the daemon's Ctrl-C/SIGTERM (adopted at restart)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	p.cmd = cmd
	var wg sync.WaitGroup
	for _, r := range []io.Reader{stdout, stderr} {
		wg.Add(1)
		go func() { defer wg.Done(); p.logLines(r) }()
	}
	go func() {
		wg.Wait()
		werr := cmd.Wait()
		p.mu.Lock()
		p.waitErr = werr
		p.mu.Unlock()
		close(p.exited)
		p.markDead()
	}()

	dctx, cancel := context.WithTimeout(ctx, o.ConnectTimeout)
	defer cancel()
	for p.m == nil {
		m, derr := dialMgmt(p.sock)
		if derr == nil {
			p.m = m
			break
		}
		select {
		case <-dctx.Done():
			return nil, ctxErr(dctx)
		case <-p.exited:
			return nil, p.deadErr()
		case <-time.After(20 * time.Millisecond):
		}
	}
	go p.consume()
	if err = p.m.command("state on"); err == nil {
		err = p.m.command("hold release")
	}
	if err != nil {
		return nil, err
	}
	select {
	case <-p.connected:
		return p, nil
	case <-p.dead:
		select { // let consume() read a possible cause (>PASSWORD, >FATAL)
		case <-p.consumed:
		case <-time.After(time.Second):
		}
		return nil, p.deadErr()
	case <-dctx.Done():
		return nil, ctxErr(dctx)
	}
}

func ctxErr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("OpenVPN connection timeout exceeded")
	}
	return ctx.Err()
}

func (p *Process) waitExit(d time.Duration) bool {
	select {
	case <-p.exited:
		return true
	case <-time.After(d):
		return false
	}
}

// Stop stops OpenVPN (management, then SIGTERM, then SIGKILL), waits for it to exit and cleans up. Idempotent.
func (p *Process) Stop() error {
	p.stopOnce.Do(func() {
		defer func() {
			for _, f := range append([]string{p.conf, p.auth, p.sock}, p.files...) {
				os.Remove(f)
			}
		}()
		if p.cmd == nil {
			p.stopAdopted()
			return
		}
		if p.m != nil {
			defer p.m.Close()
			select {
			case <-p.exited:
			default:
				p.m.command("signal SIGTERM")
			}
			if p.waitExit(stopGrace) {
				return
			}
		}
		p.cmd.Process.Signal(syscall.SIGTERM)
		if p.waitExit(stopGrace) {
			return
		}
		p.cmd.Process.Kill()
		if !p.waitExit(stopGrace) {
			p.stopErr = errors.New("openvpn does not respond to SIGKILL (pid " + strconv.Itoa(p.cmd.Process.Pid) + ")")
		}
	})
	return p.stopErr
}

func isOpenVPN(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	return err == nil && strings.TrimSpace(string(b)) == "openvpn"
}

var adoptPoll = 500 * time.Millisecond

// Adopt attaches to an OpenVPN started by a previous daemon. It refuses any pid
// whose /proc/<pid>/comm is not "openvpn". Dead fires when the process or iface disappears.
func Adopt(pid int, iface, runDir string) (*Process, error) {
	if pid <= 1 || !isOpenVPN(pid) {
		return nil, fmt.Errorf("pid %d is not an openvpn process", pid)
	}
	p := &Process{o: StartOpts{Iface: iface, RunDir: runDir}, pid: pid, dead: make(chan struct{}), exited: make(chan struct{})}
	for _, g := range []string{"ovpn-*.conf", "auth-*", "ovpn-mgmt.sock"} {
		m, _ := filepath.Glob(filepath.Join(runDir, g))
		p.files = append(p.files, m...)
	}
	go func() {
		t := time.NewTicker(adoptPoll)
		defer t.Stop()
		for {
			if !isOpenVPN(pid) { // gone, or pid reused by something else
				close(p.exited)
				p.markDead()
				return
			}
			if !netinfo.Exists(iface) {
				p.markDead()
			}
			<-t.C
		}
	}()
	return p, nil
}

func (p *Process) stopAdopted() {
	if p.pid == 0 {
		return
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if !isOpenVPN(p.pid) {
			return
		}
		syscall.Kill(p.pid, sig)
		if p.waitExit(stopGrace) {
			return
		}
	}
	p.stopErr = errors.New("openvpn does not respond to SIGKILL (pid " + strconv.Itoa(p.pid) + ")")
}
