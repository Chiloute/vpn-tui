// Package isolate manages the network namespace "vpntui-exec" whose only way out is
// the tunnel (see nft.Spec.ExecIface for the firewall side). The daemon never runs a
// user command: it only creates the namespace, its veth pair and its resolv.conf;
// the client then enters it with `ip netns exec`.
package isolate

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	Name      = "vpntui-exec"
	HostIface = "vpte0" // host end, 10.231.0.1/30
	PeerIface = "vpte1" // inside the namespace, 10.231.0.2/30
	hostCIDR  = "10.231.0.1/30"
	peerCIDR  = "10.231.0.2/30"

	nsfsMagic = 0x6e736673
)

// Isolator creates and removes the namespace. The zero value is not usable: use New.
type Isolator struct {
	NetnsDir string // where named namespaces live (default /run/netns)
	EtcDir   string // per-namespace config dir read by `ip netns exec` (default /etc/netns)
	// MntNS is the mount namespace the bind mount is made in. The daemon runs in a private
	// mount namespace (ProtectSystem), where a mount would be invisible to the user's shell:
	// we join the one of PID 1 for the few calls below. Empty: stay in the current one (tests).
	MntNS string
	mu    sync.Mutex
	tun   string // tunnel interface whose forwarding Setup enabled
	prev  bool   // its forwarding before Setup: restored by Teardown (a routed setup keeps its own)
}

func New() *Isolator {
	return &Isolator{NetnsDir: "/run/netns", EtcDir: "/etc/netns", MntNS: "/proc/1/ns/mnt"}
}

// inHost runs fn on a throwaway OS thread that joined the host mount namespace. The thread is
// never unlocked, so the Go runtime discards it: no thread keeps a foreign mount/net namespace.
func (i *Isolator) inHost(fn func() error) error {
	res := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		res <- func() error {
			if i.MntNS == "" {
				return fn()
			}
			fd, err := unix.Open(i.MntNS, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				return fmt.Errorf("open %s: %w", i.MntNS, err)
			}
			defer unix.Close(fd)
			if err := unix.Unshare(unix.CLONE_FS); err != nil { // setns(mnt) needs a private fs_struct
				return fmt.Errorf("unshare fs: %w", err)
			}
			if err := unix.Setns(fd, unix.CLONE_NEWNS); err != nil {
				return fmt.Errorf("join mount namespace (needs CAP_SYS_ADMIN and CAP_SYS_CHROOT): %w", err)
			}
			return fn()
		}()
	}()
	return <-res
}

func (i *Isolator) path() string { return filepath.Join(i.NetnsDir, Name) }
func (i *Isolator) etc() string  { return filepath.Join(i.EtcDir, Name) }

// Available reports whether this process may create namespaces (CAP_SYS_ADMIN in its effective set).
// Without it exec_prepare answers "not enabled" instead of failing half way.
func (i *Isolator) Available() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:\t"); ok {
			m, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return err == nil && m&(1<<unix.CAP_SYS_ADMIN) != 0
		}
	}
	return false
}

// present is a cheap, unprivileged probe of what Teardown would remove (as seen from the
// caller's mount namespace); it lets Teardown be a no-op on hosts without the exec capabilities.
func (i *Isolator) present() bool {
	if _, err := netlink.LinkByName(HostIface); err == nil {
		return true
	}
	for _, p := range []string{i.path(), i.etc()} {
		if _, err := os.Lstat(p); err == nil {
			return true
		}
	}
	return false
}

// Setup creates (or completes) the namespace for the tunnel interface tun and publishes dns as its
// resolver list (IPv4 only: the namespace has no IPv6 route; none: an empty resolv.conf). Idempotent.
func (i *Isolator) Setup(tun string, dns []string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.tun != tun { // a repeated Setup must not record the value we set ourselves
		i.tun, i.prev = tun, readForwarding(tun)
	}
	err := i.inHost(func() error {
		h, err := i.create()
		if err != nil {
			return err
		}
		defer h.Close()
		if err := Wire(h, tun); err != nil {
			return err
		}
		return i.writeResolv(dns)
	})
	if err != nil {
		err = errors.Join(err, i.teardown()) // never leave a half-built namespace around
	}
	return err
}

// Teardown removes the namespace, the veth and the resolv.conf and turns the forwarding of the tunnel
// off; absent parts are fine. Idempotent. The veth and the forwarding go first and need only
// CAP_NET_ADMIN, so the namespace is cut even if the mount-namespace part below fails.
func (i *Isolator) Teardown() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.teardown()
}

func (i *Isolator) teardown() error {
	var errs []error
	if i.tun != "" {
		errs = append(errs, i.setForwardingByName(i.tun, i.prev))
		i.tun = ""
	}
	if l, err := netlink.LinkByName(HostIface); err == nil {
		errs = append(errs, netlink.LinkDel(l)) // also removes the peer
	}
	if !i.Available() && !i.present() { // nothing we could have created, nothing we could remove
		return errors.Join(errs...)
	}
	return errors.Join(append(errs, i.inHost(func() error {
		var errs []error
		if err := unix.Unmount(i.path(), unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, err)
		}
		if err := os.Remove(i.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
		errs = append(errs, os.RemoveAll(i.etc()))
		return errors.Join(errs...)
	}))...)
}

// DisableForwarding forces conf.<iface>.forwarding off (an absent interface is fine): only for the
// emergency `--panic-off`, which does not know the value from before.
func (i *Isolator) DisableForwarding(iface string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.setForwardingByName(iface, false)
}

func readForwarding(iface string) bool {
	b, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + iface + "/forwarding")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func (i *Isolator) setForwardingByName(iface string, on bool) error {
	l, err := netlink.LinkByName(iface)
	var nf netlink.LinkNotFoundError
	if errors.As(err, &nf) {
		return nil
	}
	if err != nil {
		return err
	}
	return setForwarding(l.Attrs().Index, on)
}

// create returns a handle on the namespace, creating and bind-mounting it like `ip netns add`.
// Must run in inHost (it moves the thread into the new namespace and back).
func (i *Isolator) create() (netns.NsHandle, error) {
	var st unix.Statfs_t
	if unix.Statfs(i.path(), &st) == nil && st.Type == nsfsMagic {
		return netns.GetFromPath(i.path())
	}
	if err := os.MkdirAll(i.NetnsDir, 0o755); err != nil {
		return -1, err
	}
	// Like iproute2: the directory must be a shared mount point, or the namespace could not be detached.
	if err := unix.Mount("", i.NetnsDir, "none", unix.MS_SHARED|unix.MS_REC, ""); err != nil {
		if !errors.Is(err, unix.EINVAL) {
			return -1, fmt.Errorf("share %s: %w", i.NetnsDir, err)
		}
		if err := unix.Mount(i.NetnsDir, i.NetnsDir, "none", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return -1, fmt.Errorf("bind %s: %w", i.NetnsDir, err)
		}
		if err := unix.Mount("", i.NetnsDir, "none", unix.MS_SHARED|unix.MS_REC, ""); err != nil {
			return -1, fmt.Errorf("share %s: %w", i.NetnsDir, err)
		}
	}
	os.Remove(i.path()) // a stale plain file
	f, err := os.OpenFile(i.path(), os.O_RDONLY|os.O_CREATE|os.O_EXCL, 0o444)
	if err != nil {
		return -1, err
	}
	f.Close()
	origin, err := netns.Get()
	if err != nil {
		os.Remove(i.path())
		return -1, err
	}
	defer origin.Close()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		os.Remove(i.path())
		return -1, fmt.Errorf("unshare net (needs CAP_SYS_ADMIN): %w", err)
	}
	h, gerr := netns.Get()
	var merr error
	if gerr == nil {
		merr = unix.Mount("/proc/thread-self/ns/net", i.path(), "none", unix.MS_BIND, "")
	}
	if serr := netns.Set(origin); serr != nil { // this thread must be back in the host namespace
		return -1, serr
	}
	if err := errors.Join(gerr, merr); err != nil {
		if gerr == nil {
			h.Close()
		}
		os.Remove(i.path())
		return -1, fmt.Errorf("create namespace: %w", err)
	}
	return h, nil
}

// Wire builds the veth pair between the current network namespace and ns, the addresses, the default
// route and the forwarding of the two host-side interfaces (host end and tunnel). Idempotent.
//
// Forwarding is set per interface through netlink (IFLA_INET_CONF), never net.ipv4.ip_forward:
// IPv4 routing only checks the forwarding flag of the *input* interface, so vpte0 (namespace to
// tunnel) and the tunnel (replies) are enough, every other interface keeps not forwarding. It also works under
// ProtectKernelTunables=yes, which makes /proc/sys read-only.
func Wire(ns netns.NsHandle, tun string) error {
	host, err := netlink.LinkByName(HostIface)
	if err != nil {
		v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: HostIface}, PeerName: PeerIface, PeerNamespace: netlink.NsFd(int(ns))}
		if err := netlink.LinkAdd(v); err != nil {
			return fmt.Errorf("veth: %w", err)
		}
		if host, err = netlink.LinkByName(HostIface); err != nil {
			return err
		}
	}
	// Both ends have no IPv6 (no link-local either, set before the links come up); the host end only:
	// the other interfaces keep theirs.
	if err := disableIPv6(HostIface); err != nil {
		return err
	}
	if err := inNS(ns, func() error { return disableIPv6("all", PeerIface) }); err != nil {
		return err
	}
	a, _ := netlink.ParseAddr(hostCIDR)
	if err := netlink.AddrReplace(host, a); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(host); err != nil {
		return err
	}
	t, err := netlink.LinkByName(tun)
	if err != nil {
		return err
	}
	for _, l := range []netlink.Link{host, t} {
		if err := setForwarding(l.Attrs().Index, true); err != nil {
			return fmt.Errorf("forwarding on %s: %w", l.Attrs().Name, err)
		}
	}
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		return err
	}
	defer h.Close()
	peer, err := h.LinkByName(PeerIface)
	if err != nil {
		return err
	}
	pa, _ := netlink.ParseAddr(peerCIDR)
	if err := h.AddrReplace(peer, pa); err != nil {
		return err
	}
	lo, err := h.LinkByName("lo")
	if err != nil {
		return err
	}
	for _, l := range []netlink.Link{lo, peer} {
		if err := h.LinkSetUp(l); err != nil {
			return err
		}
	}
	gw := netlink.Route{LinkIndex: peer.Attrs().Index, Gw: netIP("10.231.0.1")}
	return h.RouteReplace(&gw)
}

func netIP(s string) []byte { a := netip.MustParseAddr(s).As4(); return a[:] }

// setForwarding sets conf.<if>.forwarding (RTM_NEWLINK / IFLA_AF_SPEC / AF_INET / IFLA_INET_CONF).
func setForwarding(index int, on bool) error {
	const iflaInetConf, devconfForwarding = 1, 1
	v := uint32(0)
	if on {
		v = 1
	}
	req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(index)
	req.AddData(msg)
	af := nl.NewRtAttr(unix.IFLA_AF_SPEC, nil)
	conf := af.AddRtAttr(unix.AF_INET, nil).AddRtAttr(iflaInetConf, nil)
	conf.AddRtAttr(devconfForwarding, nl.Uint32Attr(v))
	req.AddData(af)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// disableIPv6 writes the sysctl of the current network namespace (netlink cannot set it). The daemon
// calls this on a thread that joined the host mount namespace, where /proc/sys is writable.
func disableIPv6(names ...string) error {
	for _, n := range names {
		err := os.WriteFile("/proc/sys/net/ipv6/conf/"+n+"/disable_ipv6", []byte("1"), 0)
		if err != nil && !errors.Is(err, os.ErrNotExist) { // absent: IPv6 is not built in
			return fmt.Errorf("disable_ipv6 %s: %w", n, err)
		}
	}
	return nil
}

// inNS runs fn on the calling thread, temporarily moved into ns. No new goroutine: the caller's thread
// (inHost) is the one that joined the host mount namespace, where /proc/sys is writable; any other
// thread of the daemon sees it read-only (ProtectKernelTunables).
func inNS(ns netns.NsHandle, fn func() error) error {
	runtime.LockOSThread()
	origin, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		return err
	}
	defer origin.Close()
	if err := netns.Set(ns); err != nil {
		runtime.UnlockOSThread()
		return err
	}
	err = fn()
	if serr := netns.Set(origin); serr != nil { // the thread stays locked: it is discarded with its goroutine
		return errors.Join(err, serr)
	}
	runtime.UnlockOSThread()
	return err
}

func (i *Isolator) writeResolv(dns []string) error {
	var b strings.Builder
	b.WriteString("# vpn-tui: tunnel resolvers (none: the tunnel pushed or configured none)\n")
	for _, s := range dns {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() { // parsed: nothing else reaches the file
			b.WriteString("nameserver " + a.String() + "\n")
		}
	}
	if err := os.MkdirAll(i.etc(), 0o755); err != nil {
		return err
	}
	// O_NOFOLLOW: a symlink planted at the final component is refused, not followed
	f, err := os.OpenFile(filepath.Join(i.etc(), "resolv.conf"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC|unix.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(b.String())
	return err
}
