// Package profile stores VPN profiles as <root>/profiles/<id>/{profile.toml,<config>}.
// Every filesystem access goes through os.Root so nothing can leave <root>/profiles.
package profile

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
	"github.com/Chiloute/vpn-tui/daemon/internal/evidence"
	"github.com/Chiloute/vpn-tui/daemon/internal/ovpn"
	"github.com/Chiloute/vpn-tui/daemon/internal/wg"
)

const (
	TypeOpenVPN   = "openvpn"
	TypeWireGuard = "wireguard"
	DefaultColor  = "base0D"
	tomlName      = "profile.toml"
)

var (
	ErrNotFound = errors.New("profile not found")
	ErrExists   = errors.New("a profile with this id already exists")

	idRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	tagRe   = regexp.MustCompile(`^[a-z0-9-]{1,16}$`)
	colorRe = regexp.MustCompile(`^base0[0-9A-F]$`)
	// strict lowercase DNS name: dot-separated labels of 1..63 chars, total <= 253
	domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// InvalidError is a validation failure (message in French, safe to show).
type InvalidError struct{ Msg string }

func (e *InvalidError) Error() string { return e.Msg }

func invalid(f string, a ...any) error { return &InvalidError{fmt.Sprintf(f, a...)} }

type Scope struct {
	CIDRs   []string `toml:"cidrs" json:"cidrs"`
	Exclude []string `toml:"exclude" json:"exclude"`
	Learned []string `toml:"learned" json:"learned"`
	// Forbidden: never reachable, even inside cidrs.
	Forbidden []string `toml:"forbidden" json:"forbidden"`
}

type Killswitch struct {
	Enabled       bool `toml:"enabled" json:"enabled"`
	AllowInternet bool `toml:"allow_internet" json:"allow_internet"`
	BlockIPv6     bool `toml:"block_ipv6" json:"block_ipv6"`
	RequireScope  bool `toml:"require_scope" json:"require_scope"`
	NAT           bool `toml:"nat" json:"nat"`
}

// Engagement bounds the authorized window (RFC 3339, "" = unset).
type Engagement struct {
	NotBefore    string `toml:"not_before" json:"not_before"`
	NotAfter     string `toml:"not_after" json:"not_after"`
	RecordEgress bool   `toml:"record_egress" json:"record_egress"`
}

// Evidence configures capture while the profile is armed (see the evidence design spec).
type Evidence struct {
	Enabled            bool     `toml:"enabled" json:"enabled"`
	FullPayload        bool     `toml:"full_payload" json:"full_payload"`
	Recipients         []string `toml:"recipients" json:"recipients"`
	RotateMinutes      int      `toml:"rotate_minutes" json:"rotate_minutes"`
	RotateMB           int      `toml:"rotate_mb" json:"rotate_mb"`
	MaxMB              int      `toml:"max_mb" json:"max_mb"`
	RetentionDaysPcap  int      `toml:"retention_days_pcap" json:"retention_days_pcap"`
	RetentionDaysFlows int      `toml:"retention_days_flows" json:"retention_days_flows"`
}

// DefaultEvidence is the starting point for new and pre-evidence profiles.
func DefaultEvidence() Evidence {
	return Evidence{Recipients: []string{}, RotateMinutes: 15, RotateMB: 100, MaxMB: 10240, RetentionDaysPcap: 30, RetentionDaysFlows: 365}
}

type DNS struct {
	Servers []string `toml:"servers" json:"servers"`
	Force   bool     `toml:"force" json:"force"`
	Domains []string `toml:"domains" json:"domains"`
}

type Secrets struct {
	KeyringRef string `toml:"keyring_ref" json:"keyring_ref"`
}

type Profile struct {
	ID         string            `toml:"id"`
	Name       string            `toml:"name"`
	Type       string            `toml:"type"`
	Config     string            `toml:"config"`
	Tags       []string          `toml:"tags"`
	Color      string            `toml:"color"`
	Scope      Scope             `toml:"scope"`
	Killswitch Killswitch        `toml:"killswitch"`
	DNS        DNS               `toml:"dns"`
	Secrets    Secrets           `toml:"secrets"`
	Engagement Engagement        `toml:"engagement"`
	Evidence   Evidence          `toml:"evidence"`
	Hosts      map[string]string `toml:"hosts"`
}

// Update holds the editable fields; nil means unchanged.
type Update struct {
	Name       *string
	Tags       *[]string
	Color      *string
	Scope      *Scope
	Killswitch *Killswitch
	DNS        *DNS
	Engagement *Engagement
	Evidence   *Evidence
	Hosts      *map[string]string
}

type Store struct {
	Root string
	mu   sync.Mutex
}

// Init creates <root>/profiles (0700).
func (s *Store) Init() error {
	return os.MkdirAll(filepath.Join(s.Root, "profiles"), 0o700)
}

func (s *Store) open() (*os.Root, error) {
	return os.OpenRoot(filepath.Join(s.Root, "profiles"))
}

// ValidID reports whether id is a legal profile identifier.
func ValidID(id string) bool { return idRe.MatchString(id) }

// Slug derives an id from a display name.
func Slug(name string) string {
	var b strings.Builder
	dash := true
	for _, r := range strings.ToLower(name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	out := b.String()
	if len(out) > 32 {
		out = out[:32]
	}
	return strings.Trim(out, "-")
}

func checkCIDRs(what string, l []string) error {
	if len(l) > 1024 {
		return invalid("%s: too many entries (max 1024)", what)
	}
	for _, c := range l {
		p, err := netip.ParsePrefix(c)
		if err != nil || p != p.Masked() || p.Addr().Zone() != "" {
			return invalid("%s: invalid or non-canonical CIDR %q", what, c)
		}
	}
	return nil
}

func validName(d string) bool { return len(d) <= 253 && domainRe.MatchString(d) }

func (p *Profile) validate() error {
	if !ValidID(p.ID) {
		return invalid("invalid id (expected ^[a-z0-9][a-z0-9-]{0,31}$)")
	}
	if n := utf8.RuneCountInString(p.Name); n < 1 || n > 64 {
		return invalid("invalid name (1 to 64 characters)")
	}
	if len(p.Tags) > 8 {
		return invalid("too many tags (max 8)")
	}
	for _, t := range p.Tags {
		if !tagRe.MatchString(t) {
			return invalid("invalid tag %q", t)
		}
	}
	if !colorRe.MatchString(p.Color) {
		return invalid("invalid color %q (base00..base0F)", p.Color)
	}
	for what, l := range map[string][]string{"scope.cidrs": p.Scope.CIDRs, "scope.exclude": p.Scope.Exclude, "scope.learned": p.Scope.Learned, "scope.forbidden": p.Scope.Forbidden} {
		if err := checkCIDRs(what, l); err != nil {
			return err
		}
	}
	if len(p.DNS.Servers) > 8 {
		return invalid("too many DNS servers (max 8)")
	}
	for _, d := range p.DNS.Servers {
		if a, err := netip.ParseAddr(d); err != nil || a.Zone() != "" {
			return invalid("invalid DNS server %q", d)
		}
	}
	if p.DNS.Force && len(p.DNS.Servers) == 0 {
		return invalid("dns.force requires at least one DNS server")
	}
	if len(p.DNS.Domains) > 8 {
		return invalid("too many DNS domains (max 8)")
	}
	for _, d := range p.DNS.Domains {
		if !validName(d) {
			return invalid("invalid DNS domain %q", d)
		}
	}
	var t [2]time.Time
	for i, v := range []string{p.Engagement.NotBefore, p.Engagement.NotAfter} {
		if v == "" {
			continue
		}
		var err error
		if t[i], err = time.Parse(time.RFC3339, v); err != nil {
			return invalid("engagement: invalid RFC 3339 date %q", v)
		}
	}
	if !t[0].IsZero() && !t[1].IsZero() && !t[0].Before(t[1]) {
		return invalid("engagement: not_before must be before not_after")
	}
	if err := p.validateEvidence(); err != nil {
		return err
	}
	if len(p.Hosts) > 256 {
		return invalid("too many hosts (max 256)")
	}
	for n, ip := range p.Hosts {
		if !validName(n) {
			return invalid("invalid host name %q", n)
		}
		if a, err := netip.ParseAddr(ip); err != nil || a.Zone() != "" {
			return invalid("invalid IP %q for host %q", ip, n)
		}
	}
	switch {
	case p.Type == TypeOpenVPN && p.Config == "client.ovpn", p.Type == TypeWireGuard && p.Config == "wg.conf":
	default:
		return invalid("invalid type/config")
	}
	return nil
}

func (p *Profile) validateEvidence() error {
	e := p.Evidence
	for _, b := range []struct {
		k         string
		v, lo, hi int
	}{
		{"rotate_minutes", e.RotateMinutes, 1, 1440}, {"rotate_mb", e.RotateMB, 1, 4096}, {"max_mb", e.MaxMB, 100, 1048576},
		{"retention_days_pcap", e.RetentionDaysPcap, 1, 3650}, {"retention_days_flows", e.RetentionDaysFlows, 1, 3650},
	} {
		if b.v < b.lo || b.v > b.hi {
			return invalid("evidence.%s: out of range (%d..%d)", b.k, b.lo, b.hi)
		}
	}
	if len(e.Recipients) > 16 {
		return invalid("evidence.recipients: too many entries (max 16)")
	}
	if len(e.Recipients) > 0 {
		if _, err := evidence.ParseRecipients(e.Recipients); err != nil {
			return invalid("evidence.recipients: %v", err)
		}
	}
	if !e.Enabled {
		return nil
	}
	switch {
	case len(e.Recipients) == 0:
		return invalid("evidence.enabled requires at least one recipient")
	case !p.Killswitch.Enabled:
		return invalid("evidence.enabled requires killswitch.enabled")
	case len(p.Scope.CIDRs) == 0:
		return invalid("evidence.enabled requires a non-empty scope.cidrs")
	}
	return nil
}

// regularDir returns a sub-root for id, refusing symlinks and non-directories.
func regularDir(rt *os.Root, id string) (*os.Root, error) {
	if !ValidID(id) {
		return nil, invalid("invalid id")
	}
	fi, err := rt.Lstat(id)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, invalid("invalid profile entry (symlink or file)")
	}
	return rt.OpenRoot(id)
}

func writeAtomic(d *os.Root, name string, data []byte) error {
	tmp := name + ".tmp"
	f, err := d.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|os.O_EXCL, 0o600)
	if err != nil {
		d.Remove(tmp) // stale tmp from a crash
		if f, err = d.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err != nil {
			return err
		}
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = d.Rename(tmp, name)
	}
	if err != nil {
		d.Remove(tmp)
	}
	return err
}

func encode(p *Profile) ([]byte, error) {
	var b bytes.Buffer
	err := toml.NewEncoder(&b).Encode(p)
	return b.Bytes(), err
}

func load(d *os.Root) (*Profile, error) {
	fi, err := d.Lstat(tomlName)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, invalid("%s is not a regular file", tomlName)
	}
	data, err := d.ReadFile(tomlName)
	if err != nil {
		return nil, err
	}
	p := Profile{Evidence: DefaultEvidence()}
	if _, err := toml.Decode(string(data), &p); err != nil {
		return nil, invalid("unreadable profile.toml")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) Get(id string) (*Profile, error) {
	rt, err := s.open()
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	d, err := regularDir(rt, id)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	p, err := load(d)
	if err == nil && p.ID != id {
		return nil, invalid("inconsistent id in profile.toml")
	}
	return p, err
}

// ReadConfig returns the stored (sanitized) config file of the profile.
// Same confinement as Get: os.Root, symlinks refused.
func (s *Store) ReadConfig(id string) ([]byte, error) {
	rt, err := s.open()
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	d, err := regularDir(rt, id)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	p, err := load(d)
	if err != nil {
		return nil, err
	}
	fi, err := d.Lstat(p.Config)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, invalid("%s is not a regular file", p.Config)
	}
	return d.ReadFile(p.Config)
}

// List returns all valid profiles sorted by id; broken entries are logged by id and skipped.
func (s *Store) List() ([]*Profile, error) {
	rt, err := s.open()
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	dir, err := rt.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	ents, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	out := []*Profile{}
	for _, e := range ents {
		p, err := s.Get(e.Name())
		if err != nil {
			slog.Warn("profile ignored", "id", e.Name())
			continue
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b *Profile) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// Import parses and sanitizes content, then stores the profile. An empty id
// is derived from the name.
func (s *Store) Import(typ, name, id, content string) (*Profile, error) {
	p := &Profile{
		ID: id, Name: name, Type: typ, Color: DefaultColor, Evidence: DefaultEvidence(),
		Killswitch: Killswitch{Enabled: true, AllowInternet: true, BlockIPv6: true},
		Tags:       []string{}, Scope: Scope{[]string{}, []string{}, []string{}, []string{}}, DNS: DNS{Servers: []string{}, Domains: []string{}},
	}
	if p.ID == "" {
		p.ID = Slug(name)
	}
	var clean []byte
	switch typ {
	case TypeOpenVPN:
		p.Config = "client.ovpn"
		c, err := ovpn.Parse([]byte(content))
		if err != nil {
			return nil, err
		}
		clean = c.Sanitized
		if len(c.Inline) > 0 {
			p.Secrets.KeyringRef = "vpn-tui/" + p.ID
		}
		for _, l := range strings.Split(string(clean), "\n") {
			if f := strings.Fields(l); len(f) > 0 && f[0] == "auth-user-pass" {
				p.Secrets.KeyringRef = "vpn-tui/" + p.ID
			}
		}
	case TypeWireGuard:
		p.Config = "wg.conf"
		c, err := wg.Parse([]byte(content))
		if err != nil {
			return nil, err
		}
		clean = c.Sanitized
		for _, a := range c.DNS {
			p.DNS.Servers = append(p.DNS.Servers, a.String())
		}
		p.Secrets.KeyringRef = "vpn-tui/" + p.ID
	default:
		return nil, invalid("unknown type")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	data, err := encode(p)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	rt, err := s.open()
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	if err := rt.Mkdir(p.ID, 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, ErrExists
		}
		return nil, err
	}
	err = func() error {
		d, err := rt.OpenRoot(p.ID)
		if err != nil {
			return err
		}
		defer d.Close()
		if err := writeAtomic(d, p.Config, clean); err != nil {
			return err
		}
		return writeAtomic(d, tomlName, data)
	}()
	if err != nil {
		rt.RemoveAll(p.ID)
		return nil, err
	}
	return p, nil
}

// Update applies the editable fields; id, type, config and keyring_ref are immutable.
func (s *Store) Update(id string, u Update) (*Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt, err := s.open()
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	d, err := regularDir(rt, id)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	p, err := load(d)
	if err != nil {
		return nil, err
	}
	if u.Name != nil {
		p.Name = *u.Name
	}
	if u.Tags != nil {
		p.Tags = *u.Tags
	}
	if u.Color != nil {
		p.Color = *u.Color
	}
	if u.Scope != nil {
		p.Scope = *u.Scope
	}
	if u.Killswitch != nil {
		p.Killswitch = *u.Killswitch
	}
	if u.DNS != nil {
		p.DNS = *u.DNS
	}
	if u.Engagement != nil {
		p.Engagement = *u.Engagement
	}
	if u.Evidence != nil {
		p.Evidence = *u.Evidence
	}
	if u.Hosts != nil {
		p.Hosts = *u.Hosts
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	data, err := encode(p)
	if err != nil {
		return nil, err
	}
	return p, writeAtomic(d, tomlName, data)
}

func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt, err := s.open()
	if err != nil {
		return err
	}
	defer rt.Close()
	d, err := regularDir(rt, id)
	if err != nil {
		return err
	}
	d.Close()
	return rt.RemoveAll(id)
}
