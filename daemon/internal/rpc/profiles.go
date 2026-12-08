package rpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"github.com/Chiloute/vpn-tui/daemon/internal/ovpn"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/daemon/internal/wg"
)

const (
	CodeNotFound       = -32005
	CodeImportRejected = -32006
)

func nn(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// remote returns the first OpenVPN "host port" or the WireGuard Endpoint from the
// stored (sanitized, secret-free) config, nil when unavailable.
func remote(st *profile.Store, p *profile.Profile) any {
	b, err := st.ReadConfig(p.ID)
	if err != nil {
		return nil
	}
	switch p.Type {
	case profile.TypeOpenVPN:
		if c, err := ovpn.Parse(b); err == nil && len(c.Remotes) > 0 {
			return fmt.Sprintf("%s %d", c.Remotes[0].Host, c.Remotes[0].Port)
		}
	case profile.TypeWireGuard:
		if c, err := wg.Parse(b); err == nil && len(c.Peers) > 0 && c.Peers[0].Endpoint != "" {
			return c.Peers[0].Endpoint
		}
	}
	return nil
}

// viewR is view plus the remote read from the stored config.
func viewR(st *profile.Store, p *profile.Profile) map[string]any {
	v := view(p)
	v["remote"] = remote(st, p)
	return v
}

func view(p *profile.Profile) map[string]any {
	hosts := map[string]string{}
	for k, v := range p.Hosts {
		hosts[k] = v
	}
	return map[string]any{
		"id": p.ID, "name": p.Name, "type": p.Type, "tags": nn(p.Tags), "color": p.Color,
		"scope":      map[string]any{"cidrs": nn(p.Scope.CIDRs), "exclude": nn(p.Scope.Exclude), "learned": nn(p.Scope.Learned), "forbidden": nn(p.Scope.Forbidden)},
		"killswitch": map[string]any{"enabled": p.Killswitch.Enabled, "allow_internet": p.Killswitch.AllowInternet, "block_ipv6": p.Killswitch.BlockIPv6, "require_scope": p.Killswitch.RequireScope, "nat": p.Killswitch.NAT},
		"dns":        map[string]any{"servers": nn(p.DNS.Servers), "force": p.DNS.Force, "domains": nn(p.DNS.Domains)},
		"engagement": map[string]any{"not_before": p.Engagement.NotBefore, "not_after": p.Engagement.NotAfter, "record_egress": p.Engagement.RecordEgress},
		"evidence": map[string]any{"enabled": p.Evidence.Enabled, "full_payload": p.Evidence.FullPayload, "recipients": nn(p.Evidence.Recipients),
			"rotate_minutes": p.Evidence.RotateMinutes, "rotate_mb": p.Evidence.RotateMB, "max_mb": p.Evidence.MaxMB,
			"retention_days_pcap": p.Evidence.RetentionDaysPcap, "retention_days_flows": p.Evidence.RetentionDaysFlows},
		"hosts":       hosts,
		"has_secrets": p.Secrets.KeyringRef != "",
	}
}

// merge decodes raw over a copy of cur; nil raw means "unchanged".
func merge[T any](raw json.RawMessage, cur T) (*T, error) {
	if raw == nil {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cur); err != nil {
		return nil, err
	}
	return &cur, nil
}

func fail(e error) *rpcError {
	var o *ovpn.RejectError
	var w *wg.RejectError
	var iv *profile.InvalidError
	msg := e.Error()
	if utf8.RuneCountInString(msg) > 1000 {
		msg = string([]rune(msg)[:1000])
	}
	switch {
	case errors.Is(e, profile.ErrNotFound):
		return &rpcError{CodeNotFound, "not_found"}
	case errors.Is(e, profile.ErrExists), errors.As(e, &o), errors.As(e, &w), errors.As(e, &iv):
		return &rpcError{CodeImportRejected, msg}
	}
	slog.Error("profile store", "err", e)
	return &rpcError{-32603, "internal error"}
}

// profileMethod handles list/profile_*; ok=false means the method is not one of them.
func (s *Server) profileMethod(method string, raw json.RawMessage) (res any, e *rpcError, ok bool) {
	if method != "list" && !strings.HasPrefix(method, "profile_") {
		return nil, nil, false
	}
	st := s.Store
	if st == nil {
		return nil, &rpcError{CodeNotImplemen, "not_implemented"}, true
	}
	var p struct {
		ID, Type, Name, Color *string
		Content               string
		Tags                  *[]string
		Scope, Killswitch     json.RawMessage
		DNS, Engagement       json.RawMessage
		Evidence              json.RawMessage
		Hosts                 *map[string]string
	}
	if len(raw) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return nil, &rpcError{CodeInvalidPar, "invalid params"}, true
		}
	}
	str := func(x *string) string {
		if x == nil {
			return ""
		}
		return *x
	}
	// Never log content or secrets: method, id, type only.
	slog.Info("rpc", "method", method, "id", str(p.ID), "type", str(p.Type))
	switch method {
	case "list":
		l, err := st.List()
		if err != nil {
			return nil, fail(err), true
		}
		out := make([]any, len(l))
		for i, x := range l {
			out[i] = viewR(st, x)
		}
		return map[string]any{"profiles": out}, nil, true
	case "profile_import":
		x, err := st.Import(str(p.Type), str(p.Name), str(p.ID), p.Content)
		if err != nil {
			return nil, fail(err), true
		}
		return viewR(st, x), nil, true
	case "profile_update":
		// Objects are merged over the stored values: absent keys keep them, so
		// clients unaware of newer fields cannot wipe them.
		cur, err := st.Get(str(p.ID))
		if err != nil {
			return nil, fail(err), true
		}
		u := profile.Update{Name: p.Name, Tags: p.Tags, Color: p.Color, Hosts: p.Hosts}
		if u.Scope, err = merge(p.Scope, cur.Scope); err == nil {
			if u.Killswitch, err = merge(p.Killswitch, cur.Killswitch); err == nil {
				if u.DNS, err = merge(p.DNS, cur.DNS); err == nil {
					if u.Engagement, err = merge(p.Engagement, cur.Engagement); err == nil {
						u.Evidence, err = merge(p.Evidence, cur.Evidence)
					}
				}
			}
		}
		if err != nil {
			return nil, &rpcError{CodeInvalidPar, "invalid params"}, true
		}
		x, err := st.Update(str(p.ID), u)
		if err != nil {
			return nil, fail(err), true
		}
		return viewR(st, x), nil, true
	case "profile_delete":
		if err := st.Delete(str(p.ID)); err != nil {
			return nil, fail(err), true
		}
		return map[string]any{"ok": true}, nil, true
	}
	return nil, nil, false
}
