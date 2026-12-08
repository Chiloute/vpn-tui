package rpc

import (
	"bufio"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/Chiloute/vpn-tui/daemon/internal/driver"
	"github.com/Chiloute/vpn-tui/daemon/internal/events"
	"github.com/Chiloute/vpn-tui/daemon/internal/nft"
	"github.com/Chiloute/vpn-tui/daemon/internal/ovpn"
	"github.com/Chiloute/vpn-tui/daemon/internal/profile"
	"github.com/Chiloute/vpn-tui/daemon/internal/state"
)

const CodeBusy = -32004

// subscribed marks the events_subscribe ack: handle() then turns the connection into a stream.
type subscribed struct {
	OK bool `json:"ok"`
}

func notImpl() (any, *rpcError, bool) {
	return nil, &rpcError{CodeNotImplemen, "not_implemented"}, true
}

// vpnMethod handles status/up/down/scope_learn_accept/events_subscribe; ok=false: not one of them.
func (s *Server) vpnMethod(method string, raw json.RawMessage) (res any, e *rpcError, ok bool) {
	switch method {
	case "status":
		if s.Mgr == nil {
			d := maps.Clone(disarmedStatus) // disarmedStatus lives in server.go
			d["evidence"] = map[string]any{"recording": false, "dir": nil, "last_error": nil}
			return d, nil, true
		}
		return s.status(), nil, true
	case "diagnostics":
		return s.diagnostics(), nil, true
	case "up", "down", "panic_off", "logs", "events_subscribe", "scope_learn_accept", "exec_prepare":
	default:
		return nil, nil, false
	}
	if s.Mgr == nil || s.Store == nil && (method == "up" || method == "scope_learn_accept") {
		return notImpl()
	}
	var p struct {
		ID      string
		Since   string   `json:"since"`
		CIDRs   []string `json:"cidrs"`
		Secrets *struct {
			Username     string `json:"username"`
			Password     string `json:"password"`
			PrivateKey   string `json:"private_key"`
			PresharedKey string `json:"preshared_key"`
			OTP          string `json:"otp"`
			Inline       *struct {
				Key        string `json:"key"`
				TLSAuth    string `json:"tls_auth"`
				TLSCrypt   string `json:"tls_crypt"`
				TLSCryptV2 string `json:"tls_crypt_v2"`
			} `json:"inline"`
		}
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, &rpcError{CodeInvalidPar, "invalid params"}, true
		}
	}
	slog.Info("rpc", "method", method, "id", p.ID) // never the secrets
	switch method {
	case "down":
		if err := s.Mgr.Down(); err != nil {
			return nil, connErr(err), true
		}
		return map[string]any{"ok": true}, nil, true
	case "exec_prepare":
		dns, err := s.Mgr.ExecPrepare()
		switch {
		case errors.Is(err, state.ErrExecUnavailable):
			return notImpl()
		case err != nil:
			slog.Error("exec_prepare", "err", err)
			return nil, &rpcError{-32603, "exec: " + trunc(err.Error())}, true
		}
		return map[string]any{"netns": state.ExecNetns, "dns": dns}, nil, true
	case "panic_off":
		if err := s.Mgr.PanicOff(); err != nil {
			return nil, connErr(err), true
		}
		return map[string]any{"ok": true}, nil, true
	case "logs":
		if s.Mgr.Bus == nil {
			return notImpl()
		}
		var since time.Time
		if p.Since != "" {
			var err error
			if since, err = time.Parse(time.RFC3339, p.Since); err != nil {
				return nil, &rpcError{CodeInvalidPar, "invalid params"}, true
			}
		}
		evs, err := s.Mgr.Bus.Read(since, 1000)
		if err != nil {
			slog.Error("logs", "err", err)
			return nil, &rpcError{-32603, "cannot read the log"}, true
		}
		if evs == nil {
			evs = []events.Event{}
		}
		return map[string]any{"events": evs}, nil, true
	case "events_subscribe":
		if s.Mgr.Bus == nil {
			return notImpl()
		}
		return subscribed{true}, nil, true
	case "scope_learn_accept":
		return s.learnAccept(p.ID, p.CIDRs)
	}
	prof, err := s.Store.Get(p.ID)
	if err != nil {
		return nil, fail(err), true
	}
	var sec state.Secrets
	if p.Secrets != nil {
		sec = state.Secrets{Username: p.Secrets.Username, Password: p.Secrets.Password,
			PrivateKey: p.Secrets.PrivateKey, PresharedKey: p.Secrets.PresharedKey, OTP: p.Secrets.OTP}
	}
	if in := p.Secrets; in != nil && in.Inline != nil {
		for n, v := range map[string]string{"key": in.Inline.Key, "tls-auth": in.Inline.TLSAuth, "tls-crypt": in.Inline.TLSCrypt, "tls-crypt-v2": in.Inline.TLSCryptV2} {
			if v == "" {
				continue
			}
			if _, err := ovpn.ValidateInline(n, v); err != nil {
				return nil, &rpcError{CodeInvalidPar, err.Error()}, true
			}
		}
		sec.Inline = state.InlineSecrets{Key: in.Inline.Key, TLSAuth: in.Inline.TLSAuth, TLSCrypt: in.Inline.TLSCrypt, TLSCryptV2: in.Inline.TLSCryptV2}
	}
	if prof.Secrets.KeyringRef != "" && (prof.Type == profile.TypeOpenVPN && sec.Username == "" && sec.Inline == (state.InlineSecrets{}) || prof.Type == profile.TypeWireGuard && sec.PrivateKey == "") {
		return nil, &rpcError{CodeInvalidPar, "missing secrets for this profile"}, true
	}
	err = s.Mgr.Up(s.ctx, prof, sec)
	sec = state.Secrets{} // not kept
	if err != nil {
		return nil, connErr(err), true
	}
	return map[string]any{"ok": true}, nil, true
}

// connErr maps a manager error; driver errors never contain secret values.
func connErr(err error) *rpcError {
	switch {
	case errors.Is(err, state.ErrAlreadyActive):
		return &rpcError{CodeBusy, "profile already active"}
	case errors.Is(err, driver.ErrSecrets):
		return &rpcError{CodeInvalidPar, err.Error()}
	}
	slog.Error("vpn", "err", err)
	return &rpcError{-32603, "connection failed: " + trunc(err.Error())}
}

func trunc(m string) string {
	if r := []rune(m); len(r) > 900 {
		return string(r[:900])
	}
	return m
}

func (s *Server) learnAccept(id string, cidrs []string) (any, *rpcError, bool) {
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err != nil || p != p.Masked() || p.Addr().Zone() != "" {
			return nil, &rpcError{CodeInvalidPar, "invalid or non-canonical CIDR"}, true
		}
	}
	p, err := s.Store.Get(id)
	if err != nil {
		return nil, fail(err), true
	}
	sc := p.Scope
	for _, c := range cidrs {
		if !slices.Contains(sc.CIDRs, c) {
			sc.CIDRs = append(slices.Clone(sc.CIDRs), c)
		}
		if !slices.Contains(sc.Learned, c) {
			sc.Learned = append(slices.Clone(sc.Learned), c)
		}
	}
	x, err := s.Store.Update(id, profile.Update{Scope: &sc})
	if err != nil {
		return nil, fail(err), true
	}
	return view(x), nil, true
}

// status maps Manager.Status on result_status; scope is the active profile's scope.cidrs.
func (s *Server) status() map[string]any {
	st := s.Mgr.Status()
	var profileID, lhost, lhost6, since, iface, engagement any
	scope := []string{}
	if st.Profile != "" {
		profileID = st.Profile
		if s.Store != nil {
			if p, err := s.Store.Get(st.Profile); err == nil {
				scope = nn(slices.Clone(p.Scope.CIDRs))
				engagement = map[string]string{"not_before": p.Engagement.NotBefore, "not_after": p.Engagement.NotAfter}
			}
		}
	}
	if a, err := netip.ParseAddr(st.LHOST); err == nil && a.Is4() {
		lhost = st.LHOST
	}
	if a, err := netip.ParseAddr(st.LHOST6); err == nil && a.Is6() {
		lhost6 = st.LHOST6
	}
	if st.Since != nil {
		since = st.Since.UTC().Format(time.RFC3339)
	}
	if st.Iface != "" {
		iface = st.Iface
	}
	var evDir, evErr any
	if st.Evidence.Dir != "" {
		evDir = st.Evidence.Dir
	}
	if st.Evidence.LastError != "" {
		evErr = trunc(st.Evidence.LastError)
	}
	ev := map[string]any{"recording": st.Evidence.Recording, "dir": evDir, "last_error": evErr}
	return map[string]any{
		"state": st.State, "profile": profileID, "killswitch": st.Killswitch, "lhost": lhost, "lhost6": lhost6,
		"route_leaks": nn(st.RouteLeaks), "engagement": engagement,
		"scope": scope, "since": since, "reconnect": map[string]int{"attempt": st.Attempt, "max": st.Max},
		"interface": iface, "rx_bytes": st.Rx, "tx_bytes": st.Tx, "evidence": ev,
	}
}

// diagnostics maps Manager.Inspect and the live routes on result_diagnostics; never a secret.
func (s *Server) diagnostics() map[string]any {
	st := map[string]any{"state": state.Disarmed, "interface": nil, "rules": nil, "routes": []string{}, "route_leaks": []string{},
		"dns": map[string]any{"backend": nil, "servers": []string{}, "domains": []string{}}, "handshake_age_s": nil}
	if s.Mgr == nil {
		return st
	}
	ms := s.Mgr.Status()
	in := s.Mgr.Inspect()
	st["state"], st["route_leaks"] = ms.State, nn(ms.RouteLeaks)
	if ms.Iface != "" {
		st["interface"] = ms.Iface
		if rs, err := s.routes(ms.Iface); err == nil {
			r := []string{}
			for _, p := range rs {
				r = append(r, p.String())
			}
			st["routes"] = r
		}
	}
	if in.Rules {
		mode := nft.Locked
		if in.Mode == state.Armed {
			mode = nft.Armed
		}
		if rs, err := nft.Build(in.Spec, mode); err != nil {
			slog.Warn("diagnostics: cannot render rules", "err", err)
		} else {
			st["rules"] = rs.Render()
		}
	}
	be := any(nil)
	if in.DNS.Backend != "" {
		be = in.DNS.Backend
	}
	st["dns"] = map[string]any{"backend": be, "servers": nn(in.DNS.Servers), "domains": nn(in.DNS.Domains)}
	if in.HandshakeAge != nil {
		st["handshake_age_s"] = int64(in.HandshakeAge.Seconds())
	}
	return st
}

// stream acks events_subscribe then pushes one notification per event until the
// client closes or the server stops. No read deadline on this connection.
func (s *Server) stream(conn net.Conn, sc *bufio.Scanner, id any) {
	ch, cancel := s.Mgr.Bus.Subscribe() // before the ack: no event missed after it
	defer cancel()
	send(conn, id, map[string]any{"ok": true}, nil)
	conn.SetReadDeadline(time.Time{})
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		for sc.Scan() { // ignore anything the client sends; ends on close
		}
	}()
	for {
		select {
		case <-gone:
			return
		case <-s.ctx.Done():
			return
		case e, ok := <-ch:
			if !ok {
				return
			}
			b, _ := json.Marshal(struct {
				JSONRPC string       `json:"jsonrpc"`
				Method  string       `json:"method"`
				Params  events.Event `json:"params"`
			}{"2.0", "event", e})
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(append(b, '\n')); err != nil {
				return
			}
		}
	}
}
