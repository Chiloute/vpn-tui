package ovpn

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

const base = "client\nremote a.example.com 1194\n"

const pemOK = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"

func readTD(t *testing.T, n string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + n)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAccepted(t *testing.T) {
	tests := []struct {
		file string
		want []Remote
	}{
		{"thm.ovpn", []Remote{{"ga-eu-west-3-vpn.vm.tryhackme.com", 1194, "udp"}}},
		{"htb.ovpn", []Remote{{"edge-eu-free-1.hackthebox.eu", 1337, "udp"}}},
		{"htb-extra.ovpn", []Remote{{"edge-eu-free-1.hackthebox.eu", 1337, "udp"}}},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			c, err := Parse(readTD(t, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(c.Remotes, tc.want) {
				t.Fatalf("remotes = %+v", c.Remotes)
			}
			if !bytes.HasSuffix(c.Sanitized, []byte("\n")) {
				t.Fatal("no trailing \\n")
			}
			c2, err := Parse(c.Sanitized)
			if err != nil {
				t.Fatalf("re-parse: %v", err)
			}
			if !reflect.DeepEqual(c, c2) || !bytes.Equal(c.Sanitized, c2.Sanitized) {
				t.Fatal("not idempotent")
			}
			if tc.file == "htb.ovpn" && !bytes.Contains(c.Sanitized, []byte("\ncomp-lzo no\n")) {
				t.Fatalf("bare comp-lzo not rewritten:\n%s", c.Sanitized)
			}
		})
	}
}

func TestSanitizedOnlyAllowed(t *testing.T) {
	c, err := Parse(readTD(t, "thm.ovpn"))
	if err != nil {
		t.Fatal(err)
	}
	inBlock := false
	for _, l := range strings.Split(strings.TrimSpace(string(c.Sanitized)), "\n") {
		switch {
		case strings.HasPrefix(l, "</"):
			inBlock = false
		case strings.HasPrefix(l, "<"):
			inBlock = true
		case inBlock:
		default:
			d := strings.Fields(l)[0]
			if _, ok := allowed[d]; !ok && d != "remote" {
				t.Errorf("directive not in allowlist: %q", d)
			}
		}
	}
}

func TestRemoteNormalisation(t *testing.T) {
	c, err := Parse([]byte("proto tcp-client\nremote 10.0.0.1\nremote b.example.com 443 udp6\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Remote{{"10.0.0.1", 1194, "tcp"}, {"b.example.com", 443, "udp"}}
	if !reflect.DeepEqual(c.Remotes, want) {
		t.Fatalf("%+v", c.Remotes)
	}
}

func TestTokenizerAndComments(t *testing.T) {
	c, err := Parse([]byte("# c\n; c\n\n  client  \nremote \"a.example.com\" '443'\n"))
	if err != nil {
		t.Fatal(err)
	}
	if string(c.Sanitized) != "client\nremote a.example.com 443\n" {
		t.Fatalf("%q", c.Sanitized)
	}
}

func TestRejected(t *testing.T) {
	cases := map[string]string{
		"up":                    "up /bin/sh",
		"down":                  "down /bin/sh",
		"route-up":              "route-up /x",
		"route-pre-down":        "route-pre-down /x",
		"ipchange":              "ipchange /x",
		"tls-verify":            "tls-verify /x",
		"learn-address":         "learn-address /x",
		"client-connect":        "client-connect /x",
		"client-disconnect":     "client-disconnect /x",
		"auth-user-pass-verify": "auth-user-pass-verify /x via-env",
		"script-security":       "script-security 2",
		"plugin":                "plugin /lib.so",
		"iproute":               "iproute /x",
		"config":                "config /etc/other.ovpn",
		"cd":                    "cd /",
		"chroot":                "chroot /",
		"writepid":              "writepid /x",
		"log":                   "log /x",
		"log-append":            "log-append /x",
		"status":                "status /x",
		"management":            "management 127.0.0.1 7505",
		"management-hold":       "management-hold",
		"daemon":                "daemon",
		"setenv":                "setenv A B",
		"setenv-safe":           "setenv-safe A B",
		"pkcs11-providers":      "pkcs11-providers /x.so",
		"pkcs11-id":             "pkcs11-id x",
		"ca file":               "ca /etc/ssl/x.pem",
		"cert file":             "cert /x",
		"key file":              "key /x",
		"tls-auth file":         "tls-auth /x 1",
		"tls-crypt file":        "tls-crypt /x",
		"tls-crypt-v2 file":     "tls-crypt-v2 /x",
		"askpass":               "askpass /x",
		"auth-user-pass file":   "auth-user-pass /etc/shadow",
		"double dash":           "--client",
		"double dash up":        "--up /bin/sh",
		"unknown":               "foo bar",
		"dev tap":               "dev tap",
		"dev-type tap":          "dev-type tap",
		"comp-lzo yes":          "comp-lzo yes",
		"cipher none":           "cipher none",
		"auth none":             "auth none",
		"allow-compression yes": "allow-compression asym",
		"verb alpha":            "verb abc",
		"verb negative":         "verb -1",
		"ping alpha":            "ping x",
		"remote bad host":       "remote bad_host!.com",
		"remote semicolon":      "remote a.com;id 1194",
		"remote port 0":         "remote a.com 0",
		"remote port big":       "remote a.com 65536",
		"remote proto":          "remote a.com 1194 sctp",
		"remote numeric host":   "remote 127.1",
		"remote 4 args":         "remote a.com 1194 udp x",
		"proto bad":             "proto icmp",
		"remote-cert-tls bad":   "remote-cert-tls x",
		"cipher shell":          "cipher $(id)",
		"unclosed quote":        "cipher \"AES",
		"redirect bad":          "redirect-gateway foo",
		"route bad":             "route $(id)",
		"explicit-exit-notify":  "explicit-exit-notify x",
		"tls-version-min bad":   "tls-version-min 1.2 x",
		"key-direction 2":       "key-direction 2",
	}
	for name, l := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(base + l + "\n"))
			var re *RejectError
			if !errors.As(err, &re) {
				t.Fatalf("expected RejectError, got %v", err)
			}
			if re.Line != 3 {
				t.Fatalf("line = %d (%v)", re.Line, err)
			}
		})
	}
}

func TestReasons(t *testing.T) {
	_, err := Parse([]byte(base + "up /bin/sh\n"))
	if err == nil || err.Error() != "line 3: directive \"up\" is forbidden (runs a script)" {
		t.Fatalf("%v", err)
	}
	_, err = Parse([]byte(base + "foo\n"))
	if re := new(RejectError); !errors.As(err, &re) || re.Reason != "is not allowed" {
		t.Fatalf("%v", err)
	}
}

func TestBadInputs(t *testing.T) {
	blk := func(n, c string) string { return base + "<" + n + ">\n" + c + "</" + n + ">\n" }
	cases := map[string]string{
		"too big":          base + "#" + strings.Repeat("a", MaxSize),
		"NUL":              base + "verb 3\x00\n",
		"bad utf8":         base + "# \xff\xfe\n",
		"ctrl char":        base + "verb 3\x1b\n",
		"no remote":        "client\n",
		"unclosed block":   base + "<ca>\n" + pemOK,
		"nested block":     base + "<ca>\n<cert>\n" + pemOK + "</cert>\n</ca>\n",
		"unknown block":    blk("foo", pemOK),
		"stray close":      base + "</ca>\n",
		"secret block":     blk("auth-user-pass", "user\npass\n"),
		"not pem":          blk("ca", "hello\n"),
		"empty block":      blk("ca", ""),
		"pem unterminate":  blk("ca", "-----BEGIN CERTIFICATE-----\nAAAA\n"),
		"pem mismatch":     blk("ca", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END KEY-----\n"),
		"pem bad char":     blk("ca", "-----BEGIN CERTIFICATE-----\nAA;id\n-----END CERTIFICATE-----\n"),
		"directive in pem": blk("ca", pemOK+"up /bin/sh\n"),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(in)); err == nil {
				t.Fatal("expected an error")
			} else if !errors.As(err, new(*RejectError)) {
				t.Fatalf("type %T", err)
			}
		})
	}
	_, err := Parse([]byte(blk("auth-user-pass", "u\np\n")))
	if err == nil || !strings.Contains(err.Error(), "plaintext secret: the client must move it to the keyring") {
		t.Fatalf("%v", err)
	}
}

func TestTestdataRejected(t *testing.T) {
	for _, f := range []string{"thm-with-secrets.ovpn", "evil-up.ovpn", "evil-script-security.ovpn", "evil-unclosed.ovpn"} {
		if _, err := Parse(readTD(t, f)); err == nil {
			t.Errorf("%s accepted", f)
		}
	}
}

func TestAllowedDirectives(t *testing.T) {
	in := base + `dev tun
dev-type tun
proto udp
remote-random
resolv-retry 5
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name srv name
cipher AES-256-CBC
data-ciphers AES-256-GCM:AES-128-GCM
data-ciphers-fallback AES-128-CBC
auth SHA256
tls-version-min 1.2 or-highest
tls-cipher TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256
key-direction 1
explicit-exit-notify
verb 3
mute 20
comp-lzo no
allow-compression no
auth-user-pass
auth-nocache
connect-retry 5 10
connect-timeout 10
server-poll-timeout 10
ping 10
ping-restart 60
pull
route-nopull
route 10.0.0.0 255.0.0.0 vpn_gateway
redirect-gateway def1 bypass-dhcp
block-outside-dns
`
	if _, err := Parse([]byte(in)); err != nil {
		t.Fatal(err)
	}
}

const genkeyHdr = "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\nabcd\n-----END OpenVPN Static key V1-----\n"

func TestPEMComments(t *testing.T) {
	for _, blk := range []string{"tls-crypt", "tls-auth"} {
		c, err := Parse([]byte(base + "<" + blk + ">\n" + genkeyHdr + "</" + blk + ">\n"))
		if err != nil {
			t.Fatalf("%s: %v", blk, err)
		}
		if bytes.Contains(c.Sanitized, []byte("#")) || !bytes.Contains(c.Sanitized, []byte("abcd")) {
			t.Fatalf("%s: sanitized = %q", blk, c.Sanitized)
		}
		c2, err := Parse(c.Sanitized)
		if err != nil || !bytes.Equal(c2.Sanitized, c.Sanitized) {
			t.Fatalf("%s: not idempotent: %v", blk, err)
		}
	}
	c, err := Parse([]byte(base + "<ca>\n" + pemOK + "# between\n" + pemOK + "; after\n</ca>\n"))
	if err != nil || bytes.ContainsAny(c.Sanitized, "#;") {
		t.Fatalf("chain: %v", err)
	}
	c, err = Parse(readTD(t, "thm-genkey.ovpn"))
	if err != nil || bytes.Contains(c.Sanitized, []byte("#")) {
		t.Fatalf("fixture: %v", err)
	}
	for name, in := range map[string]string{
		"free text":     base + "<ca>\nhello\n" + pemOK + "</ca>\n",
		"in PEM":        base + "<ca>\n-----BEGIN CERTIFICATE-----\n# x\nAAAA\n-----END CERTIFICATE-----\n</ca>\n",
		"fake close":    base + "<tls-crypt>\n" + genkeyHdr + "#</tls-crypt>\nup /bin/sh\n",
		"commented tag": base + "<ca>\n" + pemOK + "# </ca>\n</ca>\n",
	} {
		c, err := Parse([]byte(in))
		if err == nil {
			t.Errorf("%s: accepted: %q", name, c.Sanitized)
		}
	}
}

func TestTimingDirectives(t *testing.T) {
	ok := map[string]string{ // input line -> sanitized line
		"tls-client":          "tls-client",
		"keepalive 10 60":     "keepalive 10 60",
		"keepalive 1 2":       "keepalive 1 2",
		"keepalive 3600 7200": "keepalive 3600 7200",
		"keepalive 010 060":   "keepalive 10 60",
		"reneg-sec 0":         "reneg-sec 0",
		"reneg-sec 3600":      "reneg-sec 3600",
		"reneg-sec 604800":    "reneg-sec 604800",
		"reneg-sec 3600 600":  "reneg-sec 3600 600",
		"mssfix":              "mssfix",
		"mssfix 576":          "mssfix 576",
		"mssfix 0":            "mssfix 0",
		"mssfix 1450":         "mssfix 1450",
		"mssfix 9000":         "mssfix 9000",
	}
	for in, want := range ok {
		t.Run("ok "+in, func(t *testing.T) {
			c, err := Parse([]byte(base + in + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			if string(c.Sanitized) != base+want+"\n" {
				t.Fatalf("sanitized = %q", c.Sanitized)
			}
			c2, err := Parse(c.Sanitized)
			if err != nil || !bytes.Equal(c.Sanitized, c2.Sanitized) {
				t.Fatalf("not idempotent: %v", err)
			}
		})
	}
	bad := []string{
		"tls-client x", "tls-client 1",
		"keepalive", "keepalive 10", "keepalive 10 60 1", "keepalive a 60", "keepalive 10 b",
		"keepalive 0 60", "keepalive 3601 7200", "keepalive 10 7201", "keepalive 10 10", "keepalive 60 10",
		"keepalive -1 10", "keepalive 10.5 60", `keepalive "10 60"`, "keepalive 10 60#", "keepalive 10 60\r x",
		"keepalive 10 '60;id'", "keepalive 99999999999 99999999999",
		"reneg-sec", "reneg-sec a", "reneg-sec -1", "reneg-sec 604801", "reneg-sec 1 2 3", "reneg-sec 3600 604801",
		"reneg-sec 3600 x", "reneg-sec 36#00", `reneg-sec 3600"`, "reneg-sec 3600\r id", "reneg-sec 3600 '1;id'",
		"mssfix 575", "mssfix 9001", "mssfix a", "mssfix -1", "mssfix 1400 mtu", "mssfix mtu",
		"mssfix 1400 1500", `mssfix "1400`, "mssfix 14#00", "mssfix 1400\r id", "mssfix '1400;id'",
	}
	for _, l := range bad {
		t.Run("bad "+l, func(t *testing.T) {
			_, err := Parse([]byte(base + l + "\n"))
			if !errors.As(err, new(*RejectError)) {
				t.Fatalf("expected RejectError, got %v", err)
			}
		})
	}
}

func TestCorpPfsense(t *testing.T) {
	c, err := Parse(readTD(t, "corp-pfsense.ovpn"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(c.Sanitized)
	for _, w := range []string{"\nblock-outside-dns\n", "\npull-filter ignore \"dhcp-option DNS6\"\n", "\nstatic-challenge \"Enter OTP code\" 1\n"} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in:\n%s", w, s)
		}
	}
	if strings.Contains(s, "setenv") {
		t.Error("setenv leaked")
	}
	if _, err := Parse(c.Sanitized); err != nil {
		t.Fatalf("re-parse: %v", err)
	}
}

func TestEnterpriseDirectives(t *testing.T) {
	ok := []string{
		"tun-mtu 576", "tun-mtu 9000", "fragment 0", "fragment 1300", "float", "sndbuf 0", "rcvbuf 16777216",
		"lport 1", "remote-cert-ku 80", "route-metric 0", "push-peer-info",
		"pull-filter accept \"route 10.\"", "pull-filter reject x",
		"http-proxy 10.0.0.1 8080", "socks-proxy p.example.com", "socks-proxy p.example.com 1080",
		"dhcp-option DNS 1.1.1.1", "dhcp-option DNS6 2606:4700::1111", "dhcp-option DOMAIN-SEARCH a.example.com",
		"static-challenge \"OTP\" 0", "setenv opt block-outside-dns",
	}
	for _, d := range ok {
		if _, err := Parse([]byte(base + d + "\n")); err != nil {
			t.Errorf("%q rejected: %v", d, err)
		}
	}
	bad := []string{
		"tun-mtu 575", "tun-mtu 9001", "tun-mtu", "fragment 100", "fragment 9001", "float 1",
		"sndbuf 16777217", "rcvbuf -1", "lport 0", "lport 65536", "remote-cert-ku xyz", "remote-cert-ku 12345", "remote-cert-ku",
		"route-metric 65536", "push-peer-info x",
		"pull-filter allow x", "pull-filter accept \"a'b\"", "pull-filter accept 'a\"b'", "pull-filter accept \"a\\b\"", "pull-filter accept", "pull-filter accept \"a#b\"", "pull-filter accept \"a;b\"", "static-challenge \"a#b\" 1", "static-challenge \"a;b\" 1",
		"http-proxy 10.0.0.1", "http-proxy 10.0.0.1 8080 /etc/shadow", "http-proxy 10.0.0.1 8080 auto",
		"http-proxy 10.0.0.1 8080 stdin", "http-proxy bad_host! 8080", "http-proxy 10.0.0.1 0",
		"socks-proxy p.example.com 1080 /tmp/auth", "socks-proxy p.example.com 70000", "socks-proxy",
		"dhcp-option DNS notip", "dhcp-option DNS6 fe80::1%eth0", "dhcp-option DOMAIN a;b", "dhcp-option DISABLE-NBT",
		"dhcp-option DNS", "static-challenge \"a\" 2", "static-challenge \"a\"", "static-challenge a\\b 1",
		"setenv FOO bar", "setenv opt block-outside-dns x", "setenv opt other", "setenv opt", "pkcs12 /tmp/x.p12",
	}
	for _, d := range bad {
		if _, err := Parse([]byte(base + d + "\n")); err == nil {
			t.Errorf("%q accepted", d)
		}
	}
}

const staticKey = "-----BEGIN OpenVPN Static key V1-----\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n00112233445566778899aabbccddeeff\n-----END OpenVPN Static key V1-----\n"

func TestParseKeyringMarker(t *testing.T) {
	base := "client\nremote 192.0.2.1 1194\n"
	c, err := Parse([]byte(base + "<key>\n@keyring\n</key>\n<tls-crypt>\n  @keyring\n</tls-crypt>\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Inline, ",") != "key,tls-crypt" || !strings.Contains(string(c.Sanitized), "<key>\n@keyring\n</key>\n") {
		t.Errorf("%v %q", c.Inline, c.Sanitized)
	}
	for _, blk := range []string{"ca", "cert"} {
		if _, err := Parse([]byte(base + "<" + blk + ">\n@keyring\n</" + blk + ">\n")); err == nil {
			t.Errorf("marker accepted in <%s>", blk)
		}
	}
	if _, err := Parse([]byte(base + "<key>\n@keyring\nx\n</key>\n")); err == nil {
		t.Error("marker mixed with content accepted")
	}
	// legacy profile: plaintext blocks still parse, no marker
	c, err = Parse([]byte(base + "<tls-crypt>\n" + staticKey + "</tls-crypt>\n"))
	if err != nil || len(c.Inline) != 0 {
		t.Errorf("legacy: %v %v", c, err)
	}
}

func TestValidateInline(t *testing.T) {
	const pk = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	ok := map[string]string{"key": pk, "tls-auth": staticKey, "tls-crypt": staticKey,
		"tls-crypt-v2": "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n-----END OpenVPN tls-crypt-v2 client key-----\n"}
	for n, v := range ok {
		if _, err := ValidateInline(n, v); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	bad := map[string][2]string{"wrong label": {"tls-crypt", pk}, "key as static": {"key", staticKey}, "empty": {"key", "\n"},
		"junk": {"key", "hello"}, "two objects": {"key", pk + pk}, "too big": {"key", strings.Repeat("A", MaxInline+1)}, "unknown": {"ca", pk}}
	for n, a := range bad {
		if _, err := ValidateInline(a[0], a[1]); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
}

func TestInlineInjectionRejected(t *testing.T) {
	const pk = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	payloads := map[string]string{
		"close tag + plugin": "-----BEGIN PRIVATE KEY-----\n</key>: x\nplugin \"/tmp/e.so\" \"a: b\"\n-----END PRIVATE KEY-----\n",
		"header NUL":         "-----BEGIN PRIVATE KEY-----\nA: b\x00c\n-----END PRIVATE KEY-----\n",
		"header CR":          "-----BEGIN PRIVATE KEY-----\nA: b\rup x\n-----END PRIVATE KEY-----\n",
		"unknown header":     "-----BEGIN PRIVATE KEY-----\nA: b\nAAAA\n-----END PRIVATE KEY-----\n",
		"script-security":    pk + "script-security 2\n",
		"bare close":         "-----BEGIN PRIVATE KEY-----\n</key>\n-----END PRIVATE KEY-----\n",
		"ca tag":             "-----BEGIN PRIVATE KEY-----\n<ca>\n-----END PRIVATE KEY-----\n",
		"CR middle":          "-----BEGIN PRIVATE KEY-----\nAA\rAA\n-----END PRIVATE KEY-----\n",
		"NUL":                "-----BEGIN PRIVATE KEY-----\nAA\x00AA\n-----END PRIVATE KEY-----\n",
		"comment injection":  "# x\rplugin y\n" + pk,
	}
	for n, v := range payloads {
		for _, blk := range []string{"key", "tls-crypt"} {
			if _, err := ValidateInline(blk, v); err == nil {
				t.Errorf("ValidateInline(%s) accepted %s", blk, n)
			} else if strings.Contains(err.Error(), "plugin") || strings.Contains(err.Error(), "script-security") {
				t.Errorf("error leaks the value: %v", err)
			}
		}
		for _, blk := range []string{"key", "tls-crypt", "ca"} {
			f := "client\nremote 192.0.2.1 1194\n<" + blk + ">\n" + v + "</" + blk + ">\n"
			if _, err := Parse([]byte(f)); err == nil {
				t.Errorf("Parse(<%s>) accepted %s", blk, n)
			}
		}
	}
}

func TestECParamsAndLongLines(t *testing.T) {
	const params = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
	const ecKey = "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n"
	if _, err := Parse([]byte(base + "<key>\n" + params + ecKey + "</key>\n")); err != nil {
		t.Fatalf("EC PARAMETERS rejected by Parse: %v", err)
	}
	if _, err := ValidateInline("key", params+ecKey); err == nil {
		t.Fatal("EC PARAMETERS accepted by ValidateInline")
	}
	for name, in := range map[string]string{
		"params alone":    params,
		"params then RSA": params + "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
		"key then params": ecKey + params,
	} {
		if _, err := Parse([]byte(base + "<key>\n" + in + "</key>\n")); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	long := func(n int) string {
		return "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A", n) + "\n-----END PRIVATE KEY-----\n"
	}
	if _, err := Parse([]byte(base + "<key>\n" + long(100) + "</key>\n")); err != nil {
		t.Fatalf("100-char line rejected by Parse: %v", err)
	}
	if _, err := ValidateInline("key", long(100)); err == nil {
		t.Fatal("100-char line accepted by ValidateInline")
	}
	if _, err := Parse([]byte(base + "<key>\n" + long(129) + "</key>\n")); err == nil {
		t.Fatal("129-char line accepted by Parse")
	}
}
