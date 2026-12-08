import { expect, test } from "bun:test";
import { RpcError, type RpcEvent, type SubscribeOpts } from "../rpc/client";
import { detectType, extractSecrets } from "../import";
import { bannerModel, createStore, previewImport, type Status } from "./index";

const WG_PRIV = "A".repeat(43) + "=";
const WG_PSK = "B".repeat(43) + "=";
const status = (o: Partial<Status> = {}): Status => ({
  state: "disarmed", profile: null, killswitch: false, lhost: null, lhost6: null, route_leaks: [], engagement: null, scope: [], since: null,
  reconnect: { attempt: 0, max: 10 }, interface: null, rx_bytes: 0, tx_bytes: 0, evidence: { recording: false, dir: null, last_error: null }, ...o,
});
const profile = (id: string, o: any = {}) => ({
  id, name: id, type: "openvpn", tags: [], color: "#fff", scope: { cidrs: [], exclude: [], learned: [], forbidden: [] },
  killswitch: true, dns: { servers: [], force: false, domains: [] }, evidence: { enabled: false, full_payload: false, recipients: [], rotate_minutes: 15, rotate_mb: 100, max_mb: 10240, retention_days_pcap: 30, retention_days_flows: 365 }, engagement: { not_before: "", not_after: "", record_egress: false }, hosts: {}, remote: null, has_secrets: false, ...o,
});
const ev = (kind: string, detail = "", p: string | null = "a"): RpcEvent => ({ time: "2026-01-01T10:00:00Z", profile: p, state: "armed", kind, detail });

function harness(o: { status?: Status; profiles?: any[]; handlers?: Record<string, (p: any) => unknown>; now?: () => number } = {}) {
  const calls: { method: string; params: any; opts?: any }[] = [];
  const subs: SubscribeOpts[] = [];
  let onEvent: (e: RpcEvent) => void = () => {};
  const stored: any[] = [], deleted: string[] = [], lhosts: (string | null)[] = [];
  let secrets: any = null;
  const store = createStore({
    retryMs: 10,
    call: async (method, params, opts) => {
      calls.push({ method, params, opts });
      const h = o.handlers?.[method];
      if (h) return h(params) as any;
      if (method === "status") return (o.status ?? status()) as any;
      if (method === "list") return { profiles: o.profiles ?? [] };
      if (method === "logs") return { events: [ev("up")] };
      return { ok: true };
    },
    subscribe: (cb, opts) => {
      onEvent = cb;
      subs.push(opts!);
      return { close() {} };
    },
    loadSecrets: async () => secrets,
    storeSecrets: async (id, s) => { stored.push([id, s]); },
    deleteSecrets: async (id) => { deleted.push(id); },
    writeLhost: (ip) => { lhosts.push(ip); },
    readFile: () => "client\nremote h 1194\n",
    now: o.now,
  });
  return { store, calls, subs, stored, deleted, lhosts, emit: (e: RpcEvent) => onEvent(e), setSecrets: (s: any) => (secrets = s) };
}
const methods = (h: { calls: { method: string }[] }) => h.calls.map((c) => c.method);
const tick = () => Bun.sleep(30);

test("start: refresh, 7d logs, subscription, resubscribe after cut, capped events", async () => {
  const h = harness({ status: status({ lhost: "10.8.0.2" }) });
  await h.store.start();
  expect(methods(h).slice(0, 3)).toEqual(["status", "list", "logs"]);
  expect(h.lhosts).toEqual(["10.8.0.2"]);
  expect(h.store.getState().events.length).toBe(1);
  expect(h.subs.length).toBe(1);
  h.subs[0]!.onOpen!();
  expect(h.store.getState().daemonReachable).toBe(true);
  h.subs[0]!.onClose!();
  expect(h.store.getState().daemonReachable).toBe(false);
  await tick();
  expect(h.subs.length).toBe(2);
  for (let i = 0; i < 600; i++) h.emit(ev("up"));
  expect(h.store.getState().events.length).toBe(500);
  h.store.stop();
  h.subs[1]!.onClose!();
  await tick();
  expect(h.subs.length).toBe(2);
});

test("scope_learned -> pendingScope with diff, then acceptScope", async () => {
  const h = harness({ profiles: [profile("a", { scope: { cidrs: ["10.0.0.0/24"], exclude: [], learned: [] } })] });
  await h.store.start();
  h.emit(ev("scope_learned", "10.0.0.0/24,10.1.0.0/24"));
  expect(h.store.getState().pendingScope).toEqual({ profile: "a", cidrs: ["10.0.0.0/24", "10.1.0.0/24"], added: ["10.1.0.0/24"], existing: ["10.0.0.0/24"] });
  await h.store.acceptScope();
  expect(h.calls.find((c) => c.method === "scope_learn_accept")!.params).toEqual({ id: "a", cidrs: ["10.0.0.0/24", "10.1.0.0/24"] });
  expect(h.store.getState().pendingScope).toBeNull();
  h.store.stop();
});

test("act: a second action while busy is ignored, panic-off is not", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const h = harness({ profiles: [profile("a")], handlers: { up: () => gate.then(() => ({ ok: true })) } });
  const first = h.store.toggle("a");
  await tick();
  expect(h.store.getState().busy).toBe("up");
  await h.store.toggle("a"); // double key press: no second up
  expect(methods(h).filter((m) => m === "up").length).toBe(1);
  const panic = h.store.panicOff();
  await tick();
  expect(methods(h)).toContain("panic_off");
  release();
  await Promise.all([first, panic]);
  expect(h.store.getState().busy).toBeNull();
});

test("refresh: an older refresh never overwrites a newer one", async () => {
  const gates: (() => void)[] = [];
  let n = 0;
  const h = harness({
    handlers: {
      status: () => {
        const me = ++n;
        return new Promise((r) => gates.push(() => r(status({ state: me === 1 ? "armed" : "disarmed" }))));
      },
    },
  });
  const r1 = h.store.refresh();
  const r2 = h.store.refresh();
  await tick();
  gates[1]!(); // newest answers first
  await r2;
  gates[0]!(); // stale answer arrives last
  await r1;
  expect(h.store.getState().status?.state).toBe("disarmed");
});

test("toggle: up without secrets, up with secrets (90 s), down if active, busy reset to null", async () => {
  const h = harness({ profiles: [profile("a"), profile("b", { has_secrets: true })] });
  const busy: any[] = [];
  h.store.onChange((s) => busy.push(s.busy));
  await h.store.toggle("a");
  const up = h.calls.find((c) => c.method === "up")!;
  expect(up.params).toEqual({ id: "a" });
  expect(up.opts.timeoutMs).toBe(90_000);
  expect(busy).toContain("up");
  expect(h.store.getState().busy).toBeNull();

  await h.store.toggle("b");
  expect(h.store.getState().lastError).toMatch(/not found/);
  h.setSecrets({ username: "u", password: "p" });
  await h.store.toggle("b");
  expect(h.calls.filter((c) => c.method === "up")[1]!.params).toEqual({ id: "b", secrets: { username: "u", password: "p" } });

  const h2 = harness({ status: status({ state: "armed", profile: "a", killswitch: true }), profiles: [profile("a")] });
  await h2.store.refresh();
  await h2.store.toggle("a");
  expect(methods(h2)).toContain("down");
  expect(methods(h2)).not.toContain("up");
});

test("panicOff, down, updateProfile, deleteProfile", async () => {
  const h = harness();
  await h.store.panicOff();
  await h.store.down();
  await h.store.updateProfile("a", { name: "Z" });
  await h.store.deleteProfile("a");
  expect(methods(h).filter((m) => !["status", "list"].includes(m))).toEqual(["panic_off", "down", "profile_update", "profile_delete"]);
  expect(h.calls.find((c) => c.method === "profile_update")!.params).toEqual({ id: "a", name: "Z" });
  expect(h.deleted).toEqual(["a"]);
});

test("import: secrets to keyring; rollback if storage fails; error without secret", async () => {
  const ovpn = "client\nremote h 1194\n<auth-user-pass>\nbob\nhunter2pass\n</auth-user-pass>\n";
  const h = harness();
  await h.store.importProfile({ filename: "x.ovpn", content: ovpn, name: "X" });
  expect(h.stored).toEqual([["x", { username: "bob", password: "hunter2pass" }]]);
  expect(JSON.stringify(h.calls.find((c) => c.method === "profile_import")!.params)).not.toContain("hunter2pass");

  const calls: string[] = [];
  const store = createStore({
    call: async (m) => { calls.push(m); return (m === "status" ? status() : m === "list" ? { profiles: [] } : { ok: true }) as any; },
    storeSecrets: async () => { throw new Error("keyring KO hunter2pass"); },
    writeLhost: () => {},
  });
  await store.importProfile({ filename: "x.ovpn", content: ovpn, name: "X" });
  expect(calls).toContain("profile_delete");
  expect(store.getState().lastError).toMatch(/import cancelled/);
  expect(store.getState().busy).toBeNull();

  const bad = await h.store.importProfile({ filename: "x.txt", content: "nothing" });
  expect(bad).toBeUndefined();
  expect(h.store.getState().lastError).toMatch(/unrecognized/);
  expect("error" in previewImport({ filename: "x.txt", content: "nothing" })).toBe(true);
  const pv: any = previewImport({ filename: "x.ovpn", content: ovpn });
  expect(pv.preview).toEqual({ type: "openvpn", id: "x", name: "x", endpoint: "h 1194", hasSecrets: true });
  const badId: any = previewImport({ filename: "x.ovpn", content: ovpn, id: "SiteVpnKPS" });
  expect(badId.error).toMatch(/invalid id "SiteVpnKPS"/);
});

test("daemon rejects the import: lastError passed through, nothing in the keyring", async () => {
  const h = harness({ handlers: { profile_import: () => { throw new RpcError(-32006, "profile already exists"); } } });
  await h.store.importProfile({ filename: "x.ovpn", content: "client\nremote h 1194\n" });
  expect(h.store.getState().lastError).toContain("profile already exists");
  expect(h.stored).toEqual([]);
});

test("createProfile OpenVPN: valid content, secrets to keyring, nothing in profile_import", async () => {
  const h = harness();
  await h.store.createProfile({
    name: "Mon VPN", remote: "vpn.example.org", port: 1194, proto: "udp",
    ca: "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----", cert: "CERT", key: "PRIVATEKEYDATA",
    tlsCrypt: "TLSCRYPTKEY", username: "alice", password: "s3cretpw",
  });
  const sent = h.calls.find((c) => c.method === "profile_import")!.params;
  expect(sent.type).toBe("openvpn");
  expect(sent.id).toBe("mon-vpn");
  expect(sent.content).toContain("remote vpn.example.org 1194");
  expect(sent.content).not.toContain("s3cretpw");
  expect(sent.content).not.toContain("PRIVATEKEYDATA");
  expect(sent.content).not.toContain("TLSCRYPTKEY");
  expect(sent.content).toContain("<key>\n@keyring\n</key>");
  const st = h.stored[0]![1] as any;
  expect(h.stored[0]![0]).toBe("mon-vpn");
  expect([st.username, st.password]).toEqual(["alice", "s3cretpw"]);
  expect(st.inline.key).toContain("PRIVATEKEYDATA");
  expect(st.inline.tls_crypt).toContain("TLSCRYPTKEY");
  expect(h.store.getState().lastError).toBeNull();
});

test("createProfile WireGuard: content passes detectType/extractSecrets, no secret sent", async () => {
  const h = harness();
  await h.store.createProfile({
    name: "wg1", address: "10.0.0.2/32", dns: ["1.1.1.1"], privateKey: WG_PRIV,
    peer: { publicKey: "C".repeat(43) + "=", endpoint: "1.2.3.4:51820", allowedIPs: ["10.0.0.0/24"], presharedKey: WG_PSK, keepalive: 25 },
  });
  const sent = h.calls.find((c) => c.method === "profile_import")!.params;
  expect(sent.type).toBe("wireguard");
  expect(sent.content).not.toContain(WG_PRIV);
  expect(sent.content).not.toContain(WG_PSK);
  expect(h.stored).toEqual([["wg1", { private_key: WG_PRIV, preshared_key: WG_PSK }]]);
  // the raw content produced is recognized
  const sentBack = sent.content as string;
  expect(detectType(sentBack, "x.conf")).toBe("wireguard");
  expect(extractSecrets("wireguard", sentBack.replace(/@keyring/, WG_PRIV).replace(/@keyring/, WG_PSK)).secrets).toEqual({ private_key: WG_PRIV, preshared_key: WG_PSK });
});

test("createProfile: an invalid secret does not appear in lastError", async () => {
  const h = harness();
  await h.store.createProfile({
    name: "wg2", address: "10.0.0.2/32", privateKey: "TOPSECRETbad",
    peer: { publicKey: "C".repeat(43) + "=", endpoint: "1.2.3.4:51820", allowedIPs: "0.0.0.0/0" },
  });
  const err = h.store.getState().lastError!;
  expect(err).toBeTruthy();
  expect(err).not.toContain("TOPSECRETbad");
});

test("bannerModel: all states", () => {
  const now = Date.parse("2026-01-01T10:01:05Z");
  const since = "2026-01-01T10:00:00Z";
  const ps = [profile("a", { scope: { cidrs: ["10.0.0.0/8"], exclude: [], learned: [] } })];
  const ok = bannerModel(status({ state: "armed", profile: "a", killswitch: true, lhost: "10.8.0.2", scope: ["10.0.0.0/8"], since, rx_bytes: 3000, tx_bytes: 1000 }), ps, null, { now, prev: { rx: 1000, tx: 0, at: now - 2000 } });
  expect(ok).toMatchObject({ label: "● CONNECTED a", tone: "ok", killswitch: true, lhost: "10.8.0.2", uptime: "00:01:05", rate: { rx: 1000, tx: 500 } });
  expect(ok.scope.warning).toBeNull();
  expect(bannerModel(status({ state: "armed", profile: "a", killswitch: false }), ps, null).tone).toBe("danger");
  expect(bannerModel(status({ state: "armed", profile: "z", killswitch: true }), ps, null).scope.warning).toBe("no scope");
  const rc = bannerModel(status({ state: "reconnecting", profile: "a", reconnect: { attempt: 2, max: 10 } }), ps, null);
  expect([rc.label, rc.tone]).toEqual(["◐ RECONNECTING 2/10", "warn"]);
  const lk = bannerModel(status({ state: "locked" }), ps, null);
  expect([lk.label, lk.tone]).toEqual(["■ LOCKED", "danger"]);
  const dis = bannerModel(status(), ps, null);
  expect([dis.label, dis.tone, dis.uptime, dis.rate]).toEqual(["○ DISCONNECTED", "neutral", null, null]);
});

test("bannerModel: color, leaks, lhost6, mission labels", () => {
  const now = Date.parse("2026-01-10T00:00:00Z");
  const win = (a: number, z: number) => ({ not_before: new Date(now + a).toISOString(), not_after: new Date(now + z).toISOString() });
  const H = 3600e3;
  const ps = [profile("a", { color: "base08" })];
  const m = (o: Partial<Status>) => bannerModel(status({ state: "armed", profile: "a", ...o }), ps, null, { now });
  const x = m({ lhost6: "fd00::2", route_leaks: ["1.1.1.1", "8.8.8.8"] });
  expect([x.profileColor, x.leaks, x.lhost6]).toEqual(["base08", ["1.1.1.1", "8.8.8.8"], "fd00::2"]);
  expect(bannerModel(status(), ps, null, { now }).profileColor).toBeNull();
  expect(m({}).leaks).toEqual([]);
  expect(m({}).engagement?.label).toBeNull();
  const lbl = (a: number, z: number) => m({ engagement: win(a, z) }).engagement?.label;
  expect(lbl(-H, 3 * 24 * H + 5 * H)).toBe("J-3");
  expect(lbl(-H, 5 * H)).toBe("expire dans 5h");
  expect(lbl(-3 * H, -H)).toBe("expiré");
  expect(lbl(2 * H, 9 * H)).toBe("commence dans 2h");
});

test("bannerModel: rec on, off, error, requested but not recording", () => {
  const ev = (o: Partial<NonNullable<Status["evidence"]>>) => ({ recording: false, dir: null, last_error: null, ...o });
  const on = { enabled: true, full_payload: false, recipients: ["age1x"], rotate_minutes: 15, rotate_mb: 100, max_mb: 10240, retention_days_pcap: 30, retention_days_flows: 365 };
  const ps = [profile("a", { evidence: on }), profile("b")];
  const now = Date.parse("2026-01-01T10:10:00Z");
  const old = "2026-01-01T10:00:00Z";
  const m = (o: Partial<Status>) => bannerModel(status({ state: "armed", profile: "a", since: old, ...o }), ps, null, { now }).rec;
  expect(m({ evidence: ev({ recording: true, dir: "/d" }) })).toEqual({ on: true, error: null });
  expect(m({ profile: "b" })).toEqual({ on: false, error: null });
  expect(m({ evidence: ev({ recording: true, last_error: "disk full" }) })).toEqual({ on: true, error: "disk full" });
  expect(m({ evidence: ev({}) })?.error).toContain("not recording");
  expect(m({ evidence: ev({}), since: null })?.error).toContain("not recording");
  const fresh = new Date(now - 2000).toISOString();
  expect(m({ evidence: ev({}), since: fresh })?.error).toBeNull();
  expect(m({ evidence: ev({ last_error: "boom" }), since: fresh })?.error).toBe("boom");
  expect(bannerModel(status(), ps, null).rec).toEqual({ on: false, error: null });
});

test("inline-only .ovpn: keyring gets inline at import, up sends secrets.inline", async () => {
  const content = `client
remote h 1194
<key>
-----BEGIN PRIVATE KEY-----
SECRETKEY
-----END PRIVATE KEY-----
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
SECRETTC
-----END OpenVPN Static key V1-----
</tls-crypt>
`;
  const h = harness({ profiles: [profile("x", { has_secrets: true })] });
  await h.store.importProfile({ filename: "x.ovpn", content, name: "X" });
  const sent = h.calls.find((c) => c.method === "profile_import")!.params;
  expect(sent.content).not.toContain("SECRET");
  const st = h.stored[0]![1] as any;
  expect(st.username).toBeUndefined();
  expect(Object.keys(st.inline).sort()).toEqual(["key", "tls_crypt"]);
  h.setSecrets(st);
  await h.store.toggle("x");
  expect(h.calls.find((c) => c.method === "up")!.params).toEqual({ id: "x", secrets: st });
});

test("toggle: OTP required -> returns otp without error, retry sends secrets.otp", async () => {
  const h = harness({
    profiles: [profile("a", { has_secrets: true })],
    handlers: { up: (p) => { if (!p.secrets.otp) throw new RpcError(-32000, "OTP required"); return { ok: true }; } },
  });
  h.setSecrets({ username: "u", password: "p" });
  expect(await h.store.toggle("a")).toBe("otp");
  expect(h.store.getState().lastError).toBeNull();
  expect(h.store.getState().busy).toBeNull();
  expect(await h.store.toggle("a", "123456")).toBeUndefined();
  expect(h.calls.filter((c) => c.method === "up")[1]!.params).toEqual({ id: "a", secrets: { username: "u", password: "p", otp: "123456" } });
});

test("diagnostics: calls the method, errors go to lastError; rateHistory from refreshes", async () => {
  const d = { state: "armed", interface: "wg0", rules: "table", routes: [], route_leaks: [], dns: { backend: null, servers: [], domains: [] }, handshake_age_s: 3 };
  let t = 0, rx = 0, fail = false;
  const h = harness({ now: () => t, handlers: { diagnostics: () => { if (fail) throw new RpcError(-32000, "boom"); return d; }, status: () => status({ state: "armed", profile: "a", rx_bytes: rx }) } });
  expect(await h.store.diagnostics()).toEqual(d as any);
  expect(methods(h)).toContain("diagnostics");
  fail = true;
  expect(await h.store.diagnostics()).toBeUndefined();
  expect(h.store.getState().lastError).toContain("boom");
  await h.store.refresh(); t = 1000; rx = 1000; await h.store.refresh();
  expect(h.store.rateHistory().length).toBe(1);
});

test("diagnostics: identical consecutive failures set lastError once; history cleared when disarmed", async () => {
  let st = status({ state: "armed", profile: "a", rx_bytes: 0 });
  let t = 0;
  const h = harness({ now: () => t, handlers: { diagnostics: () => { throw new RpcError(-32000, "boom"); }, status: () => st } });
  let n = 0;
  h.store.onChange((s) => { if (s.lastError) n++; });
  await h.store.diagnostics(); await h.store.diagnostics();
  expect(n).toBe(1);
  await h.store.refresh(); t = 1000; st = { ...st, rx_bytes: 1000 }; await h.store.refresh(); t = 2000; st = { ...st, rx_bytes: 2000 }; await h.store.refresh();
  expect(h.store.rateHistory().length).toBe(2);
  t = 3000; st = status({ rx_bytes: 9000 }); await h.store.refresh();
  expect(h.store.rateHistory().length).toBe(0);
  t = 4000; st = status({ rx_bytes: 9500 }); await h.store.refresh();
  expect(h.store.rateHistory().length).toBe(0);
});

test("rateHistory: profile change A -> B restarts empty, first B sample after two B refreshes", async () => {
  let st = status({ state: "armed", profile: "a", rx_bytes: 0 });
  let t = 0;
  const h = harness({ now: () => t, handlers: { status: () => st } });
  await h.store.refresh(); t = 1000; st = { ...st, rx_bytes: 1000 }; await h.store.refresh();
  expect(h.store.rateHistory().length).toBe(1);
  t = 2000; st = { ...st, profile: "b", rx_bytes: 5000 }; await h.store.refresh();
  expect(h.store.rateHistory().length).toBe(0);
  t = 3000; st = { ...st, rx_bytes: 6000 }; await h.store.refresh();
  expect(h.store.rateHistory().length).toBe(1);
});
