import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main, shq, type IO } from "./index";
import { call, TransportError } from "../rpc/client";

let dir: string, sock: string, server: Server | undefined;
let received: string[];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "vpn-tui-"));
  sock = join(dir, "s.sock");
  received = [];
});
afterEach(() => {
  server?.close();
  server = undefined;
  rmSync(dir, { recursive: true, force: true });
});

/** Fake daemon: `reply` receives the request and returns the response object. */
function serve(reply: (req: any) => unknown): Promise<void> {
  server = createServer((c) => {
    c.on("data", (d) => {
      received.push(d.toString());
      const req = JSON.parse(d.toString());
      c.write(JSON.stringify(reply(req)) + "\n");
    });
  });
  return new Promise((r) => server!.listen(sock, r));
}

const status = (state: string, extra = {}) => ({
  state,
  profile: state === "disarmed" ? null : "thm",
  killswitch: state !== "disarmed",
  lhost: state === "armed" ? "10.8.0.2" : null,
  scope: [],
  since: state === "disarmed" ? null : "2026-01-01T10:00:00Z",
  reconnect: { attempt: state === "reconnecting" ? 3 : 0, max: 10 },
  interface: state === "armed" ? "tun0" : null,
  rx_bytes: 0,
  tx_bytes: 0,
  evidence: { recording: false, dir: null, last_error: null },
  ...extra,
});
const ok = (result: unknown) => (req: any) => ({ jsonrpc: "2.0", id: req.id, result });

async function run(args: string[]) {
  let out = "", err = "";
  const code = await main(args, { out: (s) => (out += s), err: (s) => (err += s) }, sock);
  return { code, out, err };
}

test.each([
  ["disarmed", 1, "○ DISCONNECTED"],
  ["armed", 0, "● CONNECTED thm  LHOST 10.8.0.2  KILLSWITCH ON"],
  ["locked", 2, "■ LOCKED"],
  ["reconnecting", 2, "◐ RECONNECTING 3/10"],
])("status %s", async (state, code, text) => {
  await serve(ok(status(state)));
  const r = await run(["status"]);
  expect(r.code).toBe(code);
  expect(r.out).toBe(text);
  const j = await run(["status", "--json"]);
  expect(j.code).toBe(code);
  expect(JSON.parse(j.out)).toEqual(status(state));
});

test("forbidden error -> 3", async () => {
  await serve((req) => ({ jsonrpc: "2.0", id: req.id, error: { code: -32001, message: "non" } }));
  const r = await run(["status"]);
  expect(r.code).toBe(3);
  expect(r.err).toContain("Access denied");
});

test("socket absent -> 3", async () => {
  const r = await run(["status"]);
  expect(r.code).toBe(3);
  expect(r.err).toContain("unreachable");
});

test("non-conforming response -> 3", async () => {
  await serve(ok(status("armed", { surprise: 1 })));
  const r = await run(["status"]);
  expect(r.code).toBe(3);
  expect(r.err).toContain("invalid");
});

test("malformed request rejected before sending", async () => {
  await serve(ok({ ok: true }));
  await expect(call("status", { x: 1 }, { socket: sock })).rejects.toBeInstanceOf(TransportError);
  await expect(call("nope", undefined, { socket: sock })).rejects.toBeInstanceOf(TransportError);
  expect(received).toEqual([]);
});

test("no argument -> usage, exit 1", async () => {
  const r = await run([]);
  expect(r.code).toBe(1);
  expect(r.err).toContain("TUI not implemented");
});

// ---- import / list ----
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

const THM = `client
dev tun
proto udp
remote 10.10.10.10 1194
auth-user-pass
<auth-user-pass>
00000000000000000000dead
0000000000000000000000000000beef
</auth-user-pass>
`;
const WG = `[Interface]
PrivateKey = ${"A".repeat(43)}=
Address = 10.0.0.2/32

[Peer]
PublicKey = ${"B".repeat(43)}=
Endpoint = 1.2.3.4:51820
AllowedIPs = 10.0.0.0/24
`;
const prof = (o = {}) => ({
  id: "thm", name: "thm", type: "openvpn", tags: ["ctf"], color: "base0D",
  scope: { cidrs: ["10.0.0.0/8"], exclude: [], learned: [] },
  killswitch: { enabled: true, allow_internet: false, block_ipv6: true }, dns: { servers: [], force: false }, evidence: { enabled: false, full_payload: false, recipients: [], rotate_minutes: 15, rotate_mb: 100, max_mb: 10240, retention_days_pcap: 30, retention_days_flows: 365 }, engagement: { not_before: "", not_after: "", record_egress: false }, hosts: {}, has_secrets: true, ...o,
});

let tool: string, kdir: string, oldTool: string | undefined;
function fakeTool(fail = false) {
  kdir = join(dir, "kr");
  mkdirSync(kdir, { recursive: true });
  tool = join(dir, "secret-tool");
  writeFileSync(tool, `#!/bin/sh\ncase "$1" in store) ${fail ? "echo boom >&2; exit 1" : `cat > "${kdir}/store"`} ;; clear) rm -f "${kdir}/store" ;; esac\n`);
  chmodSync(tool, 0o755);
  oldTool = process.env.VPN_TUI_SECRET_TOOL;
  process.env.VPN_TUI_SECRET_TOOL = tool;
}
afterEach(() => {
  if (oldTool === undefined) delete process.env.VPN_TUI_SECRET_TOOL;
  else process.env.VPN_TUI_SECRET_TOOL = oldTool;
  oldTool = undefined;
});

test("import THM: secrets kept out of the request, stored in keyring", async () => {
  fakeTool();
  const f = join(dir, "THM Lab.ovpn");
  writeFileSync(f, THM);
  await serve((req) => ({ jsonrpc: "2.0", id: req.id, result: prof({ id: "thm-lab", name: "THM Lab" }) }));
  const r = await run(["import", f]);
  expect(r.code).toBe(0);
  expect(received.length).toBe(1);
  const req = JSON.parse(received[0]!);
  expect(req.method).toBe("profile_import");
  expect(req.params.id).toBe("thm-lab");
  expect(req.params.name).toBe("THM Lab");
  expect(received[0]).toContain("auth-user-pass");
  expect(received[0]).not.toContain("dead");
  expect(received[0]).not.toContain("beef");
  expect(JSON.parse(readFileSync(join(kdir, "store"), "utf8"))).toEqual({
    username: "00000000000000000000dead", password: "0000000000000000000000000000beef",
  });
  expect(r.out).toContain("moved to the keyring");
  expect(r.out).toContain("10.10.10.10 1194");
  expect(r.out + r.err).not.toMatch(/dead|beef/);
});

test("import: daemon rejection -32006 -> exit 1, empty keyring", async () => {
  fakeTool();
  const f = join(dir, "a.ovpn");
  writeFileSync(f, THM);
  await serve((req) => ({ jsonrpc: "2.0", id: req.id, error: { code: -32006, message: "directive interdite : up" } }));
  const r = await run(["import", f, "--id", "x"]);
  expect(r.code).toBe(1);
  expect(r.err).toBe("directive interdite : up");
  expect(existsSync(join(kdir, "store"))).toBe(false);
});

test("import: keyring failure -> profile_delete", async () => {
  fakeTool(true);
  const f = join(dir, "a.ovpn");
  writeFileSync(f, THM);
  await serve((req) => ({ jsonrpc: "2.0", id: req.id, result: req.method === "profile_delete" ? { ok: true } : prof() }));
  const r = await run(["import", f]);
  expect(r.code).toBe(1);
  expect(received.length).toBe(2);
  expect(JSON.parse(received[1]!)).toMatchObject({ method: "profile_delete", params: { id: "a" } });
  expect(r.err).toContain("keyring");
  expect(r.err).not.toMatch(/dead|beef/);
});

test("import WireGuard", async () => {
  fakeTool();
  const f = join(dir, "wg0.conf");
  writeFileSync(f, WG);
  await serve((req) => ({ jsonrpc: "2.0", id: req.id, result: prof({ id: "wg0", name: "wg0", type: "wireguard" }) }));
  const r = await run(["import", f, "--name", "wg0"]);
  expect(r.code).toBe(0);
  expect(received[0]).not.toContain("AAAAAAAA");
  expect(received[0]).toContain("@keyring");
  expect(JSON.parse(readFileSync(join(kdir, "store"), "utf8")).private_key).toBe("A".repeat(43) + "=");
  expect(r.out).toContain("1.2.3.4:51820");
  expect(r.out + r.err).not.toContain("AAAAAAAA");
});

test("import: missing arguments / unreadable file / socket absent", async () => {
  expect((await run(["import"])).code).toBe(1);
  const r = await run(["import", join(dir, "nope.ovpn")]);
  expect(r.code).toBe(1);
  expect(r.err).toContain("Import failed");
  const f = join(dir, "b.ovpn");
  writeFileSync(f, "client\nremote a 1\n");
  expect((await run(["import", f])).code).toBe(3);
});

test("list text and --json", async () => {
  const res = { profiles: [prof(), prof({ id: "wg0", name: "wg0", type: "wireguard", tags: [], has_secrets: false })] };
  await serve(ok(res));
  const t = await run(["list"]);
  expect(t.code).toBe(0);
  const lines = t.out.split("\n");
  expect(lines[0]).toMatch(/^ID\s+NAME\s+TYPE\s+TAGS\s+SCOPE\s+SECRETS$/);
  expect(lines[1]).toMatch(/^thm\s+thm\s+openvpn\s+ctf\s+10\.0\.0\.0\/8\s+yes$/);
  expect(lines[2]).toMatch(/^wg0\s+wg0\s+wireguard\s+-\s+10\.0\.0\.0\/8\s+no$/);
  expect(JSON.parse((await run(["list", "--json"])).out)).toEqual(res);
});

test("empty list and unreachable daemon", async () => {
  expect((await run(["list"])).code).toBe(3);
  await serve(ok({ profiles: [] }));
  expect((await run(["list"])).out).toBe("No profiles");
});

// ---- up / down / lhost ----
let cache: string, oldCache: string | undefined;
beforeEach(() => {
  cache = join(dir, "cache");
  oldCache = process.env.XDG_CACHE_HOME;
  process.env.XDG_CACHE_HOME = cache;
});
afterEach(() => {
  if (oldCache === undefined) delete process.env.XDG_CACHE_HOME;
  else process.env.XDG_CACHE_HOME = oldCache;
});
const lhostFile = () => join(cache, "vpn-tui", "lhost");

function lifecycle(profiles: unknown[], st = status("armed")) {
  return serve((req) => {
    if (req.method === "list") return ok({ profiles })(req);
    if (req.method === "status") return ok(st)(req);
    return ok({ ok: true })(req);
  });
}
const methods = () => received.map((r) => JSON.parse(r).method);

test("up openvpn: keyring secrets sent, LHOST written", async () => {
  fakeTool();
  writeFileSync(join(kdir, "store"), JSON.stringify({ username: "uuu", password: "ppp" }));
  writeFileSync(tool, `#!/bin/sh\ncat "${kdir}/store"\n`);
  await lifecycle([prof()]);
  const r = await run(["up", "thm"]);
  expect(r.code).toBe(0);
  expect(methods()).toEqual(["list", "up", "status"]);
  expect(JSON.parse(received[1]!).params).toEqual({ id: "thm", secrets: { username: "uuu", password: "ppp" } });
  expect(r.out).toBe("● CONNECTED thm  LHOST 10.8.0.2  KILLSWITCH ON");
  expect(readFileSync(lhostFile(), "utf8")).toBe("10.8.0.2\n");
  expect(r.out + r.err).not.toMatch(/uuu|ppp/);
});

test("up without secrets: no secrets field", async () => {
  await lifecycle([prof({ id: "wg0", type: "wireguard", has_secrets: false })]);
  expect((await run(["up", "wg0"])).code).toBe(0);
  expect(JSON.parse(received[1]!).params).toEqual({ id: "wg0" });
});

test("up: secrets missing -> exit 1 without up call", async () => {
  fakeTool();
  writeFileSync(tool, "#!/bin/sh\nexit 1\n");
  await lifecycle([prof()]);
  const r = await run(["up", "thm"]);
  expect(r.code).toBe(1);
  expect(r.err).toBe("secrets not found in the keyring for thm: re-import the profile");
  expect(methods()).toEqual(["list"]);
});

test("up: unknown profile -> 1; daemon error -> 1; unreachable -> 3", async () => {
  await lifecycle([prof({ has_secrets: false })]);
  const r = await run(["up", "zzz"]);
  expect(r.code).toBe(1);
  expect(r.err).toContain("Unknown profile");
  server!.close();
  await serve((req) =>
    req.method === "list" ? ok({ profiles: [prof({ has_secrets: false })] })(req) : { jsonrpc: "2.0", id: req.id, error: { code: -32002, message: "boom" } },
  );
  const e = await run(["up", "thm"]);
  expect(e.code).toBe(1);
  expect(e.err).toContain("boom");
  rmSync(sock, { force: true });
  expect((await run(["up", "thm"])).code).toBe(3);
});

test("down: LHOST emptied", async () => {
  mkdirSync(join(cache, "vpn-tui"), { recursive: true });
  writeFileSync(lhostFile(), "10.8.0.2\n");
  await lifecycle([], status("disarmed"));
  const r = await run(["down"]);
  expect(r.code).toBe(0);
  expect(methods()).toEqual(["down", "status"]);
  expect(readFileSync(lhostFile(), "utf8")).toBe("");
});

test("lhost with and without IP", async () => {
  await lifecycle([]);
  const a = await run(["lhost"]);
  expect([a.code, a.out]).toEqual([0, "10.8.0.2"]);
  expect(readFileSync(lhostFile(), "utf8")).toBe("10.8.0.2\n");
  server!.close();
  await lifecycle([], status("disarmed"));
  const b = await run(["lhost"]);
  expect([b.code, b.out]).toEqual([1, ""]);
  expect(readFileSync(lhostFile(), "utf8")).toBe("");
});

test("status updates LHOST; write failure -> warning only", async () => {
  await lifecycle([]);
  expect((await run(["status"])).code).toBe(0);
  expect(readFileSync(lhostFile(), "utf8")).toBe("10.8.0.2\n");
  process.env.XDG_CACHE_HOME = "/proc/nope";
  const r = await run(["status"]);
  expect(r.code).toBe(0);
  expect(r.err).toContain("Warning");
});

// ---- logs / panic-off ----
const ev = (o = {}) => ({ time: "2026-11-08T14:03:12Z", profile: "thm", state: "armed", kind: "up", detail: "ok", ...o });
const pad = (n: number) => String(n).padStart(2, "0");
const sinceSent = () => JSON.parse(received[0]!).params.since as string;

test.each([["2h", 2 * 3600e3], ["7d", 7 * 86400e3], ["30m", 30 * 60e3]])("logs --since %s", async (d, ms) => {
  await serve(ok({ events: [] }));
  const r = await run(["logs", "--since", d]);
  expect(r.code).toBe(0);
  expect(Math.abs(Date.now() - ms - Date.parse(sinceSent()))).toBeLessThan(5000);
});

test("logs: default 24h, RFC 3339 date, invalid duration", async () => {
  await serve(ok({ events: [] }));
  expect((await run(["logs"])).out).toBe("No events");
  expect((await run(["logs", "--json"])).out).toBe("");
  expect(Math.abs(Date.now() - 86400e3 - Date.parse(sinceSent()))).toBeLessThan(5000);
  received.length = 0;
  await run(["logs", "--since", "2026-11-01T10:00:00+01:00"]);
  expect(sinceSent()).toBe("2026-11-01T09:00:00.000Z");
  received.length = 0;
  for (const bad of ["abc", "5x", "-2h", "2026-13-45T00:00:00Z", "2026-11-01"]) {
    const r = await run(["logs", `--since=${bad}`]);
    expect(r.code).toBe(1);
    expect(r.err).toContain("Invalid duration");
  }
  expect(received).toEqual([]);
});

test("logs text, --json, unreachable", async () => {
  expect((await run(["logs"])).code).toBe(3);
  const events = [ev(), ev({ profile: null, state: "disarmed", kind: "down", detail: "" })];
  await serve(ok({ events }));
  const t = await run(["logs"]);
  const d = new Date(events[0]!.time);
  const loc = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  expect(t.out.split("\n")[0]).toBe(`${loc}  thm  armed  up  ok`);
  expect(t.out.split("\n")[1]).toMatch(/  -  disarmed  down$/);
  const j = await run(["logs", "--json"]);
  expect(j.out.split("\n").map((l) => JSON.parse(l))).toEqual(events);
});

const runIO = async (args: string[], extra: Partial<IO>) => {
  let out = "", err = "";
  const code = await main(args, { out: (s) => (out += s), err: (s) => (err += s), ...extra }, sock);
  return { code, out, err };
};

test("panic-off --yes", async () => {
  mkdirSync(join(cache, "vpn-tui"), { recursive: true });
  writeFileSync(lhostFile(), "10.8.0.2\n");
  await lifecycle([], status("disarmed"));
  const r = await run(["panic-off", "--yes"]);
  expect(r.code).toBe(0);
  expect(methods()).toEqual(["panic_off", "status"]);
  expect(readFileSync(lhostFile(), "utf8")).toBe("");
  expect(r.out).toContain("Kill switch removed");
});

test("panic-off: confirmation yes / other / non-TTY", async () => {
  await lifecycle([], status("disarmed"));
  let q = "";
  const yes = await runIO(["panic-off"], { isTTY: true, ask: async (x) => ((q = x), "yes") });
  expect(yes.code).toBe(0);
  expect(q).toBe("Remove the kill switch and drop the tunnel? Type \"yes\": ");
  expect(methods()).toEqual(["panic_off", "status"]);
  received.length = 0;
  const no = await runIO(["panic-off"], { isTTY: true, ask: async () => "Oui " });
  expect(no.code).toBe(1);
  const nt = await runIO(["panic-off"], { isTTY: false, ask: async () => "yes" });
  expect(nt.code).toBe(1);
  expect(nt.err).toContain("use --yes when non-interactive");
  expect(received).toEqual([]);
});

test("panic-off: daemon unreachable -> 3 + fallback", async () => {
  const r = await run(["panic-off", "--yes"]);
  expect(r.code).toBe(3);
  expect(r.err).toContain("last resort (root): vpn-tuid --panic-off, or nft delete table inet vpn_tui");
});

// ---- scope / forbid / hosts / edit / rm ----
const reqs = () => received.map((r) => JSON.parse(r));
const pm = (extra = {}) =>
  prof({ scope: { cidrs: ["10.0.0.0/8"], exclude: [], learned: [], forbidden: ["10.9.0.0/16"] }, hosts: { a: "1.1.1.1" }, ...extra });
function mgmt(st = status("disarmed"), p: unknown = pm()) {
  return serve((req) =>
    ({ jsonrpc: "2.0", id: req.id, result: req.method === "list" ? { profiles: [p] } : req.method === "status" ? st : req.method === "profile_delete" ? { ok: true } : p }));
}
const updates = () => reqs().filter((r) => r.method === "profile_update").map((r) => r.params);

test("scope add: normalises, dedups, warns (C9)", async () => {
  await mgmt();
  const r = await run(["scope", "add", "thm", "10.10.1.5/16", "10.10.0.0/16,10.0.0.0/8", "8.0.0.0/7", "0.0.0.0/0", "::/0", "2000::/8", "fd00::/8"]);
  expect(r.code).toBe(0);
  expect(updates()).toEqual([{ id: "thm", scope: { cidrs: ["10.0.0.0/8", "10.10.0.0/16", "8.0.0.0/7", "0.0.0.0/0", "::/0", "2000::/8", "fd00::/8"] } }]);
  expect(r.err).toContain("normalised 10.10.1.5/16 -> 10.10.0.0/16");
  expect(r.err).toContain("8.0.0.0/7 is a public range wider than /8");
  expect(r.err).toContain("0.0.0.0/0 covers the whole internet");
  expect(r.err).toContain("::/0 covers the whole internet");
  expect(r.err).toContain("2000::/8 is a public range wider than /16");
  expect(r.err).not.toContain("fd00::/8");
});

test("scope rm / set / forbid / -f file and stdin", async () => {
  await mgmt();
  expect((await run(["scope", "rm", "thm", "10.1.2.3/8"])).code).toBe(0);
  expect(updates().at(-1)).toEqual({ id: "thm", scope: { cidrs: [] } });
  const f = join(dir, "l.txt");
  writeFileSync(f, "# c\n192.168.1.0/24 ; 192.168.2.0/24  # x\n\n10.5.0.0/16,fd00::1\n");
  expect((await run(["scope", "set", "thm", "-f", f])).code).toBe(0);
  expect(updates().at(-1)).toEqual({ id: "thm", scope: { cidrs: ["192.168.1.0/24", "192.168.2.0/24", "10.5.0.0/16", "fd00::1/128"] } });
  const s = await runIO(["forbid", "add", "thm", "-f", "-"], { stdin: async () => "172.16.0.0/12\n10.9.0.0/16\n" });
  expect(s.code).toBe(0);
  expect(updates().at(-1)).toEqual({ id: "thm", scope: { forbidden: ["10.9.0.0/16", "172.16.0.0/12"] } });
  expect((await run(["forbid", "set", "thm", "10.0.0.1"])).code).toBe(0);
  expect(updates().at(-1)).toEqual({ id: "thm", scope: { forbidden: ["10.0.0.1/32"] } });
});

test("scope: usage / invalid cidr / unknown profile / daemon -32602", async () => {
  await mgmt();
  const n = received.length;
  expect((await run(["scope", "add", "thm"])).code).toBe(1);
  expect((await run(["scope", "add", "thm", "10.0.0.0/33"])).code).toBe(1);
  expect((await run(["scope", "zap", "thm", "10.0.0.0/8"])).code).toBe(1);
  const u = await run(["scope", "add", "nope", "10.0.0.0/8"]);
  expect(u.code).toBe(1);
  expect(u.err).toContain("Unknown profile");
  expect(updates()).toEqual([]);
  expect(received.length).toBe(n + 1);
  server!.close();
  await serve((req) => (req.method === "list" ? { jsonrpc: "2.0", id: req.id, result: { profiles: [pm()] } } : { jsonrpc: "2.0", id: req.id, error: { code: -32602, message: "bad" } }));
  expect((await run(["scope", "add", "thm", "10.1.0.0/16"])).code).toBe(1);
});

test("scope: transport error -> 3", async () => {
  expect((await run(["scope", "add", "thm", "10.0.0.0/8"])).code).toBe(3);
});

test("hosts add / rm / list", async () => {
  await mgmt();
  expect((await run(["hosts", "add", "thm", "B.lab", "2.2.2.2"])).code).toBe(0);
  expect(updates().at(-1)).toEqual({ id: "thm", hosts: { a: "1.1.1.1", "b.lab": "2.2.2.2" } });
  expect((await run(["hosts", "rm", "thm", "a"])).code).toBe(0);
  expect(updates().at(-1)).toEqual({ id: "thm", hosts: {} });
  expect((await run(["hosts", "rm", "thm", "zz"])).code).toBe(1);
  const l = await run(["hosts", "list", "thm"]);
  expect(l.out).toBe("a  1.1.1.1");
  expect((await run(["hosts", "add", "thm", "x"])).code).toBe(1);
});

test("edit: only provided keys are sent", async () => {
  await mgmt();
  const r = await run(["edit", "thm", "--name", "N", "--tag", "a", "--tag", "b", "--ks", "on", "--ipv6", "allow", "--dns", "1.1.1.1", "--dns-force", "off", "--not-after", ""]);
  expect(r.code).toBe(0);
  expect(updates()).toEqual([{
    id: "thm", name: "N", tags: ["a", "b"],
    killswitch: { enabled: true, block_ipv6: false },
    dns: { servers: ["1.1.1.1"], force: false },
    engagement: { not_after: "" },
  }]);
  await run(["edit", "thm", "--nat", "on", "--require-scope", "off", "--internet", "on", "--color", "base0A", "--record-egress", "on", "--dns-domain", "lab", "--not-before", "2026-01-01T00:00:00Z"]);
  expect(updates().at(-1)).toEqual({
    id: "thm", color: "base0A",
    killswitch: { allow_internet: true, require_scope: false, nat: true },
    dns: { domains: ["lab"] },
    engagement: { not_before: "2026-01-01T00:00:00Z", record_egress: true },
  });
});

test("edit: validation errors send nothing", async () => {
  await mgmt();
  for (const a of [["--ks", "yes"], ["--ipv6", "x"], ["--color", "red"], ["--not-before", "tomorrow"], []]) {
    expect((await run(["edit", "thm", ...a])).code).toBe(1);
  }
  expect((await run(["edit"])).code).toBe(1);
  expect(received).toEqual([]);
});

test("rm: --yes deletes profile and keyring secrets", async () => {
  fakeTool();
  writeFileSync(join(kdir, "store"), "{}");
  await mgmt();
  const r = await run(["rm", "thm", "--yes"]);
  expect(r.code).toBe(0);
  expect(reqs().map((x) => x.method)).toEqual(["list", "status", "profile_delete"]);
  expect(existsSync(join(kdir, "store"))).toBe(false);
});

test("rm: confirmation, non-TTY, active refused, keyring failure = warning", async () => {
  fakeTool(false);
  await mgmt();
  expect((await runIO(["rm", "thm"], { isTTY: false })).code).toBe(1);
  expect((await runIO(["rm", "thm"], { isTTY: true, ask: async () => "no" })).code).toBe(1);
  expect(reqs().some((x) => x.method === "profile_delete")).toBe(false);
  expect((await runIO(["rm", "thm"], { isTTY: true, ask: async () => "yes" })).code).toBe(0);
  server!.close();
  received.length = 0;
  await mgmt(status("armed"));
  const a = await run(["rm", "thm", "--yes"]);
  expect(a.code).toBe(1);
  expect(a.err).toContain("active");
  expect(reqs().some((x) => x.method === "profile_delete")).toBe(false);
  server!.close();
  received.length = 0;
  process.env.VPN_TUI_SECRET_TOOL = join(dir, "missing-tool");
  await mgmt();
  const w = await run(["rm", "thm", "--yes"]);
  expect(w.code).toBe(0);
  expect(w.err).toContain("warning: profile deleted");
});

// ---- T14: status formats / watch, env, lhost -6, up --otp ----
const rich = (o = {}) => status("armed", { lhost6: "fd00::2", interface: "tun0", route_leaks: [], ...o });

test("status --format: placeholders, empty values, exit code kept", async () => {
  await serve(ok(rich()));
  const r = await run(["status", "--format", "{state}|{profile}|{lhost}|{lhost6}|{iface}|{killswitch}|{leaks}|{x}"]);
  expect(r).toEqual({ code: 0, out: "armed|thm|10.8.0.2|fd00::2|tun0|on||{x}", err: "" });
  server!.close();
  await serve(ok(status("disarmed")));
  const d = await run(["status", "--format", "[{profile}{lhost}{lhost6}{iface}{leaks}]"]);
  expect(d.out).toBe("[]");
  expect(d.code).toBe(1);
});

test("status --waybar: JSON line, leak class", async () => {
  await serve(ok(rich()));
  const a = JSON.parse((await run(["status", "--waybar"])).out);
  expect(a.class).toBe("armed");
  expect(a.text).toContain("CONNECTED");
  expect(a.tooltip).toContain("lhost6: fd00::2");
  server!.close();
  await serve(ok(rich({ route_leaks: ["8.8.8.8/32 via eth0"] })));
  const l = await run(["status", "--waybar"]);
  expect(l.out).not.toContain("\n");
  expect(JSON.parse(l.out).class).toBe("leak");
  expect(JSON.parse(l.out).tooltip).toContain("8.8.8.8/32 via eth0");
});

test("status --watch: redraws on each event until abort -> 0", async () => {
  await serve(ok(rich()));
  const ac = new AbortController();
  let emit!: (e: any) => void, closed = false;
  const lines: string[] = [];
  const p = main(["status", "--watch", "--format", "{state}"], {
    out: (s) => lines.push(s), err: () => {}, signal: ac.signal,
    subscribe: (onEvent, o) => ((emit = onEvent), setTimeout(() => o.onOpen?.(), 0), { close: () => (closed = true) }),
  }, sock);
  await Bun.sleep(100);
  emit({});
  await Bun.sleep(100);
  ac.abort();
  expect(await p).toBe(0);
  expect(lines).toEqual(["armed", "armed"]);
  expect(closed).toBe(true);
});

test("status --watch: subscription lost -> 3", async () => {
  await serve(ok(rich()));
  const code = await main(["status", "--watch", "--waybar"], { out: () => {}, err: () => {}, subscribe: (_e, o) => (setTimeout(() => o.onClose?.(), 0), { close() {} }) }, sock);
  expect(code).toBe(3);
});

test("env: quoted exports, nothing for absent values, 1 without tunnel", async () => {
  await serve(ok(rich({ lhost6: null })));
  const r = await run(["env"]);
  expect(r.code).toBe(0);
  expect(r.out).toBe(`export LHOST='10.8.0.2'\nexport VPN_IFACE='tun0'\nexport VPN_PROFILE='thm'`);
  server!.close();
  await serve(ok(status("disarmed")));
  const d = await run(["env"]);
  expect(d).toEqual({ code: 1, out: "", err: "" });
});

test("shq escapes single quotes", () => {
  expect(shq("it's $x")).toBe(`'it'\\''s $x'`);
});

test("lhost -6", async () => {
  await serve(ok(rich()));
  expect((await run(["lhost", "-6"])).out).toBe("fd00::2");
  server!.close();
  await serve(ok(status("armed")));
  expect((await run(["lhost", "-6"])).code).toBe(1);
  expect((await run(["lhost"])).out).toBe("10.8.0.2");
});

test("up --otp: sent in secrets, never printed; bad otp refused", async () => {
  fakeTool();
  writeFileSync(tool, `#!/bin/sh\ncat "${kdir}/store"\n`);
  writeFileSync(join(kdir, "store"), JSON.stringify({ username: "u", password: "p" }));
  await lifecycle([prof()]);
  const r = await run(["up", "thm", "--otp", "123456"]);
  expect(r.code).toBe(0);
  expect(JSON.parse(received[1]!).params.secrets).toEqual({ username: "u", password: "p", otp: "123456" });
  expect(r.out + r.err).not.toContain("123456");
  expect((await run(["up", "thm", "--otp", "bad otp"])).code).toBe(1);
});

test("up: OTP required on a TTY -> asks the OTP and retries once", async () => {
  fakeTool();
  writeFileSync(tool, `#!/bin/sh\ncat "${kdir}/store"\n`);
  writeFileSync(join(kdir, "store"), JSON.stringify({ username: "u", password: "p" }));
  let ups = 0;
  await serve((req) =>
    req.method === "list" ? ok({ profiles: [prof()] })(req)
    : req.method === "up" ? (++ups === 1 ? { jsonrpc: "2.0", id: req.id, error: { code: -32602, message: "OTP required (static-challenge)" } } : ok({ ok: true })(req))
    : ok(status("armed"))(req));
  const r = await runIO(["up", "thm"], { isTTY: true, ask: async () => "654321" });
  expect(r.code).toBe(0);
  expect(reqs().filter((x) => x.method === "up").map((x) => x.params.secrets.otp)).toEqual([undefined, "654321"]);
  expect(r.out + r.err).not.toContain("654321");
  ups = 0;
  const n = await runIO(["up", "thm"], { isTTY: false });
  expect(n.code).toBe(1);
  expect(n.err).toContain("OTP required");
});

// ---- verify / report ----

const diag = (state: string, extra = {}) => ({ state, interface: state === "disarmed" ? null : "tun0", rules: state === "disarmed" ? null : "table inet vpn_tui {}", routes: ["10.0.0.0/24"], route_leaks: [], dns: { backend: "resolved", servers: ["10.0.0.1"], domains: [] }, handshake_age_s: null, ...extra });

test.each([
  ["disarmed", {}, 1], ["armed", {}, 0], ["armed", { route_leaks: ["10.9.0.0/24 via eth0"] }, 4], ["locked", {}, 2], ["reconnecting", {}, 2],
])("verify %s %j -> %d", async (state, extra, code) => {
  await serve(ok(diag(state, extra)));
  const r = await run(["verify"]);
  expect(r.code).toBe(code);
  expect(r.out).toContain(`state     : ${state}`);
  const j = await run(["verify", "--json"]);
  expect(j.code).toBe(code);
  expect(JSON.parse(j.out)).toEqual(diag(state, extra));
});
test("verify text content, unreachable -> 3", async () => {
  await serve(ok(diag("armed")));
  const r = await run(["verify"]);
  for (const x of ["tun0", "resolved", "10.0.0.1", "10.0.0.0/24", "table inet vpn_tui"]) expect(r.out).toContain(x);
  server!.close();
  expect((await run(["verify"])).code).toBe(3);
});

const T = (m: number, s = 0) => `2026-12-01T10:${pad2(m)}:${pad2(s)}Z`;
const pad2 = (n: number) => String(n).padStart(2, "0");
const jev = (time: string, profile: string | null, kind: string, detail = "") => ({ time, profile, state: "armed", kind, detail });
const upd = (id: string, verb: string, lh: string, ep = "1.2.3.4:1194/udp") => `profile ${id} ${verb} on tun0 lhost=${lh} lhost6=- scope_sha256=abc endpoints=${ep}`;
const journal = [
  jev(T(0), "a", "up", upd("a", "active", "10.8.0.2")),
  jev(T(1), "a", "egress", "203.0.113.5"),
  jev(T(2), "a", "route_leak", "10.9.0.0/24"),
  jev(T(3), "a", "route_leak", "cleared"),
  jev(T(4), "a", "drop", "tunnel dropped"),
  jev(T(5), "a", "up", upd("a", "reconnected", "10.8.0.3")),
  jev(T(10), "a", "down"),
  jev(T(20), "b", "up", "profile b active on tun0"), // old format
  jev(T(21), "b", "drop", "tunnel dropped"),
  jev(T(22), "b", "lock", "reconnection attempts exhausted"),
  jev(T(30), "c", "up", upd("c", "active", "10.8.0.9", "1.1.1.1:1194/udp,2.2.2.2:1194/tcp")),
];
const reportRun = async (args: string[]) => { await serve(ok({ events: journal })); return run(["report", ...args]); };

test("report --json: sessions, reconnect, drop then lock, ongoing, old format", async () => {
  const r = await reportRun(["--json"]);
  const s = JSON.parse(r.out);
  expect(s.map((x: any) => x.profile)).toEqual(["a", "b", "c"]);
  expect(s[0]).toMatchObject({ start: "2026-12-01T10:00:00.000Z", end: "2026-12-01T10:10:00.000Z", end_reason: "down", duration_s: 600, lhost: "10.8.0.3", egress_ip: "203.0.113.5", drops: 1, reconnects: 1, route_leaks: 1, scope_sha256: "abc" });
  expect(s[1]).toMatchObject({ end: "2026-12-01T10:22:00.000Z", end_reason: "lock", drops: 1, lhost: "", scope_sha256: "", endpoints: "" });
  expect(s[2]).toMatchObject({ end: null, end_reason: "ongoing", duration_s: null, endpoints: "1.1.1.1:1194/udp,2.2.2.2:1194/tcp" });
});
test("report --profile filter, md default", async () => {
  const r = await reportRun(["--profile", "c"]);
  const lines = r.out.split("\n");
  expect(lines.length).toBe(3);
  expect(lines[0]).toStartWith("| Profile |");
  expect(lines[2]).toContain("ongoing");
});
test("report --csv escaping (RFC 4180)", async () => {
  await serve(ok({ events: [jev(T(0), "a", "up", upd("a", "active", "10.8.0.2", 'x,"y"'))] }));
  const r = await run(["report", "--csv"]);
  const [h, row] = r.out.split("\r\n");
  expect(h).toStartWith("profile,start,end,duration_s");
  expect(row).toContain('"x,""y"""');
});
test("report --csv formula injection", async () => {
  await serve(ok({ events: [jev(T(0), "a", "up", upd("a", "active", "10.8.0.2", "=cmd|x"))] }));
  expect((await run(["report", "--csv"])).out).toContain(",'=cmd|x,");
});
test("report: truncation warning, bad since, conflicting formats", async () => {
  await serve(ok({ events: Array.from({ length: 1000 }, (_, i) => jev(T(0, i % 60), null, "route_leak", "x")) }));
  const md = await run(["report"]);
  expect(md.err).toContain("1000");
  expect(md.out).toContain("> WARNING: 1000 events read (daemon limit): the oldest sessions");
  expect((await run(["report", "--json"])).out).not.toContain("WARNING");
  expect((await run(["report", "--since", "zz"])).code).toBe(1);
  expect((await run(["report", "--csv", "--json"])).code).toBe(1);
});

// ---- exec ----
const prepared = { netns: "vpntui-exec", dns: ["10.8.0.1"] };
async function runExec(args: string[], extra: Partial<IO> = {}) {
  const argvs: string[][] = [];
  let out = "", err = "";
  const code = await main(args, {
    out: (s) => (out += s), err: (s) => (err += s),
    which: (b) => `/bin/${b}`, ids: { uid: 1000, gid: 100 },
    spawn: async (a) => (argvs.push(a), 7),
    ...extra,
  }, sock);
  return { code, out, err, argvs };
}

test("exec: exact argv, command options untouched, exit code propagated", async () => {
  await serve(ok(prepared));
  const r = await runExec(["exec", "--", "nmap", "-sS", "-p", "80", "10.10.0.5"]);
  expect(r.code).toBe(7);
  expect(r.argvs).toEqual([["sudo", "ip", "netns", "exec", "vpntui-exec", "setpriv", "--reuid=1000", "--regid=100", "--init-groups", "--no-new-privs", "--bounding-set=-all", "--", "nmap", "-sS", "-p", "80", "10.10.0.5"]]);
  expect(JSON.parse(received[0]!).method).toBe("exec_prepare");
  expect(r.err).toBe("");
  // without `--`, the command's own flags are still its own
  expect((await runExec(["exec", "curl", "-v", "x"])).argvs[0]!.slice(-3)).toEqual(["curl", "-v", "x"]);
});

test("exec --root keeps root (no setpriv)", async () => {
  await serve(ok(prepared));
  const r = await runExec(["exec", "--root", "--", "nmap", "-sS", "10.10.0.5"], { which: (b) => (b === "setpriv" ? null : `/bin/${b}`) });
  expect(r.argvs).toEqual([["sudo", "ip", "netns", "exec", "vpntui-exec", "nmap", "-sS", "10.10.0.5"]]);
});

test("exec: missing tool, no command, daemon refusals", async () => {
  await serve(ok(prepared));
  const m = await runExec(["exec", "id"], { which: (b) => (b === "sudo" ? null : `/bin/${b}`) });
  expect(m.code).toBe(1);
  expect(m.err).toContain("exec: sudo not found in PATH");
  expect(m.argvs).toEqual([]);
  expect(received).toEqual([]); // nothing asked of the daemon
  expect((await runExec(["exec", "--"])).code).toBe(1);
  server?.close();
  await serve((req) => ({ jsonrpc: "2.0", id: req.id, error: { code: -32003, message: "not_implemented" } }));
  const u = await runExec(["exec", "id"]);
  expect(u.code).toBe(1);
  expect(u.err).toContain("services.vpn-tui.exec.enable");
  server?.close();
  await serve((req) => ({ jsonrpc: "2.0", id: req.id, error: { code: -32603, message: "exec: exec needs an armed tunnel with the kill switch enabled" } }));
  const n = await runExec(["exec", "id"]);
  expect(n.code).toBe(3);
  expect(n.err).toContain("armed tunnel");
  expect(n.argvs).toEqual([]);
});

test("exec: another namespace name from the daemon is never entered (rejected by the client contract check)", async () => {
  await serve(ok({ netns: "init", dns: [] }));
  const r = await runExec(["exec", "id"]);
  expect(r.code).toBe(3);
  expect(r.argvs).toEqual([]);
});

test("exec: no DNS -> warning, still runs", async () => {
  await serve(ok({ netns: "vpntui-exec", dns: [] }));
  const r = await runExec(["exec", "id"]);
  expect(r.code).toBe(7);
  expect(r.err).toContain("names will not resolve");
});

// ---- evidence ----
import { createHash } from "node:crypto";
import { statSync, symlinkSync } from "node:fs";

const sh = (b: string) => createHash("sha256").update(b).digest("hex");
function chain(evs: object[], first = "0".repeat(64)): string[] {
  let prev = first;
  return evs.map((e) => {
    const l = JSON.stringify({ ...e, prev });
    prev = sh(l);
    return l;
  });
}
function fixture() {
  const root = join(dir, "ev");
  const s = join(root, "thm", "20261208T100000Z");
  mkdirSync(s, { recursive: true });
  const files = { "scope-1.pcap.age": "AAA", "blocked-1.pcap.age": "BBB" };
  const lines = [];
  for (const [f, c] of Object.entries(files)) {
    writeFileSync(join(s, f), c);
    lines.push({ event: "sealed", file: f, kind: f.startsWith("scope") ? "scope" : "blocked", sha256_sealed: sh(c), bytes: c.length, start: "2026-12-08T10:00:00Z" });
  }
  lines.push({ event: "stopped", end: "2026-12-08T11:00:00Z" });
  writeFileSync(join(s, "manifest.jsonl"), lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
  const journal = chain(Object.entries(files).map(([f, c]) => ({ time: "2026-12-08T10:30:00Z", profile: "thm", state: "armed", kind: "evidence", detail: `file=${f} kind=x sha256_plain=00 sha256_sealed=${sh(c)} bytes=3` })));
  const jp = join(dir, "j.jsonl");
  writeFileSync(jp, journal.join("\n"));
  return { root, s, jp, journal };
}
test("evidence list", async () => {
  const { root } = fixture();
  const r = await run(["evidence", "list", "--dir", root]);
  expect(r.code).toBe(0);
  expect(r.out).toContain("thm");
  expect(r.out).toContain("scope=1 blocked=1");
  expect(r.out).toContain("stopped");
  const j = JSON.parse((await run(["evidence", "list", "--json", "--dir", root])).out);
  expect(j[0]).toMatchObject({ profile: "thm", bytes: 6, state: "stopped" });
});

test("evidence verify: ok, modified, missing, extra, journal mismatch", async () => {
  const { root, s, jp } = fixture();
  const v = (...a: string[]) => run(["evidence", "verify", "--dir", root, "--journal", jp, ...a]);
  expect((await v("thm/20261208T100000Z")).code).toBe(0);
  expect((await v("thm/../x")).code).toBe(1);
  writeFileSync(join(s, "scope-1.pcap.age"), "XXX");
  let r = await v("thm/20261208T100000Z");
  expect(r.code).toBe(4);
  expect(r.out).toContain("MODIFIED  scope-1.pcap.age");
  writeFileSync(join(s, "scope-1.pcap.age"), "AAA");
  rmSync(join(s, "blocked-1.pcap.age"));
  writeFileSync(join(s, "extra.age"), "E");
  r = await v(s.startsWith("/") ? s : "./" + s);
  expect(r.code).toBe(4);
  expect(r.out).toContain("MISSING   blocked-1.pcap.age");
  expect(r.out).toContain("EXTRA     extra.age");
  rmSync(join(s, "extra.age"));
  writeFileSync(join(s, "blocked-1.pcap.age"), "BBB");
  writeFileSync(jp, "");
  expect((await v("thm/20261208T100000Z")).out).toContain("NO EVENT");
});

test("evidence verify: journal over RPC, refuses symlinks", async () => {
  process.env.VPN_TUI_JOURNAL = join(dir, "absent.jsonl");
  const { root, s, journal } = fixture();
  await serve(() => ({ jsonrpc: "2.0", id: 1, result: { events: journal.map((l) => { const { prev, ...e } = JSON.parse(l); return e; }) } }));
  expect((await run(["evidence", "verify", "--dir", root, "thm/20261208T100000Z"])).code).toBe(0);
  symlinkSync("/etc/passwd", join(s, "evil.age"));
  expect((await run(["evidence", "verify", "--dir", root, "--journal", join(dir, "j.jsonl"), "thm/20261208T100000Z"])).code).toBe(1);
});

test("evidence export: tar content, SHA256SUMS, no overwrite", async () => {
  const { root, journal } = fixture();
  process.env.VPN_TUI_JOURNAL = join(dir, "absent.jsonl");
  await serve((req) => ({ jsonrpc: "2.0", id: req.id, result: { events: journal.map((l) => { const { prev, ...e } = JSON.parse(l); return e; }) } }));
  const out = join(dir, "o.tar");
  const r = await run(["evidence", "export", "thm", "--dir", root, "-o", out]);
  expect(r.code).toBe(0);
  expect(statSync(out).mode & 0o777).toBe(0o600);
  const buf = readFileSync(out);
  const got: Record<string, string> = {};
  for (let o = 0; buf[o] !== 0; ) {
    const name = buf.subarray(o, o + 100).toString().replace(/\0.*/, "");
    const size = parseInt(buf.subarray(o + 124, o + 135).toString(), 8);
    got[name] = buf.subarray(o + 512, o + 512 + size).toString();
    o += 512 + Math.ceil(size / 512) * 512;
  }
  expect(Object.keys(got).sort()).toEqual(["README.txt", "SHA256SUMS", "journal.chain", "journal.jsonl", "thm/20261208T100000Z/blocked-1.pcap.age", "thm/20261208T100000Z/manifest.jsonl", "thm/20261208T100000Z/scope-1.pcap.age"]);
  expect(got["thm/20261208T100000Z/scope-1.pcap.age"]).toBe("AAA");
  expect(got["README.txt"]).toContain("age -d -i ~/.ssh/id_ed25519");
  expect(got["README.txt"]).toContain("unsigned");
  expect(got["README.txt"]).toContain("not a root attacker");
  for (const l of got["SHA256SUMS"]!.trim().split("\n")) {
    const [h, n] = l.split("  ");
    expect(sh(got[n!]!)).toBe(h!);
  }
  expect(got["journal.jsonl"]!.trim().split("\n")).toHaveLength(2);
  expect((await run(["evidence", "export", "thm", "--dir", root, "-o", out])).code).toBe(1);
});

afterEach(() => {
  delete process.env.VPN_TUI_JOURNAL;
});

test("evidence verify: broken chain, rotation anchor, recovered", async () => {
  const { root, s, jp } = fixture();
  const v = (j: string) => run(["evidence", "verify", "--dir", root, "--journal", j, "thm/20261208T100000Z"]);
  const lines = readFileSync(jp, "utf8").split("\n");
  const bad = join(dir, "bad.jsonl");
  writeFileSync(bad, [lines[0]!.replace("armed", "locked"), lines[1]!].join("\n"));
  const r = await v(bad);
  expect(r.code).toBe(4);
  expect(r.out).toContain("chain broken at line 2");
  // journal starting with a rotation anchor then re-chained lines
  const rot = chain([{ time: "2026-12-08T09:00:00Z", profile: null, state: "", kind: "journal_rotated", detail: "last removed line sha256 abc" }]);
  const evs = lines.map((l) => { const { prev, ...e } = JSON.parse(l); return e; });
  const j2 = join(dir, "rot.jsonl");
  writeFileSync(j2, chain(evs, sh(rot[0]!)).length ? [rot[0], ...chain(evs, sh(rot[0]!))].join("\n") : "");
  expect((await v(j2)).code).toBe(0);
  // a recovered file needs no journal event
  const m = join(s, "manifest.jsonl");
  writeFileSync(m, readFileSync(m, "utf8").replace('"event":"sealed","file":"scope-1', '"event":"recovered","file":"scope-1'));
  const only = join(dir, "only.jsonl");
  writeFileSync(only, chain([JSON.parse(lines[1]!)].map(({ prev, ...e }) => e)).join("\n"));
  const r3 = await v(only);
  expect(r3.code).toBe(0);
  expect(r3.out).toContain("recovered after a crash (no journal event)");
});

test("evidence: symlinked root or profile dir refused", async () => {
  const { root, jp } = fixture();
  symlinkSync(root, join(dir, "rootlink"));
  expect((await run(["evidence", "list", "--dir", join(dir, "rootlink")])).code).toBe(1);
  expect((await run(["evidence", "verify", "--dir", join(dir, "rootlink"), "--journal", jp, "thm/20261208T100000Z"])).code).toBe(1);
  const r2 = join(dir, "ev2");
  mkdirSync(r2);
  symlinkSync(join(root, "thm"), join(r2, "thm"));
  expect((await run(["evidence", "list", "thm", "--dir", r2])).code).toBe(1);
  expect((await run(["evidence", "verify", "--dir", r2, "--journal", jp, "thm/20261208T100000Z"])).code).toBe(1);
});

test("evidence export: multi-chunk file, long names (ustar prefix), raw journal lines with prev", async () => {
  const root = join(dir, "ev3");
  const prof = "p".repeat(32);
  const sess = "20261208T100000Z";
  const d = join(root, prof, sess);
  mkdirSync(d, { recursive: true });
  const big = Buffer.alloc(2.5 * 1024 * 1024, 7);
  const name = "scope-" + "x".repeat(70) + ".pcap.age"; // full path > 100 bytes
  writeFileSync(join(d, name), big);
  writeFileSync(join(d, "manifest.jsonl"), JSON.stringify({ event: "sealed", file: name, start: "2026-12-08T10:00:00Z" }) + "\n");
  const j = chain([{ time: "2026-12-08T10:30:00Z", profile: prof, state: "armed", kind: "up", detail: "" }]);
  const jp = join(dir, "j3.jsonl");
  writeFileSync(jp, j.join("\n") + "\n");
  const out = join(dir, "o3.tar");
  expect((await run(["evidence", "export", prof, "--dir", root, "--journal", jp, "-o", out])).code).toBe(0);
  const buf = readFileSync(out);
  const got: Record<string, Buffer> = {};
  for (let o = 0; buf[o] !== 0; ) {
    const n = buf.subarray(o, o + 100).toString().replace(/\0.*/, "");
    const pre = buf.subarray(o + 345, o + 500).toString().replace(/\0.*/, "");
    const size = parseInt(buf.subarray(o + 124, o + 135).toString(), 8);
    got[pre ? `${pre}/${n}` : n] = buf.subarray(o + 512, o + 512 + size);
    o += 512 + Math.ceil(size / 512) * 512;
  }
  expect(got[`${prof}/${sess}/${name}`]!.equals(big)).toBe(true);
  expect(got["journal.jsonl"]!.toString()).toBe(j[0] + "\n");
  expect(got["SHA256SUMS"]!.toString()).toContain(`${createHash("sha256").update(big).digest("hex")}  ${prof}/${sess}/${name}`);
  // unsplittable path -> clear error, no partial output left
  const out2 = join(dir, "o4.tar");
  writeFileSync(join(d, "y".repeat(120) + ".age"), "z");
  writeFileSync(join(d, "manifest.jsonl"), JSON.stringify({ event: "sealed", file: "y".repeat(120) + ".age" }) + "\n");
  const r = await run(["evidence", "export", prof, "--dir", root, "--journal", jp, "-o", out2]);
  expect(r.code).toBe(1);
  expect(r.err).toContain("path too long");
  expect(existsSync(out2)).toBe(false);
});

test("evidence verify-archive: valid, tampered line, removed chain line, tampered .age", async () => {
  const { root, jp, s } = fixture();
  // a foreign-profile line in the middle of the journal: only its hash may appear in the archive
  const evs = readFileSync(jp, "utf8").split("\n").map((l) => { const { prev, ...e } = JSON.parse(l); return e; });
  evs.splice(1, 0, { time: "2026-12-08T10:31:00Z", profile: "other", state: "armed", kind: "up", detail: "secret" } as any);
  writeFileSync(jp, chain(evs).join("\n"));
  const tar = join(dir, "a.tar");
  expect((await run(["evidence", "export", "thm", "--dir", root, "--journal", jp, "-o", tar])).code).toBe(0);
  const x = Bun.spawnSync(["tar", "-tf", tar]);
  expect(x.stdout.toString()).toContain("journal.chain");
  const ok = await run(["evidence", "verify-archive", tar]);
  expect(ok.code).toBe(0);
  const unpack = (name: string) => {
    const d = join(dir, name);
    mkdirSync(d);
    Bun.spawnSync(["tar", "-xf", tar, "-C", d]);
    return d;
  };
  const repack = (d: string, name: string) => {
    const t = join(dir, name);
    Bun.spawnSync(["tar", "-cf", t, "-C", d, "README.txt", "SHA256SUMS", "journal.chain", "journal.jsonl", "thm/20261208T100000Z"]);
    return t;
  };
  const d0 = unpack("x0");
  expect(readFileSync(join(d0, "journal.jsonl"), "utf8")).not.toContain("secret");
  expect(readFileSync(join(d0, "journal.chain"), "utf8").trim().split("\n").map((l) => l.split(" ")[2])).toEqual(["1", "0", "1"]);
  // tampered included line
  const d1 = unpack("x1");
  writeFileSync(join(d1, "journal.jsonl"), readFileSync(join(d1, "journal.jsonl"), "utf8").replace("armed", "locked"));
  let r = await run(["evidence", "verify-archive", repack(d1, "t1.tar")]);
  expect(r.code).toBe(4);
  expect(r.out).toContain("journal line 1 was modified");
  // removed chain line
  const d2 = unpack("x2");
  const cl = readFileSync(join(d2, "journal.chain"), "utf8").trim().split("\n");
  writeFileSync(join(d2, "journal.chain"), [cl[0], cl[2]].join("\n") + "\n");
  r = await run(["evidence", "verify-archive", repack(d2, "t2.tar")]);
  expect(r.code).toBe(4);
  expect(r.out).toContain("CHAIN");
  // tampered .age
  const d3 = unpack("x3");
  writeFileSync(join(d3, "thm/20261208T100000Z/scope-1.pcap.age"), "AAB");
  r = await run(["evidence", "verify-archive", repack(d3, "t3.tar")]);
  expect(r.code).toBe(4);
  expect(r.out).toContain("MODIFIED  thm/20261208T100000Z/scope-1.pcap.age");
  void s;
});
