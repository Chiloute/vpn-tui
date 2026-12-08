import "ilovetui/solid";
import { afterEach, expect, mock, spyOn, test } from "bun:test";
import { testRender } from "@opentui/solid";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import * as os from "node:os";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { theme } from "ilovetui";
import { dismiss, notifications } from "ilovetui/context";
import { resolveBindings } from "../help";
import { bannerModel, type Profile, type Status } from "../store";
import { currentView, setCurrentView } from "./shell";
import { Shell } from "./shell";
import { fakeStore, emptyBanner } from "./fake-store";
import { BOLD_KINDS, eventColor, exportEvents, registerTuiViews } from "./views";

const keybinds = parse(readFileSync(new URL("../../config/default.yaml", import.meta.url), "utf8")).keybinds;
const bindings = resolveBindings({ keybinds });
registerTuiViews();

const prof = (id: string, o: Partial<Profile> = {}): Profile => ({
  id, name: id.toUpperCase(), type: "wireguard", tags: ["htb"], color: "base0D",
  scope: { cidrs: ["10.0.0.0/8"], exclude: [], learned: [] }, killswitch: { enabled: true, allow_internet: true, block_ipv6: true }, dns: { servers: ["1.1.1.1"], force: true }, has_secrets: false, ...o,
});
const status = (o: Partial<Status> = {}): Status => ({
  state: "armed", profile: "a", killswitch: true, lhost: "10.10.14.2", scope: ["10.0.0.0/8"], since: null,
  reconnect: { attempt: 0, max: 5 }, interface: "wg0", rx_bytes: 0, tx_bytes: 0, ...o,
});

let t: Awaited<ReturnType<typeof testRender>> | undefined;
afterEach(() => { t?.renderer.destroy(); t = undefined; setCurrentView("profiles"); for (const n of notifications()) dismiss(n.id); });

async function frames(n = 5) {
  await Bun.sleep(20);
  for (let i = 0; i < n; i++) await t!.renderOnce();
}
async function mount(store: ReturnType<typeof fakeStore>, size = { width: 100, height: 30 }) {
  t = await testRender(() => <Shell bindings={bindings} store={store} />, size);
  await frames(2);
  return t;
}
const press = async (k: string) => { if (k === "enter") t!.mockInput.pressEnter(); else if (k === "escape") t!.mockInput.pressEscape(); else t!.mockInput.pressKey(k); await frames(); };
const type = async (s: string) => { await t!.mockInput.typeText(s); await frames(); };
const frame = () => t!.captureCharFrame();
/** Background color of the first span containing `text`. */
function bgOf(text: string) {
  for (const l of t!.captureSpans().lines) for (const s of l.spans) if (s.text.includes(text)) return s.bg.toInts().slice(0, 3);
}
const ints = (hex: string) => { const n = parseInt(hex.slice(1), 16); return [(n >> 16) & 255, (n >> 8) & 255, n & 255]; };

const sizes = [{ width: 100, height: 30 }, { width: 80, height: 24 }];

for (const size of sizes) {
  const tag = `${size.width}x${size.height}`;

  test(`banner per state ${tag}`, async () => {
    const ok = { ...emptyBanner, label: "● CONNECTED a", tone: "ok" as const, killswitch: true, lhost: "10.10.14.2", scope: { cidrs: ["10.0.0.0/8"], warning: null }, uptime: "00:01:02", rate: { rx: 2048, tx: 10 } };
    const s = fakeStore({ profiles: [prof("a")] }, ok);
    await mount(s, size);
    expect(frame()).toContain("● CONNECTED a");
    expect(frame()).toContain("KILLSWITCH ON");
    expect(frame()).toContain("LHOST 10.10.14.2");
    expect(bgOf("CONNECTED")).toEqual(ints(theme.success));
    expect(frame()).toContain("00:01:02");

    s.set({}, { ...ok, label: "◐ RECONNECTING 2/5", tone: "warn" });
    await frames();
    expect(bgOf("RECONNECTING")).toEqual(ints(theme.warning));

    s.set({}, { ...ok, label: "■ LOCKED", tone: "danger" });
    await frames();
    expect(bgOf("LOCKED")).toEqual(ints(theme.error));

    s.set({}, { ...ok, label: "● CONNECTED a", tone: "danger", killswitch: false });
    await frames();
    expect(frame()).toContain("KILLSWITCH OFF");
    expect(bgOf("CONNECTED")).toEqual(ints(theme.error));

    s.set({}, emptyBanner);
    await frames();
    expect(bgOf("DISCONNECTED")).toEqual(ints(theme.muted));

    s.set({}, { ...ok, scope: { cidrs: [], warning: "no scope" } });
    await frames();
    expect(frame()).toContain("no scope");

    s.set({ daemonReachable: false, lastError: "connect ENOENT" });
    await frames();
    expect(frame()).toContain("daemon unreachable");
    expect(bgOf("daemon unreachable")).toEqual(ints(theme.error));
  });

  test(`list, navigation, toggle, detail ${tag}`, async () => {
    const s = fakeStore({ profiles: [prof("a"), prof("b")], status: status() });
    await mount(s, size);
    expect(frame()).toContain("A (a)");
    expect(frame()).toContain("B (b)");
    expect(frame()).toContain("▶ A (a)");
    await press("enter");
    expect(s.toggle).toHaveBeenLastCalledWith("a", undefined);
    await press("j");
    await press("enter");
    expect(frame()).toContain("Switch from A to B?");
    await press("y");
    expect(s.toggle).toHaveBeenLastCalledWith("b", undefined);
    await press("k");
    await press("d");
    expect(currentView()).toBe("detail");
    expect(frame()).toContain("Kill switch");
    await press("escape");
    expect(currentView()).toBe("profiles");
  });

  test(`detail shows full profile ${tag}`, async () => {
    const full = prof("a", {
      remote: "vpn.example.com 1194",
      scope: { cidrs: ["10.0.0.0/8"], exclude: [], learned: [], forbidden: ["10.0.0.9"] },
      killswitch: { enabled: true, allow_internet: false, block_ipv6: true, require_scope: true, nat: true },
      engagement: { not_before: "2026-01-01T00:00:00Z", not_after: "2026-02-01T00:00:00Z", record_egress: true },
      dns: { servers: ["1.1.1.1"], force: true, domains: ["corp.local"] },
      hosts: { dc01: "10.0.0.5" },
    });
    await mount(fakeStore({ profiles: [full], status: status() }), { width: 140, height: 40 });
    await press("d");
    const f = frame();
    for (const w of ["vpn.example.com 1194", "10.0.0.9", "Require scope", "NAT", "Engagement", "corp.local", "dc01 → 10.0.0.5"]) expect(f).toContain(w);
  });

  test(`banner keeps route leak visible ${tag}`, async () => {
    const st = status({ route_leaks: ["10.10.0.0/16 via wlan0"], lhost6: "2001:db8:1234:5678:9abc:def0:1234:5678" });
    const ps = [prof("a")];
    const narrow = await mount(fakeStore({ profiles: ps, status: st }, bannerModel(st, ps, null)), { width: 80, height: 30 });
    for (const w of ["KILLSWITCH", "LHOST", "ROUTE LEAK 1"]) expect(narrow.captureCharFrame()).toContain(w);
    t!.renderer.destroy();
    await mount(fakeStore({ profiles: ps, status: st }, bannerModel(st, ps, null)), { width: 140, height: 30 });
    expect(frame()).toContain("LHOST6");
  });

  test(`banner shows REC next to the leak at 80 columns, REC ✗ when missing ${tag}`, async () => {
    const st = status({ route_leaks: ["10.10.0.0/16 via wlan0"], lhost6: "2001:db8:1234:5678:9abc:def0:1234:5678", evidence: { recording: true, dir: "/d", last_error: null } });
    const ps = [prof("a")];
    const narrow = await mount(fakeStore({ profiles: ps, status: st }, bannerModel(st, ps, null)), { width: 80, height: 30 });
    for (const w of ["KILLSWITCH", "LHOST", "ROUTE LEAK 1", "● REC"]) expect(narrow.captureCharFrame()).toContain(w);
    t!.renderer.destroy();
    const bad = status({ evidence: { recording: false, dir: null, last_error: "tcpdump exited" } });
    await mount(fakeStore({ profiles: ps, status: bad }, bannerModel(bad, ps, null)), { width: 80, height: 30 });
    expect(frame()).toContain("REC ✗");
  });

  test(`conn view and detail show evidence ${tag}`, async () => {
    const ev = { enabled: true, full_payload: true, recipients: ["age1a", "age1b"], rotate_minutes: 15, rotate_mb: 100, max_mb: 10240, retention_days_pcap: 7, retention_days_flows: 90 };
    const st = status({ evidence: { recording: true, dir: "/var/lib/vpn-tui/evidence/a/x", last_error: null } });
    const s = fakeStore({ profiles: [prof("a", { evidence: ev })], status: st });
    s.diagnostics = mock(async () => ({ interface: "wg0", state: "up", handshake_age_s: 1, routes: [], route_leaks: [], dns: { backend: null, servers: [], domains: [] }, rules: "" })) as never;
    await mount(s, { width: 140, height: 40 });
    await press("d");
    for (const w of ["payload C", "2 recipient(s)", "keep pcap 7d, flows 90d"]) expect(frame()).toContain(w);
    setCurrentView("conn");
    await frames(); await Bun.sleep(30); await frames();
    expect(frame()).toContain("recording to /var/lib/vpn-tui/evidence/a/x");
  });

  test(`x: confirmation and cancel ${tag}`, async () => {
    const s = fakeStore({ profiles: [prof("a")] });
    await mount(s, size);
    await press("x");
    expect(frame()).toContain("Delete profile a and its secrets?");
    await press("n");
    expect(s.deleteProfile).not.toHaveBeenCalled();
    expect(frame()).not.toContain("Delete profile");
    await press("x");
    await press("y");
    expect(s.deleteProfile).toHaveBeenCalledWith("a");
  });

  test(`! : requires "yes" ${tag}`, async () => {
    const s = fakeStore({ profiles: [prof("a")] });
    await mount(s, size);
    await press("!");
    expect(frame()).toContain("Kill switch");
    await press("enter");
    expect(s.panicOff).not.toHaveBeenCalled();
    await type("yes");
    await press("enter");
    expect(s.panicOff).toHaveBeenCalledTimes(1);
  });

  test(`s: acceptScope only after confirmation ${tag}`, async () => {
    const s = fakeStore({ profiles: [prof("a")] });
    await mount(s, size);
    await press("s");
    await press("y");
    expect(s.acceptScope).not.toHaveBeenCalled(); // no pendingScope
    s.set({ pendingScope: { profile: "a", cidrs: ["10.1.0.0/16", "10.0.0.0/8"], added: ["10.1.0.0/16"], existing: ["10.0.0.0/8"] } });
    await frames();
    await press("d");
    expect(frame()).toContain("+ 10.1.0.0/16");
    expect(frame()).toContain("= 10.0.0.0/8");
    await press("s");
    expect(s.acceptScope).not.toHaveBeenCalled();
    await press("n");
    expect(s.acceptScope).not.toHaveBeenCalled();
    await press("s");
    await press("y");
    expect(s.acceptScope).toHaveBeenCalledTimes(1);
  });

  test(`L opens the logs, escape goes back ${tag}`, async () => {
    const e = (kind: string) => ({ time: "2026-01-01T10:00:00Z", profile: "a", state: "armed", kind, detail: `d-${kind}` });
    const s = fakeStore({ profiles: [prof("a")], events: [e("up"), e("drop")] });
    await mount(s, size);
    t!.mockInput.pressKey("l", { shift: true }); await frames();
    expect(currentView()).toBe("logs");
    expect(frame()).toContain("d-drop");
    await press("j");
    await press("pageup");
    await press("escape");
    expect(currentView()).toBe("profiles");
  });

  test(`c copies the LHOST ${tag}`, async () => {
    const s = fakeStore({}, { ...emptyBanner, lhost: "10.10.14.2" });
    await mount(s, size);
    const spy = spyOn(t!.renderer, "copyToClipboardOSC52").mockReturnValue(true);
    await press("c");
    expect(spy).toHaveBeenCalledWith("10.10.14.2");
  });

  test(`?: scrollable help down to the fallback section ${tag}`, async () => {
    const s = fakeStore({ profiles: [prof("a")] });
    await mount(s, size);
    await press("?");
    expect(frame()).toContain("Imported VPN profiles");
    for (let i = 0; i < 40 && !frame().includes("nft delete table"); i++) await press("j");
    expect(frame()).toContain("nft delete table");
    await press("escape");
    expect(frame()).not.toContain("Kill switch");
  });
}

test("error event after start raises an error notification", async () => {
  const s = fakeStore({ profiles: [prof("a")] });
  await mount(s);
  s.set({ events: [{ time: new Date().toISOString(), profile: "a", state: "armed", kind: "error", detail: "boom" }] });
  await frames();
  expect(notifications().some((n) => n.kind === "error" && n.message === "a: error boom")).toBe(true);
});

test("spinner: label while busy", async () => {
  const s = fakeStore({ profiles: [prof("a")], busy: "up" });
  await mount(s);
  expect(frame()).toContain("Connecting…");
  s.set({ busy: null, status: status({ state: "reconnecting", reconnect: { attempt: 2, max: 5 } }) });
  await frames();
  expect(frame()).toContain("Reconnecting 2/5…");
});

const three = () => [prof("a", { tags: ["htb", "x"] }), prof("b", { tags: [] }), prof("c", { tags: ["corp"], scope: { cidrs: [], exclude: [], learned: [] }, type: "openvpn" })];

test("table row, grouping by first tag (untagged last), no-scope warning", async () => {
  await mount(fakeStore({ profiles: three(), status: status() }), { width: 80, height: 24 });
  const f = frame();
  expect(f).toContain("▶ A (a)");
  expect(f).toContain("ovpn");
  expect(f.indexOf("── corp")).toBeLessThan(f.indexOf("── htb"));
  expect(f.indexOf("── htb")).toBeLessThan(f.indexOf("── (no tag)"));
  expect(f).toMatch(/C \(c\).*⚠/);
  expect(f).toContain("KS I 6");
});

test("1-9 connects the n-th visible profile (group order), confirm only when another is armed", async () => {
  const s = fakeStore({ profiles: three() });
  await mount(s);
  await press("1"); // corp group first: c
  expect(s.toggle).toHaveBeenLastCalledWith("c", undefined);
  await press("9");
  expect(s.toggle).toHaveBeenCalledTimes(1);
  s.set({ status: status({ profile: "c" }) });
  await frames();
  await press("2");
  expect(frame()).toContain("Switch from C to A?");
  await press("n");
  expect(s.toggle).toHaveBeenCalledTimes(1);
  await press("2");
  await press("y");
  expect(s.toggle).toHaveBeenLastCalledWith("a", undefined);
});

test("/ filters on name, id, tags; Esc clears", async () => {
  await mount(fakeStore({ profiles: three() }));
  await press("/");
  await type("corp");
  await press("enter");
  expect(frame()).toContain("C (c)");
  expect(frame()).not.toContain("A (a)");
  await press("/");
  await press("escape");
  expect(frame()).toContain("A (a)");
  expect(frame()).toContain("B (b)");
});

test("C copies the active scope, Y the export line", async () => {
  const s = fakeStore({ profiles: [prof("a", { scope: { cidrs: ["10.0.0.0/8", "172.16.0.0/12"], exclude: [], learned: [] } })], status: status() }, { ...emptyBanner, lhost: "10.10.14.2" });
  await mount(s);
  const spy = spyOn(t!.renderer, "copyToClipboardOSC52").mockReturnValue(true);
  t!.mockInput.pressKey("c", { shift: true }); await frames();
  expect(spy).toHaveBeenLastCalledWith("10.0.0.0/8\n172.16.0.0/12");
  t!.mockInput.pressKey("y", { shift: true }); await frames();
  expect(spy).toHaveBeenLastCalledWith("export LHOST=10.10.14.2");
  expect(notifications().some((n) => n.kind === "success")).toBe(true);
  spy.mockReturnValue(false);
  t!.mockInput.pressKey("y", { shift: true }); await frames();
  expect(notifications().some((n) => n.kind === "error")).toBe(true);
});

test("OTP: modal after an OTP-required answer, retry with the code, Esc cancels", async () => {
  const s = fakeStore({ profiles: [prof("a")] });
  s.toggle.mockImplementationOnce(async () => "otp" as never);
  await mount(s);
  await press("enter");
  expect(frame()).toContain("One-time code for a");
  await type("123456");
  expect(frame()).not.toContain("123456");
  await press("enter");
  expect(s.toggle).toHaveBeenLastCalledWith("a", "123456");
  s.toggle.mockImplementationOnce(async () => "otp" as never);
  await press("enter");
  await press("escape");
  expect(frame()).not.toContain("One-time code");
  expect(s.toggle).toHaveBeenCalledTimes(3);
});

const diag = (o: object = {}) => ({
  state: "armed" as const, interface: "wg0", rules: "table inet vpn_tui {\n  chain out {}\n}", routes: ["10.0.0.0/8"], route_leaks: ["192.168.9.0/24"],
  dns: { backend: "resolved", servers: ["10.0.0.53"], domains: ["corp.lan"] }, handshake_age_s: 12, ...o,
});

test("conn view: leak in red, rules, DNS, refresh on event, Esc back", async () => {
  const s = fakeStore({ status: status(), profiles: [prof("a", { remote: "vpn.example:51820" })] });
  s.diagnostics.mockImplementation(async () => diag());
  await mount(s);
  await press("t");
  expect(currentView()).toBe("conn");
  const f = frame();
  expect(f).toContain("wg0");
  expect(f).toContain("vpn.example:51820");
  expect(f).toContain("12s ago");
  expect(f).toContain("192.168.9.0/24");
  expect(f).toContain("table inet vpn_tui");
  expect(f).toContain("resolved");
  expect(f).toContain("10.0.0.53");
  const fg = t!.captureSpans().lines.flatMap((l) => l.spans).find((x) => x.text.includes("192.168.9.0/24"))!.fg.toInts().slice(0, 3);
  expect(fg).toEqual(ints(theme.error));
  const n = s.diagnostics.mock.calls.length;
  s.set({ events: [{ time: "2026-01-01T10:00:00Z", profile: "a", state: "armed", kind: "up", detail: "" }] });
  await frames();
  expect(s.diagnostics.mock.calls.length).toBeGreaterThan(n);
  await press("escape");
  expect(currentView()).toBe("profiles");
});

test("conn view: disarmed and DNS not applied", async () => {
  const s = fakeStore({ status: status({ state: "disarmed", profile: null }), profiles: [prof("a")] });
  await mount(s);
  await press("t");
  expect(frame()).toContain("No active tunnel");
  s.diagnostics.mockImplementation(async () => diag({ route_leaks: [], dns: { backend: null, servers: [], domains: [] } }));
  s.set({ status: status() });
  await frames();
  expect(frame()).toContain("not applied");
  expect(frame()).toContain("Route leaks: none");
});

test("logs: filters, search, g/G and JSONL export", async () => {
  const ev = (kind: string, profile: string, detail = `d-${kind}`) => ({ time: "2026-01-01T10:00:00Z", profile, state: "armed", kind, detail });
  const events = [ev("up", "a"), ev("drop", "a"), ev("scope_learned", "b"), ev("route_leak", "b", "needle"), ev("egress", "a")];
  await mount(fakeStore({ profiles: [prof("a")], events }));
  t!.mockInput.pressKey("l", { shift: true }); await frames();
  expect(frame()).toContain("d-egress");
  await press("f"); // connection
  expect(frame()).toContain("d-up");
  expect(frame()).not.toContain("d-drop");
  await press("f"); // alerts
  expect(frame()).toContain("d-drop");
  expect(frame()).not.toContain("d-up");
  await press("f"); // scope
  expect(frame()).toContain("d-scope_learned");
  expect(frame()).not.toContain("d-drop");
  await press("f"); // all
  expect(frame()).toContain("d-up");
  await press("p"); // a
  expect(frame()).toContain("profile:a");
  expect(frame()).not.toContain("d-scope_learned");
  await press("p"); // b
  expect(frame()).not.toContain("d-up");
  await press("p"); // all
  expect(frame()).toContain("d-up");
  await press("/");
  await type("needle"); // letters must not trigger bindings
  expect(frame()).toContain("/needle");
  await press("enter");
  expect(frame()).not.toContain("d-up");
  expect(frame()).toContain("needle");
  await press("/");
  await press("escape");
  expect(frame()).toContain("d-up");
  await press("g");
  await press("G");
  expect(currentView()).toBe("logs");

  const dir = mkdtempSync(join(tmpdir(), "vpn-tui-"));
  const old = process.env.XDG_DATA_HOME;
  process.env.XDG_DATA_HOME = dir;
  try {
    await press("f"); await press("f"); // alerts
    t!.mockInput.pressKey("e", { shift: true }); await frames();
    const d = join(dir, "vpn-tui"), files = readdirSync(d);
    expect(files).toHaveLength(1);
    expect(files[0]).toMatch(/^logs-\d{8}-\d{6}\.jsonl$/);
    expect(statSync(d).mode & 0o777).toBe(0o700);
    expect(statSync(join(d, files[0]!)).mode & 0o777).toBe(0o600);
    const rows = readFileSync(join(d, files[0]!), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(rows.map((r) => r.kind)).toEqual(["drop", "route_leak"]);
    expect(notifications().some((n) => n.kind === "success" && n.message.includes(d))).toBe(true);
  } finally {
    if (old === undefined) delete process.env.XDG_DATA_HOME; else process.env.XDG_DATA_HOME = old;
  }
});

test("eventColor and bold set", () => {
  for (const k of ["route_leak", "panic_off", "drop", "lock", "error"]) expect(eventColor(k)).toBe(theme.error);
  expect(eventColor("egress")).toBe(theme.success);
  expect(eventColor("reconnect")).toBe(theme.warning);
  expect([...BOLD_KINDS].sort()).toEqual(["drop", "lock", "panic_off", "route_leak"]);
});

test("exportEvents: chmods an existing dir, ignores relative XDG_DATA_HOME", () => {
  const old = process.env.XDG_DATA_HOME;
  try {
    const base = mkdtempSync(join(tmpdir(), "vpn-tui-"));
    mkdirSync(join(base, "vpn-tui"), { mode: 0o755 });
    chmodSync(join(base, "vpn-tui"), 0o755);
    process.env.XDG_DATA_HOME = base;
    exportEvents([]);
    expect(statSync(join(base, "vpn-tui")).mode & 0o777).toBe(0o700);
    const home = mkdtempSync(join(tmpdir(), "vpn-tui-home-"));
    const spy = spyOn(os, "homedir").mockReturnValue(home);
    process.env.XDG_DATA_HOME = "rel-data";
    const p = exportEvents([]);
    spy.mockRestore();
    expect(p.startsWith(join(home, ".local/share/vpn-tui"))).toBe(true);
    expect(existsSync(join(process.cwd(), "rel-data"))).toBe(false);
  } finally {
    if (old === undefined) delete process.env.XDG_DATA_HOME; else process.env.XDG_DATA_HOME = old;
  }
});

test("logs: export error is notified; g/G move the scroll position", async () => {
  const events = Array.from({ length: 80 }, (_, i) => ({ time: "2026-01-01T10:00:00Z", profile: "a", state: "armed", kind: "up", detail: `row-${String(i).padStart(3, "0")}` }));
  await mount(fakeStore({ profiles: [prof("a")], events }));
  t!.mockInput.pressKey("l", { shift: true }); await frames();
  expect(frame()).toContain("row-079");
  expect(frame()).not.toContain("row-000");
  await press("g");
  expect(frame()).toContain("row-000");
  expect(frame()).not.toContain("row-079");
  t!.mockInput.pressKey("g", { shift: true }); await frames();
  expect(frame()).toContain("row-079");
  const old = process.env.XDG_DATA_HOME;
  const file = join(mkdtempSync(join(tmpdir(), "vpn-tui-")), "f");
  writeFileSync(file, "");
  process.env.XDG_DATA_HOME = file;
  try {
    t!.mockInput.pressKey("e", { shift: true }); await frames();
    expect(notifications().some((n) => n.kind === "error" && n.message.startsWith("Export failed"))).toBe(true);
  } finally {
    if (old === undefined) delete process.env.XDG_DATA_HOME; else process.env.XDG_DATA_HOME = old;
  }
});
