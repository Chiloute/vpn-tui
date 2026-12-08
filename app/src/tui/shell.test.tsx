import "ilovetui/solid";
import { afterEach, expect, spyOn, test } from "bun:test";
import { testRender } from "@opentui/solid";
import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { theme } from "ilovetui";
import { dismiss, notifications } from "ilovetui/context";
import { resolveBindings } from "../help";
import { bannerModel, type Profile, type Status } from "../store";
import { currentView, setCurrentView } from "./shell";
import { Shell } from "./shell";
import { fakeStore, emptyBanner } from "./fake-store";
import { registerTuiViews } from "./views";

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
    expect(s.toggle).toHaveBeenLastCalledWith("a");
    await press("j");
    await press("enter");
    expect(s.toggle).toHaveBeenLastCalledWith("b");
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
