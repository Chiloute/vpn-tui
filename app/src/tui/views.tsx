import { TextAttributes, type ScrollBoxRenderable } from "@opentui/core";
import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { theme } from "ilovetui";
import { KeyValue, ListRow, usePane } from "ilovetui/components";
import { notify } from "ilovetui/context";
import { createMemo, createSignal, For, Show } from "solid-js";
import type { RpcEvent } from "../rpc/client";
import type { Profile, State } from "../store";
import { Confirm, FilterPrompt, Header, OtpPrompt, ViewPane, selectedId, setFormMode, setSelectedId } from "./common";
import { useTui } from "./ctx";
import { ConnView } from "./conn-view";
import { EditView } from "./edit-view";
import { ImportView } from "./import-view";
import { bindCommands, dir, registerView, setCurrentView } from "./shell";
export { loadingLabel } from "./common";

const isActive = (s: State, id: string) => s.status?.profile === id && s.status.state !== "disarmed";
const dot = (p: Profile) => (theme as unknown as Record<string, string>)[p.color.toLowerCase()] ?? theme.primary;

const trunc = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const matches = (p: Profile, f: string) => [p.name, p.id, ...p.tags].some((x) => x.toLowerCase().includes(f.trim().toLowerCase()));
/** Filtered profiles grouped by first tag (alphabetical, untagged last): the order shown and numbered 1-9. */
export function groupProfiles(all: Profile[], filter: string): { tag: string; items: Profile[] }[] {
  const g = new Map<string, Profile[]>();
  for (const p of all) if (matches(p, filter)) g.set(p.tags[0] ?? "", [...(g.get(p.tags[0] ?? "") ?? []), p]);
  return [...g].sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b))).map(([tag, items]) => ({ tag, items }));
}

function Profiles() {
  const { store, state, bindings } = useTui();
  const [askDelete, setAskDelete] = createSignal(false);
  const [askScope, setAskScope] = createSignal(false);
  const [switchTo, setSwitchTo] = createSignal<Profile | null>(null);
  const [otpFor, setOtpFor] = createSignal<string | null>(null);
  const [filter, setFilter] = createSignal("");
  const [filtering, setFiltering] = createSignal(false);
  const groups = createMemo(() => groupProfiles(state().profiles, filter()));
  const profiles = createMemo(() => groups().flatMap((g) => g.items));
  const idx = createMemo(() => Math.max(0, profiles().findIndex((p) => p.id === selectedId())));
  const cur = () => profiles()[idx()];
  const move = (key: string) => {
    const p = profiles()[Math.min(profiles().length - 1, Math.max(0, idx() + dir(key)))];
    if (p) setSelectedId(p.id);
  };
  const withCur = (f: (p: Profile) => void) => () => { const p = cur(); if (p) f(p); };
  const wantScope = () => (state().pendingScope ? setAskScope(true) : void notify("No learned scope pending", { kind: "info" }));
  const run = async (id: string, otp?: string) => { if ((await store.toggle(id, otp)) === "otp") setOtpFor(id); };
  const connect = (p: Profile) => {
    const s = state().status;
    const other = s && s.state !== "disarmed" && s.profile && s.profile !== p.id ? state().profiles.find((x) => x.id === s.profile) : null;
    if (other) setSwitchTo(p);
    else void run(p.id);
  };
  bindCommands(bindings.profiles, {
    "profiles.nav": move,
    "profiles.toggle": withCur(connect),
    "profiles.quick": (k) => { const p = profiles()[Number(k) - 1]; if (p) { setSelectedId(p.id); connect(p); } },
    "profiles.filter": () => setFiltering(true),
    "profiles.detail": withCur((p) => { setSelectedId(p.id); setCurrentView("detail"); }),
    "profiles.import": () => setCurrentView("import"),
    "profiles.new": () => { setFormMode("create"); setCurrentView("edit"); },
    "profiles.edit": withCur((p) => { setSelectedId(p.id); setFormMode("edit"); setCurrentView("edit"); }),
    "profiles.delete": withCur(() => setAskDelete(true)),
    "profiles.scope": wantScope,
  }, usePane().target);
  const row = (p: Profile) => {
    const k = p.killswitch, n = profiles().indexOf(p) + 1;
    const label = `${n <= 9 ? n : " "} ${isActive(state(), p.id) ? "▶" : " "} ${trunc(`${p.name} (${p.id})`, 24).padEnd(24)} ${(p.type === "openvpn" ? "ovpn" : "wg").padEnd(4)} ${String(p.scope.cidrs.length).padStart(2)} ${k.enabled ? "KS" : "--"} ${k.allow_internet ? "I" : "-"} ${k.block_ipv6 ? "6" : "-"}${p.scope.cidrs.length ? "" : " ⚠"}`;
    return (
      <ListRow
        label={label}
        selected={p.id === cur()?.id}
        bold={isActive(state(), p.id)}
        onClick={() => setSelectedId(p.id)}
        right={(tone) => (
          <>
            <text fg={tone(theme.muted)} wrapMode="none">{trunc(p.tags.join(" "), 16)} </text>
            <text fg={dot(p)}>●</text>
          </>
        )}
      />
    );
  };
  return (
    <>
      <Header title={filter() ? `Profiles [filter: ${filter()}]` : "Profiles"} />
      <Show when={profiles().length} fallback={<text fg={theme.muted}>{filter() ? "No profile matches the filter." : "No profiles. Press i to import one."}</text>}>
        <text fg={theme.muted} wrapMode="none">{"# A NAME (ID)                  TYPE SC KS  I 6"}</text>
        <For each={groups()}>
          {(g) => (
            <>
              <text fg={theme.muted} wrapMode="none">{`── ${g.tag || "(no tag)"}`}</text>
              <For each={g.items}>{row}</For>
            </>
          )}
        </For>
      </Show>
      <FilterPrompt open={filtering()} value={filter()} onInput={setFilter} onClose={() => setFiltering(false)} onClear={() => { setFilter(""); setFiltering(false); }} />
      <OtpPrompt
        open={otpFor() !== null}
        title={`One-time code for ${otpFor()}`}
        onCancel={() => setOtpFor(null)}
        onSubmit={(o) => { const id = otpFor()!; setOtpFor(null); void run(id, o); }}
      />
      <Confirm
        open={switchTo() !== null}
        message={`Switch from ${state().profiles.find((x) => x.id === state().status?.profile)?.name} to ${switchTo()?.name}?`}
        onNo={() => setSwitchTo(null)}
        onYes={() => { const p = switchTo(); setSwitchTo(null); if (p) void run(p.id); }}
      />
      <Confirm
        open={askDelete()}
        message={`Delete profile ${cur()?.id} and its secrets?`}
        onNo={() => setAskDelete(false)}
        onYes={() => { setAskDelete(false); const p = cur(); if (p) void store.deleteProfile(p.id); }}
      />
      <Confirm
        open={askScope()}
        message={`Accept the learned scope for ${state().pendingScope?.profile} (${state().pendingScope?.added.length ?? 0} added)?`}
        onNo={() => setAskScope(false)}
        onYes={() => { setAskScope(false); void store.acceptScope(); }}
      />
    </>
  );
}

function Detail() {
  const { store, state, bindings } = useTui();
  const [askScope, setAskScope] = createSignal(false);
  const p = () => state().profiles.find((x) => x.id === selectedId());
  const pending = () => (state().pendingScope?.profile === p()?.id ? state().pendingScope : null);
  const list = (a: string[] | undefined) => (a?.length ? a.join(", ") : "none");
  const date = (s: string) => new Date(s).toLocaleString();
  const manual = () => p()?.scope.cidrs.filter((c) => !p()!.scope.learned.includes(c));
  bindCommands(bindings.detail, {
    "detail.scope": () => (pending() ? setAskScope(true) : void notify("No learned scope pending", { kind: "info" })),
    "detail.edit": () => { setFormMode("edit"); setCurrentView("edit"); },
    "detail.back": () => setCurrentView("profiles"),
  }, usePane().target);
  return (
    <>
      <Header title={`Detail: ${p()?.name ?? "?"}`} />
      <Show when={p()} fallback={<text fg={theme.muted}>Profile not found.</text>}>
        {(pr) => (
          <>
            <KeyValue label="Type" value={pr().type} />
            <KeyValue label="Remote" value={pr().remote ?? "none"} />
            <KeyValue label="Tags" value={list(pr().tags)} />
            <KeyValue label="Scope (manual)" value={list(manual())} />
            <KeyValue label="Scope (learned)" value={list(pr().scope.learned)} />
            <KeyValue label="Exclusions" value={list(pr().scope.exclude)} />
            <KeyValue label="Kill switch" value={pr().killswitch.enabled ? `enabled · internet ${pr().killswitch.allow_internet ? "allowed" : "blocked"} · IPv6 ${pr().killswitch.block_ipv6 ? "blocked" : "allowed"}` : "disabled (scope unprotected)"} />
            <KeyValue label="Forbidden" value={list(pr().scope.forbidden)} />
            <KeyValue label="NAT" value={pr().killswitch.nat ? "yes" : "no"} />
            <KeyValue label="Require scope" value={pr().killswitch.require_scope ? "yes" : "no"} />
            <KeyValue label="Engagement" value={pr().engagement ? `${date(pr().engagement!.not_before)} → ${date(pr().engagement!.not_after)}${pr().engagement!.record_egress ? " · egress recorded" : ""}` : "none"} />
            <KeyValue label="Evidence" value={pr().evidence?.enabled ? `enabled · payload ${pr().evidence!.full_payload ? "C (full packets)" : "B (256 bytes)"} · ${pr().evidence!.recipients.length} recipient(s) · keep pcap ${pr().evidence!.retention_days_pcap}d, flows ${pr().evidence!.retention_days_flows}d` : "off"} />
            <KeyValue label="DNS" value={`${list(pr().dns.servers)}${pr().dns.force ? " (forced)" : ""}`} />
            <KeyValue label="DNS domains" value={list(pr().dns.domains)} />
            <KeyValue label="Hosts" value={Object.entries(pr().hosts ?? {}).map(([n, ip]) => `${n} → ${ip}`).join(", ") || "none"} />
          </>
        )}
      </Show>
      <Show when={pending()}>
        {(ps) => (
          <box border borderStyle={theme.borderStyle} borderColor={theme.warning} flexDirection="column" paddingLeft={1} marginTop={1} flexShrink={0}>
            <text fg={theme.warning}>Learned scope pending (s to accept)</text>
            <For each={ps().added}>{(c) => <text fg={theme.success}>{`+ ${c}`}</text>}</For>
            <For each={ps().existing}>{(c) => <text fg={theme.muted}>{`= ${c}`}</text>}</For>
          </box>
        )}
      </Show>
      <Confirm
        open={askScope()}
        message={`Accept the learned scope for ${pending()?.profile} (${pending()?.added.length ?? 0} added)?`}
        onNo={() => setAskScope(false)}
        onYes={() => { setAskScope(false); void store.acceptScope(); }}
      />
    </>
  );
}

const pad = (n: number) => String(n).padStart(2, "0");
const localTime = (iso: string) => {
  const d = new Date(iso);
  return Number.isNaN(+d) ? iso : `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
};
export function eventColor(kind: string): string {
  if (kind === "drop" || kind === "lock" || kind === "error" || kind === "route_leak" || kind === "panic_off") return theme.error;
  if (kind === "reconnect") return theme.warning;
  return kind === "up" || kind === "egress" ? theme.success : theme.text;
}
export const BOLD_KINDS = new Set(["drop", "lock", "route_leak", "panic_off"]);
const line = (e: RpcEvent) => `${localTime(e.time)} ${(e.profile ?? "-").padEnd(10)} ${e.state.padEnd(12)} ${e.kind.padEnd(10)} ${e.detail}`;

const KIND_GROUPS: Record<string, string[] | undefined> = {
  all: undefined,
  connection: ["up", "down", "reconnect", "reconcile"],
  alerts: ["drop", "lock", "error", "route_leak", "panic_off"],
  scope: ["scope_learned"],
};
const KIND_ORDER = Object.keys(KIND_GROUPS);

/** Events matching the kind group, profile ("all" = any) and text search. */
export function filterEvents(all: RpcEvent[], kind: string, profile: string, search: string): RpcEvent[] {
  const kinds = KIND_GROUPS[kind], q = search.trim().toLowerCase();
  return all.filter((e) => (!kinds || kinds.includes(e.kind)) && (profile === "all" || e.profile === profile) && (!q || line(e).toLowerCase().includes(q)));
}

/** Writes events as JSONL to $XDG_DATA_HOME/vpn-tui/logs-<stamp>.jsonl (dir 0700, file 0600, never overwrites); returns the path. */
export function exportEvents(events: RpcEvent[], now = new Date()): string {
  const xdg = process.env.XDG_DATA_HOME; // relative values are ignored (XDG spec)
  const dir = join(xdg && isAbsolute(xdg) ? xdg : join(homedir(), ".local", "share"), "vpn-tui");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  const path = join(dir, `logs-${stamp}.jsonl`);
  writeFileSync(path, events.map((e) => `${JSON.stringify(e)}\n`).join(""), { flag: "wx", mode: 0o600 });
  return path;
}

function Logs() {
  const { state, bindings } = useTui();
  let box: ScrollBoxRenderable | undefined;
  const [kind, setKind] = createSignal("all");
  const [profile, setProfile] = createSignal("all");
  const [search, setSearch] = createSignal("");
  const [searching, setSearching] = createSignal(false);
  const events = createMemo(() => filterEvents(state().events, kind(), profile(), search()));
  const profileIds = createMemo(() => ["all", ...new Set(state().events.flatMap((e) => (e.profile ? [e.profile] : [])))]);
  const exportLogs = () => {
    try { void notify(`Exported ${events().length} events to ${exportEvents(events())}`, { kind: "success" }); }
    catch (err) { void notify(`Export failed: ${(err as Error).message}`, { kind: "error" }); }
  };
  bindCommands(bindings.logs, {
    "logs.nav": (k) => box?.scrollBy(dir(k)),
    "logs.page": (k) => box?.scrollBy(dir(k), "viewport"),
    "logs.filterKind": () => setKind(KIND_ORDER[(KIND_ORDER.indexOf(kind()) + 1) % KIND_ORDER.length]!),
    "logs.filterProfile": () => { const l = profileIds(); setProfile(l[(l.indexOf(profile()) + 1) % l.length]!); },
    "logs.search": () => setSearching(true),
    "logs.top": () => box?.scrollTo(0),
    "logs.bottom": () => box?.scrollTo(box.scrollHeight),
    "logs.export": exportLogs,
    "logs.back": () => setCurrentView("profiles"),
  }, usePane().target);
  const active = () => [kind() !== "all" && `type:${kind()}`, profile() !== "all" && `profile:${profile()}`, search() && `/${search()}`].filter(Boolean).join(" ");
  return (
    <>
      <Header title={`Logs (7 days)${active() ? ` [${active()}]` : ""}`} />
      <scrollbox ref={(e: ScrollBoxRenderable) => (box = e)} flexGrow={1} scrollY scrollX={false} focusable={false} stickyScroll stickyStart="bottom">
        <For each={events()} fallback={<text fg={theme.muted}>No events.</text>}>
          {(e) => <text flexShrink={0} fg={eventColor(e.kind)} attributes={BOLD_KINDS.has(e.kind) ? TextAttributes.BOLD : 0} wrapMode="none">{line(e)}</text>}
        </For>
      </scrollbox>
      <FilterPrompt open={searching()} title="Search logs" value={search()} onInput={setSearch} onClose={() => setSearching(false)} onClear={() => { setSearch(""); setSearching(false); }} />
    </>
  );
}

const wrap = (C: () => unknown) => () => <ViewPane>{C() as never}</ViewPane>;

export function registerTuiViews(): void {
  registerView("profiles", wrap(() => <Profiles />));
  registerView("detail", wrap(() => <Detail />));
  registerView("logs", wrap(() => <Logs />));
  registerView("conn", wrap(() => <ConnView />));
  registerView("import", wrap(() => <ImportView />));
  registerView("edit", wrap(() => <EditView />));
}
