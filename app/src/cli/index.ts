import { parseArgs } from "node:util";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { constants as osConstants } from "node:os";
import { call, RpcError, subscribe, TransportError, type SubscribeOpts, type RpcEvent } from "../rpc/client";
import { detectType, extractSecrets, slugify } from "../import";
import { deleteSecrets, loadSecrets, storeSecrets } from "../keyring";
import { writeLhost } from "../lhost";
import { notifyCmd } from "../notify";
import { version } from "../version";
import { evidenceCmd } from "./evidence";
import { cidrTokens, fmtCidr, parseCidr, scopeWarning, type Cidr } from "../lib/cidr";

const USAGE = `Usage: vpn-tui status [--json | --format TEMPLATE | --waybar] [--watch]
        vpn-tui env   (export LHOST/LHOST6/VPN_IFACE/VPN_PROFILE for eval)
        vpn-tui import <file> [--name NAME] [--id ID]
        vpn-tui list [--json]
        vpn-tui up <id> [--otp CODE]
        vpn-tui down
        vpn-tui lhost [-6]
        vpn-tui logs [--since 24h|7d|30m|DATE_RFC3339] [--json]
        vpn-tui verify [--json]
        vpn-tui report [--since 24h|7d|RFC3339] [--profile ID] [--md|--csv|--json]
        vpn-tui evidence list [profile] [--json] [--dir DIR]
        vpn-tui evidence verify <profile>/<session>|<path> [--journal FILE] [--dir DIR]
        vpn-tui evidence verify-archive <file.tar>
        vpn-tui evidence export <profile> [--since D] -o FILE.tar [--dir DIR]
        vpn-tui panic-off [--yes]
        vpn-tui exec [--root] [--] <cmd> [args...]   (run a command in a namespace whose only way out is the tunnel)
        vpn-tui scope add|rm|set <id> <cidr...> [-f FILE|-]
        vpn-tui forbid add|rm|set <id> <cidr...> [-f FILE|-]
        vpn-tui hosts add <id> <name> <ip> | hosts rm <id> <name> | hosts list <id>
        vpn-tui edit <id> [--name N] [--tag T]... [--color base0X] [--ks on|off] [--internet on|off]
                    [--ipv6 block|allow] [--require-scope on|off] [--nat on|off]
                    [--not-before RFC3339|""] [--not-after RFC3339|""] [--record-egress on|off]
                    [--dns IP]... [--dns-domain D]... [--dns-force on|off]
        vpn-tui rm <id> [--yes]
        vpn-tui notify   (subscribes to events, sends notify-send notifications, updates LHOST)
        vpn-tui --version
        vpn-tui --help`;

type Status = {
  state: "disarmed" | "armed" | "reconnecting" | "locked";
  profile: string | null;
  killswitch: boolean;
  lhost: string | null;
  lhost6?: string | null;
  route_leaks?: string[];
  interface?: string | null;
  reconnect: { attempt: number; max: number };
};

export function formatStatus(s: Status): string {
  switch (s.state) {
    case "armed":
      return `● CONNECTED ${s.profile ?? "?"}  LHOST ${s.lhost ?? "-"}  KILLSWITCH ${s.killswitch ? "ON" : "OFF"}`;
    case "locked":
      return "■ LOCKED";
    case "reconnecting":
      return `◐ RECONNECTING ${s.reconnect.attempt}/${s.reconnect.max}`;
    default:
      return "○ DISCONNECTED";
  }
}

/** {state} {profile} {lhost} {lhost6} {iface} {killswitch} {leaks}; absent values -> "". */
export function formatTemplate(t: string, s: Status): string {
  const v: Record<string, string> = {
    state: s.state, profile: s.profile ?? "", lhost: s.lhost ?? "", lhost6: s.lhost6 ?? "", iface: s.interface ?? "",
    killswitch: s.killswitch ? "on" : "off", leaks: (s.route_leaks ?? []).join(","),
  };
  return t.replace(/\{(\w+)\}/g, (m, k: string) => (k in v ? v[k]! : m));
}

function formatWaybar(s: Status): string {
  const leaks = s.route_leaks ?? [];
  const tip = [`state: ${s.state}`, `profile: ${s.profile ?? "-"}`, `lhost: ${s.lhost ?? "-"}`, `lhost6: ${s.lhost6 ?? "-"}`, `iface: ${s.interface ?? "-"}`, `killswitch: ${s.killswitch ? "on" : "off"}`];
  if (leaks.length) tip.push(`route leaks: ${leaks.join(", ")}`);
  return JSON.stringify({ text: formatStatus(s), class: leaks.length ? "leak" : s.state, tooltip: tip.join("\n") });
}

export const shq = (v: string) => `'${v.replace(/'/g, `'\\''`)}'`;

const EXIT = { armed: 0, disarmed: 1, locked: 2, reconnecting: 2 } as const;

export type IO = {
  out: (s: string) => void;
  err: (s: string) => void;
  ask?: (q: string) => Promise<string>;
  isTTY?: boolean;
  stdin?: () => Promise<string>;
  subscribe?: (onEvent: (e: RpcEvent) => void, opts: SubscribeOpts) => { close(): void }; // status --watch
  signal?: AbortSignal; // status --watch: abort = clean exit
  spawn?: (argv: string[]) => Promise<number>; // exec: runs argv with inherited stdio, resolves to the exit code
  which?: (bin: string) => string | null; // exec: PATH lookup
  ids?: { uid: number; gid: number }; // exec: the user the command runs as
};

const UNIT_MS = { m: 60_000, h: 3_600_000, d: 86_400_000 } as const;

/** Duration (30m, 24h, 7d) or RFC 3339 date -> RFC 3339; null if invalid. */
export function parseSince(v: string, now = Date.now()): string | null {
  const m = /^(\d+)([mhd])$/.exec(v);
  if (m) return new Date(now - Number(m[1]) * UNIT_MS[m[2] as keyof typeof UNIT_MS]).toISOString();
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/i.test(v)) return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

export type Ev = { time: string; profile: string | null; state: string; kind: string; detail: string };

const pad = (n: number) => String(n).padStart(2, "0");
function formatEvent(e: Ev): string {
  const d = new Date(e.time);
  const t = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return `${t}  ${e.profile ?? "-"}  ${e.state}  ${e.kind}  ${e.detail}`.trimEnd();
}

async function logsCmd(since: string, json: boolean, io: IO, socket?: string): Promise<number> {
  const iso = parseSince(since);
  if (!iso) {
    io.err(`Invalid duration: ${since} (expected: 30m, 24h, 7d or an RFC 3339 date)`);
    return 1;
  }
  try {
    const { events } = (await call("logs", { since: iso }, { socket })) as unknown as { events: Ev[] };
    io.out(events.length === 0 ? (json ? "" : "No events") : events.map((e) => (json ? JSON.stringify(e) : formatEvent(e))).join("\n"));
    return 0;
  } catch (e) {
    return rpcFailure(e, io);
  }
}

// ---- verify / report (engagement evidence) ----

type Diag = { state: Status["state"]; interface: string | null; rules: string | null; routes: string[]; route_leaks: string[]; dns: { backend: string | null; servers: string[]; domains: string[] } };

async function verifyCmd(json: boolean, io: IO, socket?: string): Promise<number> {
  try {
    const d = (await call("diagnostics", undefined, { socket })) as unknown as Diag;
    if (json) io.out(JSON.stringify(d));
    else {
      const l = (a: string[]) => a.join(", ") || "-";
      io.out([
        `state     : ${d.state}`,
        `interface : ${d.interface ?? "-"}`,
        `dns       : ${d.dns.backend ?? "-"} servers=${l(d.dns.servers)} domains=${l(d.dns.domains)}`,
        `routes    : ${l(d.routes)}`,
        `leaks     : ${l(d.route_leaks)}`,
        `nft rules :${d.rules ? "\n" + d.rules.trimEnd() : " -"}`,
      ].join("\n"));
    }
    if (d.state === "disarmed") return 1;
    if (d.state !== "armed") return 2;
    return d.route_leaks.length ? 4 : 0;
  } catch (e) {
    return rpcFailure(e, io);
  }
}

type Session = {
  profile: string; start: string; end: string | null; end_reason: string; duration_s: number | null;
  lhost: string; lhost6: string; endpoints: string; scope_sha256: string; egress_ip: string;
  drops: number; reconnects: number; route_leaks: number;
};

/** key=value tokens of an up detail; absent or "-" -> "" (old events have none). */
const kv = (d: string, k: string) => {
  const v = new RegExp(`(?:^|\\s)${k}=(\\S*)`).exec(d)?.[1] ?? "";
  return v === "-" ? "" : v;
};

/** Events (oldest first) -> sessions. Single tunnel: at most one open session at a time. */
export function buildSessions(events: Ev[]): Session[] {
  const out: Session[] = [];
  let cur: Session | undefined, lastDrop: string | undefined;
  const close = (t: string, reason: string) => {
    if (!cur) return;
    cur.end = t;
    cur.end_reason = reason;
    cur.duration_s = Math.max(0, Math.round((Date.parse(t) - Date.parse(cur.start)) / 1000));
    cur = undefined;
  };
  const fill = (s: Session, d: string) => {
    s.lhost = kv(d, "lhost"); s.lhost6 = kv(d, "lhost6"); s.endpoints = kv(d, "endpoints"); s.scope_sha256 = kv(d, "scope_sha256");
  };
  for (const e of events) {
    if (e.kind === "up") {
      if (cur && cur.profile === e.profile && /\breconnected\b/.test(e.detail)) {
        cur.reconnects++;
        fill(cur, e.detail);
        lastDrop = undefined;
        continue;
      }
      if (cur) close(lastDrop ?? e.time, lastDrop ? "drop" : "superseded");
      lastDrop = undefined;
      cur = { profile: e.profile ?? "-", start: e.time, end: null, end_reason: "ongoing", duration_s: null, lhost: "", lhost6: "", endpoints: "", scope_sha256: "", egress_ip: "", drops: 0, reconnects: 0, route_leaks: 0 };
      fill(cur, e.detail);
      out.push(cur);
    } else if (!cur) continue;
    else if (e.kind === "drop") { cur.drops++; lastDrop = e.time; }
    else if (e.kind === "egress") cur.egress_ip = e.detail;
    else if (e.kind === "route_leak") { if (e.detail !== "cleared") cur.route_leaks++; }
    else if (e.kind === "down" || e.kind === "panic_off" || e.kind === "lock") close(e.time, e.kind);
  }
  // shortcut: a trailing drop with no follow-up stays "ongoing" (reconnecting or daemon stopped), no heuristic
  return out;
}

const fmtDur = (s: number) => `${Math.floor(s / 3600)}h${pad(Math.floor(s / 60) % 60)}m${pad(s % 60)}s`;
const localTime = (t: string) => { const d = new Date(t); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`; };
// text cells starting with = + - @ TAB CR get a leading ' (spreadsheet formula injection); numbers are left alone
const csvCell = (v: string | number) => {
  const t = typeof v === "string" && /^[=+\-@\t\r]/.test(v) ? `'${v}` : String(v);
  return /[",\r\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
};
const mdCell = (v: string | number) => String(v).replace(/\|/g, "\\|").replace(/\n/g, " ") || "-";

async function reportCmd(since: string, profile: string | undefined, fmt: "md" | "csv" | "json", io: IO, socket?: string): Promise<number> {
  const iso = parseSince(since);
  if (!iso) {
    io.err(`Invalid duration: ${since} (expected: 30m, 24h, 7d or an RFC 3339 date)`);
    return 1;
  }
  try {
    const { events } = (await call("logs", { since: iso }, { socket })) as unknown as { events: Ev[] };
    const trunc = events.length >= 1000;
    if (trunc) io.err("warning: 1000 events read (daemon limit), the report may be truncated: use a more recent --since");
    const ss = buildSessions(events).filter((s) => profile === undefined || s.profile === profile);
    const iso8 = (t: string | null) => (t ? new Date(t).toISOString() : "");
    const cols = ["profile", "start", "end", "duration_s", "end_reason", "lhost", "lhost6", "endpoints", "scope_sha256", "egress_ip", "drops", "reconnects", "route_leaks"] as const;
    if (fmt === "json") io.out(JSON.stringify(ss.map((s) => ({ ...s, start: iso8(s.start), end: s.end ? iso8(s.end) : null }))));
    else if (fmt === "csv") io.out([cols.join(","), ...ss.map((s) => cols.map((c) => csvCell(c === "start" || c === "end" ? iso8(s[c]) : (s[c] ?? ""))).join(","))].join("\r\n"));
    else {
      const h = ["Profile", "Start", "End", "Duration", "LHOST", "LHOST6", "Endpoints", "scope_sha256", "Egress IP", "Drops", "Reconnects", "Route leaks"];
      io.out([
        `| ${h.join(" | ")} |`, `|${h.map(() => " --- |").join("")}`,
        ...ss.map((s) => `| ${[s.profile, localTime(s.start), s.end ? `${localTime(s.end)} (${s.end_reason})` : "ongoing", s.duration_s === null ? "-" : fmtDur(s.duration_s), s.lhost, s.lhost6, s.endpoints, s.scope_sha256, s.egress_ip, s.drops, s.reconnects, s.route_leaks].map(mdCell).join(" | ")} |`),
        ...(trunc ? ["", "> WARNING: 1000 events read (daemon limit): the oldest sessions of the window may be missing — narrow --since"] : []),
      ].join("\n"));
    }
    return 0;
  } catch (e) {
    return rpcFailure(e, io);
  }
}

async function defaultAsk(q: string): Promise<string> {
  const { createInterface } = await import("node:readline/promises");
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    return await rl.question(q);
  } finally {
    rl.close();
  }
}

/** Prompt without echo (TTY): readline output is muted while the answer is typed. */
async function askSecret(q: string): Promise<string> {
  const { createInterface } = await import("node:readline/promises");
  let muted = false;
  const out = { write: (c: string) => (muted ? true : process.stdout.write(c)), on() { return out; }, once() { return out; }, emit() { return false; } };
  const rl = createInterface({ input: process.stdin, output: out as any, terminal: true });
  try {
    const a = rl.question(q);
    muted = true;
    return await a;
  } finally {
    muted = false;
    rl.close();
    process.stdout.write("\n");
  }
}

async function panicOffCmd(yes: boolean, io: IO, socket?: string): Promise<number> {
  if (!yes) {
    if (!(io.isTTY ?? process.stdin.isTTY)) {
      io.err("panic-off: cannot confirm, use --yes when non-interactive");
      return 1;
    }
    const a = await (io.ask ?? defaultAsk)("Remove the kill switch and drop the tunnel? Type \"yes\": ");
    if (a !== "yes") {
      io.err("Cancelled");
      return 1;
    }
  }
  try {
    await call("panic_off", undefined, { socket });
    return statusAfter("Kill switch removed and tunnel dropped.\n", io, socket);
  } catch (e) {
    const code = rpcFailure(e, io);
    io.err("last resort (root): vpn-tuid --panic-off, or nft delete table inet vpn_tui");
    return code;
  }
}

const EXEC_BINS = ["sudo", "ip", "setpriv"] as const;

async function defaultSpawn(argv: string[]): Promise<number> {
  const p = Bun.spawn(argv, { stdio: ["inherit", "inherit", "inherit"] });
  const code = await p.exited;
  const sig = p.signalCode;
  return sig ? 128 + (typeof sig === "number" ? sig : osConstants.signals[sig]) : code;
}

/** `exec [--root] [--] cmd args...`: argv is not parsed further, the command owns its own options. */
async function execCmd(args: string[], io: IO, socket?: string): Promise<number> {
  let root = false;
  while (args[0] === "--root") {
    root = true;
    args = args.slice(1);
  }
  if (args[0] === "--") args = args.slice(1);
  if (args.length === 0) {
    io.err(`exec: a command is required\n${USAGE}`);
    return 1;
  }
  const which = io.which ?? ((b: string) => Bun.which(b));
  const missing = EXEC_BINS.filter((b) => !which(b) && !(root && b === "setpriv"));
  if (missing.length) {
    io.err(`exec: ${missing.join(", ")} not found in PATH (needs sudo, ip from iproute2 and setpriv from util-linux)`);
    return 1;
  }
  let r: { netns: string; dns: string[] };
  try {
    r = (await call("exec_prepare", undefined, { socket })) as unknown as { netns: string; dns: string[] };
  } catch (e) {
    if (e instanceof RpcError && e.code === -32003) {
      io.err("exec: isolation is not enabled in the daemon (NixOS: services.vpn-tui.exec.enable = true)");
      return 1;
    }
    return rpcFailure(e, io);
  }
  if (r.netns !== "vpntui-exec") {
    io.err(`exec: unexpected namespace ${JSON.stringify(r.netns)} from the daemon, refusing to enter it`);
    return 1;
  }
  if (r.dns.length === 0) io.err("warning: the tunnel gave no DNS server: names will not resolve inside the namespace");
  const { uid, gid } = io.ids ?? { uid: process.getuid!(), gid: process.getgid!() };
  const argv = ["sudo", "ip", "netns", "exec", r.netns, ...(root ? [] : ["setpriv", `--reuid=${uid}`, `--regid=${gid}`, "--init-groups", "--no-new-privs", "--bounding-set=-all", "--"]), ...args];
  try {
    return await (io.spawn ?? defaultSpawn)(argv);
  } catch (e) {
    io.err(`exec: ${(e as Error).message}`);
    return 1;
  }
}

export function rpcFailure(e: unknown, io: IO): number {
  if (e instanceof RpcError) {
    io.err(e.code === -32001 ? `Access denied by the daemon: ${e.message}` : `Daemon error (${e.code}): ${e.message}`);
  } else if (e instanceof TransportError) {
    io.err(`Error: ${e.message}`);
  } else throw e;
  return 3;
}

type Profile = { id: string; name: string; type: string; tags: string[]; scope: { cidrs: string[] }; has_secrets: boolean };

function formatList(ps: Profile[]): string {
  if (ps.length === 0) return "No profiles";
  const rows = [
    ["ID", "NAME", "TYPE", "TAGS", "SCOPE", "SECRETS"],
    ...ps.map((p) => [p.id, p.name, p.type, p.tags.join(",") || "-", p.scope.cidrs.join(",") || "-", p.has_secrets ? "yes" : "no"]),
  ];
  const w = rows[0]!.map((_, c) => Math.max(...rows.map((r) => [...r[c]!].length)));
  return rows.map((r) => r.map((x, c) => x + " ".repeat(w[c]! - [...x].length)).join("  ").trimEnd()).join("\n");
}

async function importCmd(file: string, name: string | undefined, idOpt: string | undefined, io: IO, socket?: string) {
  let type, id, content, secrets, pname: string;
  try {
    const raw = readFileSync(file, "utf8");
    type = detectType(raw, file);
    ({ content, secrets } = extractSecrets(type, raw));
    pname = name ?? basename(file).replace(/\.[^.]*$/, "");
    id = idOpt ?? slugify(pname);
  } catch (e) {
    io.err(`Import failed: ${(e as Error).message}`);
    return 1;
  }
  const endpoint = type === "openvpn" ? /^\s*remote\s+(\S+(?:\s+\d+)?)/m.exec(content)?.[1] : /^\s*Endpoint\s*=\s*(\S+)/im.exec(content)?.[1];
  try {
    await call("profile_import", { type, name: pname, id, content }, { socket });
  } catch (e) {
    if (e instanceof RpcError && (e.code === -32006 || e.code === -32602)) {
      io.err(e.message);
      return 1;
    }
    return rpcFailure(e, io);
  }
  if (secrets) {
    try {
      await storeSecrets(id, secrets);
    } catch (e) {
      let extra = "";
      try {
        await call("profile_delete", { id }, { socket });
      } catch {
        extra = ` ; WARNING: profile "${id}" could not be removed from the daemon (delete it manually)`;
      }
      io.err(`Failed to store secrets in the keyring: ${(e as Error).message}${extra || " (import cancelled)"}`);
      return 1;
    }
  }
  io.out(
    [
      `Profile imported: ${pname}`,
      `  type    : ${type}`,
      `  id      : ${id}`,
      ...(endpoint ? [`  server  : ${endpoint}`] : []),
      `  secrets : ${secrets ? "moved to the keyring" : "none"}`,
    ].join("\n"),
  );
  return 0;
}

async function getStatus(io: IO, socket?: string): Promise<Status> {
  const s = (await call("status", undefined, { socket })) as unknown as Status;
  writeLhost(s.lhost, io.err);
  return s;
}

/** Prints the status after an action that already succeeded: a failing status call is a warning, not a failure. */
async function statusAfter(done: string, io: IO, socket?: string): Promise<number> {
  try {
    io.out(done + formatStatus(await getStatus(io, socket)));
  } catch (e) {
    if (done) io.out(done.trimEnd());
    io.err(`warning: cannot read the status after the action: ${(e as Error).message}`);
  }
  return 0;
}

async function upCmd(id: string, otp: string | undefined, io: IO, socket?: string): Promise<number> {
  try {
    const { profiles } = (await call("list", undefined, { socket })) as unknown as { profiles: Profile[] };
    const p = profiles.find((x) => x.id === id);
    if (!p) {
      io.err(`Unknown profile: ${id}`);
      return 1;
    }
    if (otp !== undefined && !/^[A-Za-z0-9]{1,32}$/.test(otp)) {
      io.err("up: --otp: expected 1 to 32 letters or digits");
      return 1;
    }
    let params: { id: string; secrets?: unknown } = { id };
    let base: Record<string, unknown> | undefined;
    if (p.has_secrets) {
      let secrets;
      try {
        secrets = await loadSecrets(id);
      } catch (e) {
        io.err(`Cannot read the keyring for ${id}: ${(e as Error).message}`);
        return 1;
      }
      if (!secrets) {
        io.err(`secrets not found in the keyring for ${id}: re-import the profile`);
        return 1;
      }
      base = secrets as Record<string, unknown>;
      params = { id, secrets: otp ? { ...base, otp } : base };
    } else if (otp) {
      io.err(`up: --otp needs stored credentials, ${id} has none`);
      return 1;
    }
    for (let retried = otp !== undefined || !base; ; retried = true) {
      try {
        await call("up", params, { socket, timeoutMs: 90_000 });
        break;
      } catch (e) {
        if (!(e instanceof RpcError)) throw e;
        if (!retried && /OTP required|authentication required/i.test(e.message) && (io.isTTY ?? process.stdin.isTTY)) {
          const code = ((await (io.ask ?? askSecret)("OTP: ")) ?? "").trim();
          if (/^[A-Za-z0-9]{1,32}$/.test(code)) {
            params = { id, secrets: { ...base, otp: code } };
            continue;
          }
          io.err("up: invalid OTP");
          return 1;
        }
        io.err(`Daemon error (${e.code}): ${e.message}`);
        return 1;
      }
    }
    return statusAfter("", io, socket);
  } catch (e) {
    return rpcFailure(e, io);
  }
}

// ---- profile management: scope / forbid / hosts / edit / rm ----

async function readStdin(): Promise<string> {
  return new Response(Bun.stdin.stream()).text();
}

type FullProfile = Profile & {
  scope: { cidrs: string[]; forbidden?: string[] };
  hosts?: Record<string, string>;
};

/** Runs fn after mapping daemon errors: validation / unknown -> 1, the rest -> 3. */
async function guarded(io: IO, fn: () => Promise<number>): Promise<number> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof RpcError && (e.code === -32602 || e.code === -32006 || e.code === -32005)) {
      io.err(e.message);
      return 1;
    }
    return rpcFailure(e, io);
  }
}

async function findProfile(id: string, io: IO, socket?: string): Promise<{ p?: FullProfile }> {
  const { profiles } = (await call("list", undefined, { socket })) as unknown as { profiles: FullProfile[] };
  const p = profiles.find((x) => x.id === id);
  if (!p) io.err(`Unknown profile: ${id}`);
  return { p };
}

async function listCmd(cmd: "scope" | "forbid", rest: string[], file: string | undefined, io: IO, socket?: string): Promise<number> {
  const [op, id, ...args] = rest;
  if (!["add", "rm", "set"].includes(op ?? "") || !id) {
    io.err(`${cmd}: expected add|rm|set <id> <cidr...> [-f FILE|-]\n${USAGE}`);
    return 1;
  }
  let raw = args.flatMap((a) => cidrTokens(a));
  if (file !== undefined) {
    try {
      raw = raw.concat(cidrTokens(file === "-" ? await (io.stdin ?? readStdin)() : readFileSync(file, "utf8")));
    } catch (e) {
      io.err(`${cmd}: cannot read ${file}: ${(e as Error).message}`);
      return 1;
    }
  }
  if (raw.length === 0) {
    io.err(`${cmd} ${op}: at least one CIDR is required`);
    return 1;
  }
  const input: string[] = [];
  for (const t of raw) {
    const c = parseCidr(t);
    if (!c) {
      io.err(`${cmd}: invalid CIDR: ${t}`);
      return 1;
    }
    const n = fmtCidr(c);
    if (n !== t) io.err(`normalised ${t} -> ${n}`);
    if (op !== "rm") {
      const w = scopeWarning(c, n);
      if (w) io.err(`warning: ${w}`);
    }
    if (!input.includes(n)) input.push(n);
  }
  return guarded(io, async () => {
    const { p } = await findProfile(id, io, socket);
    if (!p) return 1;
    const cur = (cmd === "scope" ? p.scope.cidrs : p.scope.forbidden) ?? [];
    const next = op === "set" ? input : op === "add" ? [...cur, ...input.filter((x) => !cur.includes(x))] : cur.filter((x) => !input.includes(x));
    await call("profile_update", { id, scope: { [cmd === "scope" ? "cidrs" : "forbidden"]: next } }, { socket });
    io.out(`${cmd === "scope" ? "scope" : "forbidden"} of ${id}: ${next.join(",") || "-"}`);
    return 0;
  });
}

async function hostsCmd(rest: string[], io: IO, socket?: string): Promise<number> {
  const [op, id, name, ip, ...extra] = rest;
  const need = op === "add" ? 4 : op === "rm" ? 3 : 2;
  if (!["add", "rm", "list"].includes(op ?? "") || rest.length !== need || extra.length) {
    io.err(`hosts: expected add <id> <name> <ip> | rm <id> <name> | list <id>\n${USAGE}`);
    return 1;
  }
  return guarded(io, async () => {
    const { p } = await findProfile(id!, io, socket);
    if (!p) return 1;
    const hosts = { ...(p.hosts ?? {}) };
    if (op === "list") {
      io.out(Object.entries(hosts).map(([n, a]) => `${n}  ${a}`).join("\n") || "No hosts");
      return 0;
    }
    if (op === "add") hosts[name!.toLowerCase()] = ip!;
    else if (hosts[name!.toLowerCase()] === undefined) {
      io.err(`hosts: ${name} is not defined for ${id}`);
      return 1;
    } else delete hosts[name!.toLowerCase()];
    await call("profile_update", { id, hosts }, { socket });
    io.out(op === "add" ? `${name} -> ${ip}` : `${name} removed`);
    return 0;
  });
}

const onOff = (v: string | undefined, flag: string): boolean | undefined | Error =>
  v === undefined ? undefined : v === "on" ? true : v === "off" ? false : new Error(`--${flag}: expected on|off`);
const RFC3339 = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/i;

async function editCmd(rest: string[], v: Record<string, any>, io: IO, socket?: string): Promise<number> {
  if (rest.length !== 1) {
    io.err(`edit: exactly one profile id is required\n${USAGE}`);
    return 1;
  }
  const id = rest[0]!;
  const bad = (m: string) => (io.err(`edit: ${m}`), 1);
  const bools: Record<string, boolean | undefined> = {};
  for (const f of ["ks", "internet", "require-scope", "nat", "record-egress", "dns-force"]) {
    const b = onOff(v[f], f);
    if (b instanceof Error) return bad(b.message);
    bools[f] = b;
  }
  if (v.ipv6 !== undefined && v.ipv6 !== "block" && v.ipv6 !== "allow") return bad("--ipv6: expected block|allow");
  if (v.color !== undefined && !/^base0[0-9A-F]$/.test(v.color)) return bad("--color: expected base00..base0F");
  for (const f of ["not-before", "not-after"]) if (v[f] !== undefined && v[f] !== "" && !RFC3339.test(v[f])) return bad(`--${f}: expected RFC 3339 or ""`);
  const obj = (o: Record<string, unknown>) => {
    const e = Object.entries(o).filter(([, x]) => x !== undefined);
    return e.length ? Object.fromEntries(e) : undefined;
  };
  const params: Record<string, unknown> = {
    id,
    name: v.name,
    tags: v.tag,
    color: v.color,
    killswitch: obj({
      enabled: bools.ks, allow_internet: bools.internet, require_scope: bools["require-scope"], nat: bools.nat,
      block_ipv6: v.ipv6 === undefined ? undefined : v.ipv6 === "block",
    }),
    dns: obj({ servers: v.dns, domains: v["dns-domain"], force: bools["dns-force"] }),
    engagement: obj({ not_before: v["not-before"], not_after: v["not-after"], record_egress: bools["record-egress"] }),
  };
  for (const k of Object.keys(params)) if (params[k] === undefined) delete params[k];
  if (Object.keys(params).length === 1) return bad("nothing to change, see --help");
  return guarded(io, async () => {
    await call("profile_update", params, { socket });
    io.out(`Profile ${id} updated`);
    return 0;
  });
}

async function rmCmd(rest: string[], yes: boolean, io: IO, socket?: string): Promise<number> {
  if (rest.length !== 1) {
    io.err(`rm: exactly one profile id is required\n${USAGE}`);
    return 1;
  }
  const id = rest[0]!;
  return guarded(io, async () => {
    const { p } = await findProfile(id, io, socket);
    if (!p) return 1;
    const st = (await call("status", undefined, { socket })) as unknown as Status;
    if (st.state !== "disarmed" && st.profile === id) {
      io.err(`rm: profile ${id} is active, run "vpn-tui down" first`);
      return 1;
    }
    if (!yes) {
      if (!(io.isTTY ?? process.stdin.isTTY)) {
        io.err("rm: cannot confirm, use --yes when non-interactive");
        return 1;
      }
      if ((await (io.ask ?? defaultAsk)(`Delete profile "${id}" and its keyring secrets? Type "yes": `)) !== "yes") {
        io.err("Cancelled");
        return 1;
      }
    }
    await call("profile_delete", { id }, { socket });
    try {
      await deleteSecrets(id);
    } catch (e) {
      io.err(`warning: profile deleted, but the keyring could not be cleaned: ${(e as Error).message}`);
    }
    io.out(`Profile ${id} deleted`);
    return 0;
  });
}

export async function main(argv: string[], io: IO, socket?: string): Promise<number> {
  if (argv[0] === "exec") return execCmd(argv.slice(1), io, socket);
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        json: { type: "boolean" },
        format: { type: "string" },
        waybar: { type: "boolean" },
        watch: { type: "boolean" },
        otp: { type: "string" },
        ipv6lhost: { type: "boolean", short: "6" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
        name: { type: "string" },
        id: { type: "string" },
        since: { type: "string" },
        profile: { type: "string" },
        md: { type: "boolean" },
        csv: { type: "boolean" },
        yes: { type: "boolean" },
        dir: { type: "string" },
        journal: { type: "string" },
        output: { type: "string", short: "o" },
        file: { type: "string", short: "f" },
        tag: { type: "string", multiple: true },
        color: { type: "string" },
        ks: { type: "string" },
        internet: { type: "string" },
        ipv6: { type: "string" },
        "require-scope": { type: "string" },
        nat: { type: "string" },
        "not-before": { type: "string" },
        "not-after": { type: "string" },
        "record-egress": { type: "string" },
        dns: { type: "string", multiple: true },
        "dns-domain": { type: "string", multiple: true },
        "dns-force": { type: "string" },
      },
    });
  } catch (e) {
    io.err(`${(e as Error).message}\n${USAGE}`);
    return 1;
  }
  const { values, positionals } = parsed;
  if (values.help) {
    io.out(USAGE);
    return 0;
  }
  if (values.version) {
    io.out(version);
    return 0;
  }
  if (positionals.length === 0) {
    io.err(`TUI not implemented\n${USAGE}`);
    return 1;
  }
  const [cmd, ...rest] = positionals;
  if (cmd === "import") {
    if (rest.length !== 1) {
      io.err(`import: exactly one file is required\n${USAGE}`);
      return 1;
    }
    return importCmd(rest[0]!, values.name, values.id, io, socket);
  }
  if (cmd === "list" && rest.length === 0) {
    try {
      const r = (await call("list", undefined, { socket })) as unknown as { profiles: Profile[] };
      io.out(values.json ? JSON.stringify(r) : formatList(r.profiles));
      return 0;
    } catch (e) {
      return rpcFailure(e, io);
    }
  }
  if (cmd === "up") {
    if (rest.length !== 1) {
      io.err(`up: exactly one profile id is required\n${USAGE}`);
      return 1;
    }
    return upCmd(rest[0]!, values.otp, io, socket);
  }
  if (cmd === "down" && rest.length === 0) {
    try {
      await call("down", undefined, { socket });
      return statusAfter("", io, socket);
    } catch (e) {
      return rpcFailure(e, io);
    }
  }
  if (cmd === "scope" || cmd === "forbid") return listCmd(cmd, rest, values.file, io, socket);
  if (cmd === "hosts") return hostsCmd(rest, io, socket);
  if (cmd === "edit") return editCmd(rest, values, io, socket);
  if (cmd === "rm") return rmCmd(rest, !!values.yes, io, socket);
  if (cmd === "notify" && rest.length === 0) return notifyCmd(socket);
  if (cmd === "logs" && rest.length === 0) return logsCmd(values.since ?? "24h", !!values.json, io, socket);
  if (cmd === "verify" && rest.length === 0) return verifyCmd(!!values.json, io, socket);
  if (cmd === "report" && rest.length === 0) {
    if (+!!values.md + +!!values.csv + +!!values.json > 1) {
      io.err("report: --md, --csv and --json are mutually exclusive");
      return 1;
    }
    return reportCmd(values.since ?? "24h", values.profile, values.json ? "json" : values.csv ? "csv" : "md", io, socket);
  }
  if (cmd === "evidence") return evidenceCmd(rest, values, io, socket);
  if (cmd === "panic-off" && rest.length === 0) return panicOffCmd(!!values.yes, io, socket);
  if (cmd === "lhost" && rest.length === 0) {
    try {
      const s = await getStatus(io, socket);
      const a = values.ipv6lhost ? s.lhost6 : s.lhost;
      if (!a) return 1;
      io.out(a);
      return 0;
    } catch (e) {
      return rpcFailure(e, io);
    }
  }
  if (cmd === "env" && rest.length === 0) {
    try {
      const s = await getStatus(io, socket);
      if (s.state !== "armed") return 1;
      const l = [["LHOST", s.lhost], ["LHOST6", s.lhost6], ["VPN_IFACE", s.interface], ["VPN_PROFILE", s.profile]] as const;
      io.out(l.filter(([, x]) => x).map(([k, x]) => `export ${k}=${shq(x!)}`).join("\n"));
      return 0;
    } catch (e) {
      return rpcFailure(e, io);
    }
  }
  if (cmd !== "status" || rest.length > 0) {
    io.err(`Unknown command: ${positionals.join(" ")}\n${USAGE}`);
    return 1;
  }
  const render = (s: Status) =>
    values.waybar ? formatWaybar(s) : values.format !== undefined ? formatTemplate(values.format, s) : values.json ? JSON.stringify(s) : formatStatus(s);
  if (values.watch) return watchStatus(render, io, socket);
  try {
    const s = await getStatus(io, socket);
    io.out(render(s));
    return values.waybar ? 0 : EXIT[s.state];
  } catch (e) {
    return rpcFailure(e, io);
  }
}

/** Re-renders the status at start and on every event, until abort (SIGINT/SIGTERM) -> 0; subscription lost -> 3. */
async function watchStatus(render: (s: Status) => string, io: IO, socket?: string): Promise<number> {
  const ac = new AbortController();
  const stop = () => ac.abort();
  if (!io.signal) for (const sig of ["SIGINT", "SIGTERM"] as const) process.once(sig, stop);
  const signal = io.signal ?? ac.signal;
  try {
    return await new Promise<number>((resolve) => {
      let h: { close(): void } | undefined, done = false, busy = false, again = false;
      const finish = (c: number) => {
        if (done) return;
        done = true;
        h?.close();
        resolve(c);
      };
      const refresh = async () => {
        if (busy) return void (again = true);
        busy = true;
        try {
          do {
            again = false;
            io.out(render(await getStatus(io, socket)));
          } while (again && !done);
        } catch (e) {
          try {
            finish(rpcFailure(e, io));
          } catch {
            finish(3);
          }
        }
        busy = false;
      };
      if (signal.aborted) return finish(0);
      signal.addEventListener("abort", () => finish(0), { once: true });
      h = (io.subscribe ?? subscribe)(() => void refresh(), {
        socket,
        onOpen: () => void refresh(),
        onError: (e) => io.err(`Error: ${e.message}`),
        onClose: () => finish(3),
      });
      if (done) h.close();
    });
  } finally {
    process.removeListener("SIGINT", stop);
    process.removeListener("SIGTERM", stop);
  }
}
