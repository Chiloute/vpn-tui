export type Status = {
  state: "disarmed" | "armed" | "reconnecting" | "locked";
  profile: string | null;
  killswitch: boolean;
  lhost: string | null;
  lhost6?: string | null; // optional in TS only so fixtures outside T11 scope still typecheck; the daemon always sends it
  route_leaks?: string[];
  engagement?: { not_before: string; not_after: string } | null;
  scope: string[];
  since: string | null;
  reconnect: { attempt: number; max: number };
  interface: string | null;
  rx_bytes: number;
  tx_bytes: number;
  evidence?: { recording: boolean; dir: string | null; last_error: string | null }; // optional in TS only (fixtures); the daemon always sends it
};
export type Profile = {
  id: string;
  name: string;
  type: string;
  tags: string[];
  color: string;
  scope: { cidrs: string[]; exclude: string[]; learned: string[]; forbidden?: string[] };
  killswitch: { enabled: boolean; allow_internet: boolean; block_ipv6: boolean; require_scope?: boolean; nat?: boolean };
  dns: { servers: string[]; force: boolean; domains?: string[] };
  engagement?: { not_before: string; not_after: string; record_egress: boolean };
  evidence?: { enabled: boolean; full_payload: boolean; recipients: string[]; rotate_minutes: number; rotate_mb: number; max_mb: number; retention_days_pcap: number; retention_days_flows: number };
  hosts?: Record<string, string>;
  remote?: string | null;
  has_secrets: boolean;
};
export type Busy = null | "up" | "down" | "reconnect" | "import" | "panic";
export type Sample = { rx: number; tx: number; at: number };

export type Banner = {
  label: string;
  tone: "ok" | "warn" | "danger" | "neutral";
  killswitch: boolean;
  lhost: string | null;
  scope: { cidrs: string[]; warning: string | null };
  uptime: string | null; // HH:MM:SS
  rate: { rx: number; tx: number } | null; // bytes/s
  // optional only so fixtures outside the banner scope still typecheck; bannerModel always sets them
  profileColor?: string | null;
  leaks?: string[];
  lhost6?: string | null;
  engagement?: { label: string | null };
  rec?: { on: boolean; error: string | null };
};

/** Mission label from the engagement window; null when none. Days if >=24h left, else hours, else minutes. */
function engagementLabel(e: { not_before: string; not_after: string } | null | undefined, now: number): string | null {
  const a = e ? Date.parse(e.not_before) : NaN;
  const z = e ? Date.parse(e.not_after) : NaN;
  const dur = (ms: number) => (ms >= 3600e3 ? `${Math.floor(ms / 3600e3)}h` : `${Math.max(1, Math.floor(ms / 60e3))}min`);
  if (now < a) return `commence dans ${dur(a - now)}`;
  if (now >= z) return "expiré";
  if (Number.isNaN(z)) return null;
  return z - now >= 86400e3 ? `J-${Math.floor((z - now) / 86400e3)}` : `expire dans ${dur(z - now)}`;
}

const p2 = (n: number) => String(n).padStart(2, "0");

/** Pure. `ctx.prev` = rx/tx sample of the previous status; `ctx.now` in ms. `busy` does not alter the banner. */
export function bannerModel(
  s: Status | null,
  profiles: Profile[],
  _busy: Busy,
  ctx: { prev?: Sample | null; now?: number } = {},
): Banner {
  const now = ctx.now ?? Date.now();
  if (!s) {
    return { label: "○ DISCONNECTED", tone: "neutral", killswitch: false, lhost: null, scope: { cidrs: [], warning: null }, uptime: null, rate: null, profileColor: null, leaks: [], lhost6: null, engagement: { label: null }, rec: { on: false, error: null } };
  }
  let label = "○ DISCONNECTED";
  let tone: Banner["tone"] = "neutral";
  if (s.state === "armed") {
    label = `● CONNECTED ${s.profile ?? "?"}`;
    tone = s.killswitch ? "ok" : "danger";
  } else if (s.state === "reconnecting") {
    label = `◐ RECONNECTING ${s.reconnect.attempt}/${s.reconnect.max}`;
    tone = "warn";
  } else if (s.state === "locked") {
    label = "■ LOCKED";
    tone = "danger";
  }
  const active = s.state === "armed" || s.state === "reconnecting";
  const prof = profiles.find((p) => p.id === s.profile);
  const cidrs = s.scope.length ? s.scope : (prof?.scope.cidrs ?? []);
  const warning = active && s.profile && cidrs.length === 0 ? "no scope" : null;

  let uptime: string | null = null;
  const t = s.since ? Date.parse(s.since) : NaN;
  if (active && !Number.isNaN(t)) {
    const sec = Math.max(0, Math.floor((now - t) / 1000));
    uptime = `${p2(Math.floor(sec / 3600))}:${p2(Math.floor(sec / 60) % 60)}:${p2(sec % 60)}`;
  }
  let rate: Banner["rate"] = null;
  const pv = ctx.prev;
  if (active && pv && now > pv.at && s.rx_bytes >= pv.rx && s.tx_bytes >= pv.tx) {
    const dt = (now - pv.at) / 1000;
    rate = { rx: (s.rx_bytes - pv.rx) / dt, tx: (s.tx_bytes - pv.tx) / dt };
  }
  const profileColor = s.state === "disarmed" ? null : (prof?.color ?? null);
  const engagement = { label: engagementLabel(s.engagement ?? prof?.engagement, now) };
  const on = !!s.evidence?.recording;
  // asked for by the profile but not running: visible after a 5 s start-up grace (unknown `since` = past it)
  const error = s.evidence?.last_error ?? (active && prof?.evidence?.enabled && !on && !(now - t <= 5000) ? "evidence requested but not recording" : null);
  const rec = { on, error };
  return { label, tone, killswitch: s.killswitch, lhost: s.lhost, scope: { cidrs, warning }, uptime, rate, profileColor, leaks: s.route_leaks ?? [], lhost6: s.lhost6 ?? null, engagement, rec };
}
