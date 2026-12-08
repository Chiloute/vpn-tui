import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { call as rpcCall, subscribe as rpcSubscribe, RpcError, type RpcEvent, type SubscribeOpts } from "../rpc/client";
import { detectType, extractSecrets, ID, ID_RULE, slugify, type Secrets } from "../import";
import { deleteSecrets, loadSecrets, storeSecrets } from "../keyring";
import { writeLhost } from "../lhost";
import { bannerModel, type Banner, type Busy, type Profile, type Sample, type Status } from "./banner";
import { buildContent, formSecrets, type ProfileForm } from "./forms";

export * from "./banner";
export * from "./forms";

export type Deps = {
  call: (method: string, params?: unknown, opts?: { socket?: string; timeoutMs?: number }) => Promise<Record<string, unknown>>;
  subscribe: (onEvent: (e: RpcEvent) => void, opts?: SubscribeOpts) => { close(): void };
  loadSecrets: (id: string) => Promise<Secrets | null>;
  storeSecrets: (id: string, s: Secrets) => Promise<void>;
  deleteSecrets: (id: string) => Promise<void>;
  writeLhost: (ip: string | null, warn?: (s: string) => void) => void;
  readFile: (path: string) => string;
  socket?: string;
  retryMs?: number;
  now?: () => number;
};
const defaultDeps: Deps = {
  call: rpcCall, subscribe: rpcSubscribe, loadSecrets, storeSecrets, deleteSecrets, writeLhost,
  readFile: (p) => readFileSync(p, "utf8"),
};

export type Diagnostics = {
  state: Status["state"];
  interface: string | null;
  rules: string | null;
  routes: string[];
  route_leaks: string[];
  dns: { backend: string | null; servers: string[]; domains: string[] };
  handshake_age_s: number | null;
};
const HIST = 60;

export type PendingScope = { profile: string; cidrs: string[]; added: string[]; existing: string[] };
export type State = {
  status: Status | null;
  profiles: Profile[];
  events: RpcEvent[];
  pendingScope: PendingScope | null;
  busy: Busy;
  daemonReachable: boolean;
  lastError: string | null;
};
export type ImportInput = { filename: string; content: string; name?: string; id?: string };
export type ImportPreview = { type: string; id: string; name: string; endpoint?: string; hasSecrets: boolean };

const MAX_EVENTS = 500;
const DAY = 86_400_000;

function parseImport({ filename, content: raw, name, id }: ImportInput) {
  const type = detectType(raw, filename);
  const { content, secrets } = extractSecrets(type, raw);
  const pname = name ?? basename(filename).replace(/\.[^.]*$/, "");
  const pid = id ?? slugify(pname);
  if (!ID.test(pid)) throw new Error(`invalid id "${pid}": ${ID_RULE}`);
  const endpoint = type === "openvpn" ? /^\s*remote\s+(\S+(?:\s+\d+)?)/m.exec(content)?.[1] : /^\s*Endpoint\s*=\s*(\S+)/im.exec(content)?.[1];
  return { type, content, secrets, pname, pid, endpoint };
}

/** Local preview, nothing is sent; never returns a secret. */
export function previewImport(input: ImportInput): { preview: ImportPreview } | { error: string } {
  try {
    const r = parseImport(input);
    return { preview: { type: r.type, id: r.pid, name: r.pname, endpoint: r.endpoint, hasSecrets: !!r.secrets } };
  } catch (e) {
    return { error: (e as Error).message };
  }
}

export function createStore(overrides: Partial<Deps> = {}) {
  const d: Deps = { ...defaultDeps, ...overrides };
  const now = d.now ?? Date.now;
  const sock = d.socket ? { socket: d.socket } : {};
  let state: State = { status: null, profiles: [], events: [], pendingScope: null, busy: null, daemonReachable: false, lastError: null };
  const listeners = new Set<(s: State) => void>();
  const set = (p: Partial<State>) => {
    state = { ...state, ...p };
    for (const l of [...listeners]) l(state);
  };
  let hist: { rx: number; tx: number }[] = [];
  let samples: { prev: Sample | null; cur: Sample | null } = { prev: null, cur: null };

  const redact = (m: string, secrets: string[]) => secrets.reduce((a, s) => a.split(s).join("***"), m);
  const describe = (e: unknown) =>
    e instanceof RpcError
      ? e.code === -32001 ? `Access denied by the daemon: ${e.message}` : `Daemon error (${e.code}): ${e.message}`
      : e instanceof Error ? e.message : "unknown error";

  let refreshSeq = 0;
  async function refresh(): Promise<void> {
    const my = ++refreshSeq;
    try {
      const s = (await d.call("status", undefined, sock)) as unknown as Status;
      const { profiles } = (await d.call("list", undefined, sock)) as unknown as { profiles: Profile[] };
      if (my !== refreshSeq) return; // a newer refresh is in flight: do not overwrite fresh state with this snapshot
      const reset = s.state === "disarmed" || s.profile !== state.status?.profile;
      if (reset) hist = [];
      // a reset also drops the baseline: no sample may span the transition
      samples = { prev: reset ? null : samples.cur, cur: { rx: s.rx_bytes, tx: s.tx_bytes, at: now() } };
      const { prev, cur } = samples;
      if (prev && cur!.at > prev.at) {
        const dt = (cur!.at - prev.at) / 1000;
        hist = [...hist, { rx: Math.max(0, (cur!.rx - prev.rx) / dt), tx: Math.max(0, (cur!.tx - prev.tx) / dt) }].slice(-HIST);
      }
      d.writeLhost(s.lhost, () => {});
      set({ status: s, profiles, daemonReachable: true });
    } catch (e) {
      if (!(e instanceof RpcError)) set({ daemonReachable: false });
      set({ lastError: describe(e) });
    }
  }

  async function act<T>(kind: Exclude<Busy, null>, fn: () => Promise<T>, secrets: string[] = []): Promise<T | undefined> {
    if (state.busy && kind !== "panic") return undefined; // one action at a time; panic-off always goes through
    set({ busy: kind, lastError: null });
    try {
      return await fn();
    } catch (e) {
      set({ lastError: redact(describe(e), secrets) });
    } finally {
      set({ busy: null });
    }
  }

  /** Thrown by up when the daemon wants a static-challenge code: the UI asks for it and retries with `otp`. */
  class OtpRequired extends Error {}
  const needsOtp = (e: unknown) => e instanceof RpcError && /OTP required/i.test(e.message);

  async function up(id: string, otp?: string) {
    const { profiles } = (await d.call("list", undefined, sock)) as unknown as { profiles: Profile[] };
    const p = profiles.find((x) => x.id === id);
    if (!p) throw new Error(`Unknown profile: ${id}`);
    let params: { id: string; secrets?: unknown } = { id };
    if (p.has_secrets) {
      let secrets;
      try {
        secrets = await d.loadSecrets(id);
      } catch (e) {
        throw new Error(`Cannot read the keyring for ${id}: ${(e as Error).message}`);
      }
      if (!secrets) throw new Error(`secrets not found in the keyring for ${id}: re-import the profile`);
      params = { id, secrets };
    }
    if (otp) params = { id, secrets: { ...(params.secrets as object | undefined), otp } };
    try {
      await d.call("up", params, { ...sock, timeoutMs: 90_000 });
    } catch (e) {
      if (!otp && needsOtp(e)) throw new OtpRequired();
      throw e;
    }
    await refresh();
  }

  async function doImport(input: ImportInput) {
    const r = parseImport(input);
    await d.call("profile_import", { type: r.type, name: r.pname, id: r.pid, content: r.content }, sock);
    if (r.secrets) {
      try {
        await d.storeSecrets(r.pid, r.secrets);
      } catch (e) {
        let more = " (import cancelled)";
        try {
          await d.call("profile_delete", { id: r.pid }, sock);
        } catch {
          more = ` ; WARNING: profile "${r.pid}" could not be removed from the daemon (delete it manually)`;
        }
        throw new Error(`Failed to store secrets in the keyring: ${(e as Error).message}${more}`);
      }
    }
    await refresh();
    return r.pid;
  }

  function onEvent(e: RpcEvent) {
    set({ events: [...state.events, e].slice(-MAX_EVENTS) });
    if (e.kind === "scope_learned" && e.profile) {
      const cidrs = e.detail.split(",").map((c) => c.trim()).filter(Boolean);
      const cur = state.profiles.find((p) => p.id === e.profile)?.scope.cidrs ?? [];
      set({ pendingScope: { profile: e.profile, cidrs, added: cidrs.filter((c) => !cur.includes(c)), existing: cidrs.filter((c) => cur.includes(c)) } });
    }
    void refresh();
  }

  let stopped = true;
  let sub: { close(): void } | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  function connect() {
    if (stopped) return;
    let opened = false;
    sub = d.subscribe(onEvent, {
      ...sock,
      onOpen: () => {
        opened = true;
        set({ daemonReachable: true });
        void refresh(); // catches up on anything missed during the cut
      },
      onError: () => {
        if (!opened) set({ daemonReachable: false });
      },
      onClose: () => {
        set({ daemonReachable: false });
        if (!stopped) timer = setTimeout(connect, d.retryMs ?? 2000);
      },
    });
  }

  return {
    getState: () => state,
    onChange(l: (s: State) => void) {
      listeners.add(l);
      return () => void listeners.delete(l);
    },
    refresh,
    /** Refresh, 7-day history, then subscription (reconnected automatically). */
    async start() {
      if (!stopped) return;
      stopped = false;
      await refresh();
      try {
        const since = new Date(now() - 7 * DAY).toISOString();
        const { events } = (await d.call("logs", { since }, sock)) as unknown as { events: RpcEvent[] };
        set({ events: events.slice(-MAX_EVENTS) });
      } catch (e) {
        set({ lastError: describe(e) });
      }
      connect();
    },
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      sub?.close();
    },
    /** Resolves to "otp" when the daemon needs a one-time code: call again with `otp`. */
    toggle(id: string, otp?: string): Promise<unknown> {
      const active = state.status?.profile === id && state.status.state !== "disarmed";
      // "reconnect": switch from another active profile
      const kind = active ? "down" : state.status?.state === "armed" ? "reconnect" : "up";
      return act(kind, async () => {
        if (active) await d.call("down", undefined, sock);
        else {
          try {
            return await up(id, otp);
          } catch (e) {
            if (e instanceof OtpRequired) return "otp" as const;
            throw e;
          }
        }
        await refresh();
      });
    },
    down: () => act("down", async () => { await d.call("down", undefined, sock); await refresh(); }),
    panicOff: () => act("panic", async () => { await d.call("panic_off", undefined, sock); await refresh(); }),
    previewImport,
    importProfile: (input: ImportInput) => act("import", () => doImport(input)),
    importFile: (path: string, o: { name?: string; id?: string } = {}) =>
      act("import", () => doImport({ filename: path, content: d.readFile(path), ...o })),
    createProfile(form: ProfileForm) {
      const secrets = formSecrets(form);
      return act("import", async () => {
        const b = buildContent(form);
        return doImport({ filename: b.filename, content: b.content, name: form.name, id: form.id });
      }, secrets);
    },
    updateProfile: (id: string, patch: Record<string, unknown>) =>
      act("import", async () => { await d.call("profile_update", { id, ...patch }, sock); await refresh(); }),
    deleteProfile: (id: string) =>
      act("import", async () => {
        await d.call("profile_delete", { id }, sock);
        try {
          await d.deleteSecrets(id);
        } catch (e) {
          throw new Error(`Profile deleted, but the keyring could not be cleaned: ${(e as Error).message}`);
        } finally {
          await refresh();
        }
      }),
    acceptScope: () =>
      act("import", async () => {
        const p = state.pendingScope;
        if (!p) return;
        await d.call("scope_learn_accept", { id: p.profile, cidrs: p.cidrs }, sock);
        set({ pendingScope: null });
        await refresh();
      }),
    lhost: () => state.status?.lhost ?? null,
    /** Last ~60 rx/tx rates (bytes/s), one per refresh. */
    rateHistory: () => hist,
    async diagnostics(): Promise<Diagnostics | undefined> {
      try {
        return (await d.call("diagnostics", undefined, sock)) as unknown as Diagnostics;
      } catch (e) {
        const m = describe(e);
        if (state.lastError !== m) set({ lastError: m });
      }
    },
    banner: (): Banner => bannerModel(state.status, state.profiles, state.busy, { prev: samples.prev, now: now() }),
  };
}
export type Store = ReturnType<typeof createStore>;
