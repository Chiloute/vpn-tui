import { isIP } from "node:net";
import type { OpenvpnForm, ProfileForm, WireguardForm } from "../store";
import { ID, ID_RULE } from "../import";
import { normCidrs } from "../lib/cidr";

export type Errors = Record<string, string>;

export const isCidr = (s: string): boolean => {
  const [ip, len, ...rest] = s.split("/");
  const v = isIP(ip ?? "");
  return v > 0 && rest.length === 0 && /^\d{1,3}$/.test(len ?? "") && Number(len) <= (v === 4 ? 32 : 128);
};
const KEY = /^[A-Za-z0-9+/]{43}=$/;
const TAG = /^[a-z0-9-]{1,16}$/;
const ENDPOINT = /^(\[[0-9a-fA-F:]+\]|[^\s:[\]]+):(\d{1,5})$/;

export const commaList = (s: string): string[] => s.split(/[,\s]+/).filter(Boolean);
export const lines = (s: string): string[] => s.split("\n").map((l) => l.trim()).filter(Boolean);

const port = (s: string) => /^\d{1,5}$/.test(s) && Number(s) >= 1 && Number(s) <= 65535;

/** Checks that each item satisfies `ok`; returns the error listing the invalid ones. */
function badItems(items: string[], ok: (s: string) => boolean, what: string): string | undefined {
  const bad = items.filter((i) => !ok(i));
  return bad.length ? `invalid ${what}: ${bad.join(", ")}` : undefined;
}

/** Validates the creation form (string values); `form` is set only when there is no error. */
export function buildForm(v: Record<string, string>): { errors: Errors; form?: ProfileForm } {
  const e: Errors = {};
  const get = (k: string) => (v[k] ?? "").trim();
  const need = (k: string, msg = "required") => { if (!get(k)) e[k] = msg; };
  need("name");
  if (get("name").length > 64) e.name = "64 characters maximum";
  if (get("id") && !ID.test(get("id"))) e.id = ID_RULE;
  const id = get("id") || undefined;
  const opt = (k: string) => (get(k) ? get(k) : undefined);
  if (v.type === "openvpn") {
    need("remote");
    if (/\s/.test(get("remote"))) e.remote = "no spaces";
    if (!port(get("port"))) e.port = "port between 1 and 65535";
    for (const k of ["ca", "cert", "key"]) need(k, "PEM block required");
    if (get("tlsCrypt") && get("tlsAuth")) e.tlsAuth = "tls-crypt or tls-auth, not both";
    if (!get("username") !== !get("password")) e[get("username") ? "password" : "username"] = "username and password go together";
    if (Object.keys(e).length) return { errors: e };
    const form: OpenvpnForm = {
      name: get("name"), id, remote: get("remote"), port: Number(get("port")), proto: v.proto === "tcp" ? "tcp" : "udp",
      ca: v.ca!, cert: v.cert!, key: v.key!, tlsCrypt: opt("tlsCrypt"), tlsAuth: opt("tlsAuth"), username: opt("username"), password: opt("password"),
    };
    return { errors: e, form };
  }
  need("address");
  const address = commaList(get("address"));
  e.address ??= badItems(address, isCidr, "CIDR")!;
  const dns = commaList(get("dns"));
  e.dns = badItems(dns, (s) => isIP(s) > 0, "IP")!;
  const keyErr = (k: string, req: boolean) => {
    if (!get(k)) { if (req) e[k] = "required"; } else if (!KEY.test(get(k))) e[k] = "44-character base64 expected";
  };
  keyErr("privateKey", true);
  keyErr("publicKey", true);
  keyErr("presharedKey", false);
  need("endpoint");
  if (get("endpoint") && !(ENDPOINT.exec(get("endpoint")) && port(ENDPOINT.exec(get("endpoint"))![2]!))) e.endpoint = "host:port expected";
  const allowed = commaList(get("allowedIPs"));
  if (!allowed.length) e.allowedIPs = "required";
  else e.allowedIPs = badItems(allowed, isCidr, "CIDR")!;
  if (get("keepalive") && !(/^\d{1,5}$/.test(get("keepalive")) && Number(get("keepalive")) <= 65535)) e.keepalive = "integer between 0 and 65535";
  for (const k of Object.keys(e)) if (!e[k]) delete e[k];
  if (Object.keys(e).length) return { errors: e };
  const form: WireguardForm = {
    name: get("name"), id, address: address.join(", "), dns: dns.length ? dns : undefined, privateKey: get("privateKey"),
    peer: { publicKey: get("publicKey"), endpoint: get("endpoint"), allowedIPs: allowed, presharedKey: opt("presharedKey"), keepalive: get("keepalive") ? Number(get("keepalive")) : undefined },
  };
  return { errors: e, form };
}

const DOMAIN = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|[+-](\d{2}):(\d{2}))$/;
/** Mirrors Go time.Parse(time.RFC3339): uppercase T/Z, seconds required, no calendar rollover. */
function date(s: string): boolean {
  if (s === "") return true;
  const m = s.length <= 40 ? RFC3339.exec(s) : null;
  if (!m) return false;
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const t = new Date(Date.UTC(y, mo - 1, d));
  if (t.getUTCFullYear() !== y || t.getUTCMonth() !== mo - 1 || t.getUTCDate() !== d) return false;
  return h <= 23 && mi <= 59 && se <= 59 && (m[9] === undefined || (Number(m[9]) <= 23 && Number(m[10]) <= 59));
}

/** Hosts text: one "name ip" per line, `#` comments. */
export function parseHosts(s: string): { hosts: Record<string, string>; bad: string[] } {
  const hosts: Record<string, string> = {}, bad: string[] = [];
  for (const l of s.split("\n")) {
    const t = l.replace(/#.*/, "").trim().split(/\s+/).filter(Boolean);
    if (!t.length) continue;
    if (t.length !== 2 || !DOMAIN.test(t[0]!) || t[0]!.length > 253 || isIP(t[1]!) === 0 || t[1]!.includes("%")) bad.push(l.trim());
    else hosts[t[0]!] = t[1]!;
  }
  return { hosts, bad };
}

/** Evidence recipients: one age / SSH public key per line (shape only, the daemon parses them). */
export const RECIPIENT = /^(age1[a-z0-9]{50,}|ssh-ed25519 [A-Za-z0-9+/=]+( .*)?|ssh-rsa [A-Za-z0-9+/=]+( .*)?)$/;
/** Evidence number bounds, same as the daemon schema. */
export const EV_BOUNDS = { rotate_minutes: [1, 1440], rotate_mb: [1, 4096], max_mb: [100, 1048576], retention_days_pcap: [1, 3650], retention_days_flows: [1, 3650] } as const;

/** Validates the editable fields of an existing profile. CIDR lists accept pasted text and come back canonical. */
export function checkEdit(v: Record<string, string>) {
  const e: Errors = {};
  const name = (v.name ?? "").trim();
  if (!name) e.name = "required";
  else if (name.length > 64) e.name = "64 characters maximum";
  const tags = commaList(v.tags ?? "");
  const tagErr = badItems(tags, (t) => TAG.test(t), "tag");
  if (tagErr) e.tags = `${tagErr} (a-z, 0-9, -, 16 max)`;
  else if (tags.length > 16 || new Set(tags).size !== tags.length) e.tags = "16 tags maximum, no duplicates";
  const [cidrs, exclude, forbidden] = (["cidrs", "exclude", "forbidden"] as const).map((k) => {
    const r = normCidrs(v[k] ?? "");
    if (r.bad.length) e[k] = `invalid CIDR: ${r.bad.join(", ")}`;
    return r.list;
  }) as [string[], string[], string[]];
  const servers = commaList(v.dns ?? "");
  const de = badItems(servers, (s) => isIP(s) > 0, "IP");
  if (de) e.dns = de;
  else if (servers.length > 8) e.dns = "8 servers maximum";
  const domains = commaList((v.domains ?? "").toLowerCase());
  const dm = badItems(domains, (d) => d.length <= 253 && DOMAIN.test(d), "domain");
  if (dm) e.domains = dm;
  else if (domains.length > 8) e.domains = "8 domains maximum";
  const nb = (v.not_before ?? "").trim(), na = (v.not_after ?? "").trim();
  if (!date(nb)) e.not_before = "RFC 3339 expected (2026-01-31T09:00:00Z) or empty";
  if (!date(na)) e.not_after = "RFC 3339 expected (2026-01-31T09:00:00Z) or empty";
  if (!e.not_before && !e.not_after && nb && na && Date.parse(nb) >= Date.parse(na)) e.not_after = "must be after Not before";
  const h = parseHosts(v.hosts ?? "");
  if (h.bad.length) e.hosts = `expected "name ip" per line: ${h.bad.join(" | ")}`;
  else if (Object.keys(h.hosts).length > 256) e.hosts = "256 hosts maximum";
  const recipients = lines(v.recipients ?? "");
  const rb = badItems(recipients, (r) => RECIPIENT.test(r), "recipient");
  if (rb) e.recipients = `${rb} (age1…, ssh-ed25519 …, ssh-rsa …)`;
  const ev: Record<string, number> = {};
  for (const [k, [lo, hi]] of Object.entries(EV_BOUNDS)) {
    if (v[k] === undefined) continue; // field absent: not part of the patch
    const t = v[k]!.trim();
    if (!/^\d{1,8}$/.test(t) || Number(t) < lo || Number(t) > hi) e[k] = `integer between ${lo} and ${hi}`;
    else ev[k] = Number(t);
  }
  return { errors: e, recipients, ev, tags, cidrs, exclude, forbidden, servers, domains, notBefore: nb, notAfter: na, hosts: h.hosts };
}
