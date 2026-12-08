import { isIPv4, isIPv6 } from "node:net";

export type Cidr = { v: 4 | 6; a: bigint; len: number };

/** Splits pasted text: separators `,` `;` whitespace/newlines, `#` comments to end of line. */
export const cidrTokens = (s: string): string[] => s.split("\n").flatMap((l) => l.replace(/#.*/, "").split(/[\s,;]+/)).filter(Boolean);

function parseAddr(s: string): { v: 4 | 6; a: bigint } | null {
  if (isIPv4(s)) return { v: 4, a: s.split(".").reduce((x, o) => (x << 8n) | BigInt(o), 0n) };
  if (!isIPv6(s) || s.includes(".") || s.includes("%")) return null; // shortcut: no IPv4-mapped notation
  const [h, t] = s.split("::");
  const g = (x: string | undefined) => (x ? x.split(":") : []);
  const parts = s.includes("::") ? [...g(h), ...Array(8 - g(h).length - g(t).length).fill("0"), ...g(t)] : g(s);
  return { v: 6, a: parts.reduce((x, p) => (x << 16n) | BigInt("0x" + p), 0n) };
}

/** Parses an address or CIDR, host bits cleared. */
export function parseCidr(s: string): Cidr | null {
  const [ip, l, ...x] = s.split("/");
  const p = parseAddr(ip!);
  if (!p || x.length || (l !== undefined && !/^\d{1,3}$/.test(l))) return null;
  const bits = p.v === 4 ? 32 : 128;
  const len = l === undefined ? bits : Number(l);
  if (len > bits) return null;
  return { v: p.v, len, a: (p.a >> BigInt(bits - len)) << BigInt(bits - len) };
}

export function fmtCidr(c: Cidr): string {
  if (c.v === 4) return `${[24n, 16n, 8n, 0n].map((n) => (c.a >> n) & 255n).join(".")}/${c.len}`;
  const g = Array.from({ length: 8 }, (_, i) => ((c.a >> BigInt(112 - 16 * i)) & 0xffffn).toString(16));
  let best = [0, 0], i = 0; // longest zero run (>= 2) is compressed
  while (i < 8) {
    let j = i;
    while (j < 8 && g[j] === "0") j++;
    if (j - i > best[1]! - best[0]!) best = [i, j];
    i = Math.max(j, i + 1);
  }
  const txt = best[1]! - best[0]! >= 2 ? `${g.slice(0, best[0]).join(":")}::${g.slice(best[1]).join(":")}` : g.join(":");
  return `${txt}/${c.len}`;
}

const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128", "fe80::/10"].map((x) => parseCidr(x)!);
const within = (c: Cidr, p: Cidr) => c.v === p.v && c.len >= p.len && (c.a >> BigInt((c.v === 4 ? 32 : 128) - p.len)) === (p.a >> BigInt((c.v === 4 ? 32 : 128) - p.len));

/** Warning for /0 or a public range wider than /8 (v4) / /16 (v6); null otherwise. */
export function scopeWarning(c: Cidr, txt: string): string | null {
  if (c.len === 0) return `${txt} covers the whole internet`;
  if (PRIVATE.some((p) => within(c, p))) return null;
  if (c.len < (c.v === 4 ? 8 : 16)) return `${txt} is a public range wider than /${c.v === 4 ? 8 : 16}`;
  return null;
}

/** Tokens -> canonical CIDRs (deduplicated), invalid tokens, normalisation messages and warnings. */
export function normCidrs(text: string): { list: string[]; bad: string[]; notes: string[]; warnings: string[] } {
  const list: string[] = [], bad: string[] = [], notes: string[] = [], warnings: string[] = [];
  for (const t of cidrTokens(text)) {
    const c = parseCidr(t);
    if (!c) { bad.push(t); continue; }
    const n = fmtCidr(c);
    if (n !== t) notes.push(`${t} -> ${n}`);
    const w = scopeWarning(c, n);
    if (w) warnings.push(w);
    if (!list.includes(n)) list.push(n);
  }
  return { list, bad, notes, warnings };
}
