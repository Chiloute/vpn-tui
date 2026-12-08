import { createHash } from "node:crypto";
import { closeSync, constants as fsc, fstatSync, lstatSync, openSync, readdirSync, readFileSync, readSync, unlinkSync, writeSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { call, RpcError, TransportError } from "../rpc/client";
import { rpcFailure, parseSince, type Ev, type IO } from "./index";

// Reads the sealed tree straight from disk (group vpn-tui has read access): nothing goes through the socket
// except the journal events. No decryption here.

const DEFAULT_ROOT = "/var/lib/vpn-tui/evidence";
const DEFAULT_JOURNAL = "/var/cache/vpn-tui/events.jsonl";
const ZERO = "0".repeat(64);
const CHUNK = 1 << 20;
const SESSION_TS = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z/;

type Me = { event: string; file?: string; kind?: string; sha256_sealed?: string; bytes?: number; start?: string; end?: string; closed_at?: string };
type Opts = { dir?: string; journal?: string; since?: string; output?: string; json?: boolean };
type Summary = { profile: string; session: string; start: string; end: string; files: Record<string, number>; bytes: number; state: "stopped" | "running"; recovered: boolean; sealed: Map<string, string>; recFiles: Set<string> };

const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

function nolink(p: string) {
  const s = lstatSync(p);
  if (s.isSymbolicLink()) throw new Error(`refusing symbolic link: ${p}`);
  return s;
}

function safeName(n: string, what: string): string {
  if (!n || n === "." || n === ".." || n.startsWith(".") || /[/\0\\]/.test(n)) throw new Error(`invalid ${what}: ${JSON.stringify(n)}`);
  return n;
}

function parseManifest(text: string, where: string): Me[] {
  return text.split("\n").filter(Boolean).map((l, i) => {
    try {
      return JSON.parse(l) as Me;
    } catch {
      throw new Error(`${where}: line ${i + 1} is not valid JSON`);
    }
  });
}

function readManifest(dir: string): Me[] {
  const p = join(dir, "manifest.jsonl");
  nolink(p);
  return parseManifest(readFileSync(p, "utf8"), p);
}

function sessionStart(name: string): string {
  const m = SESSION_TS.exec(name);
  return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` : "";
}

function summarize(profile: string, session: string, dir: string): Summary {
  return summarizeEntries(profile, session, readManifest(dir));
}

function summarizeEntries(profile: string, session: string, es: Me[]): Summary {
  const sealed = new Map<string, string>();
  const kinds = new Map<string, string>();
  const sizes = new Map<string, number>();
  const rec = new Set<string>();
  for (const e of es) {
    if ((e.event === "sealed" || e.event === "recovered") && e.file) {
      if (e.event === "recovered") rec.add(e.file);
      else rec.delete(e.file);
      sealed.set(e.file, e.sha256_sealed ?? "");
      kinds.set(e.file, e.kind ?? "?");
      sizes.set(e.file, e.bytes ?? 0);
    } else if (e.event === "purged" && e.file) {
      [sealed, kinds, sizes].forEach((m) => m.delete(e.file!));
      rec.delete(e.file);
    }
  }
  const files: Record<string, number> = {};
  for (const k of kinds.values()) files[k] = (files[k] ?? 0) + 1;
  const stopped = es.find((e) => e.event === "stopped");
  return {
    profile, session, files, sealed, recFiles: rec,
    start: es.find((e) => e.start)?.start ?? sessionStart(session),
    end: stopped?.end ?? "",
    bytes: [...sizes.values()].reduce((a, b) => a + b, 0),
    state: stopped ? "stopped" : "running",
    recovered: es.some((e) => e.event === "recovered"),
  };
}

/** All sessions of the root (optionally one profile); symlinks and unreadable sessions are skipped with a warning. */
function sessions(root: string, only: string | undefined, io: IO): Summary[] {
  const out: Summary[] = [];
  nolink(root);
  const subdirs = (d: string) => readdirSync(d, { withFileTypes: true }).filter((e) => {
    if (e.isSymbolicLink()) io.err(`warning: skipping symbolic link ${join(d, e.name)}`);
    return e.isDirectory();
  }).map((e) => e.name).sort();
  for (const p of only ? [safeName(only, "profile")] : subdirs(root)) {
    nolink(join(root, p));
    for (const s of subdirs(join(root, p))) {
      try {
        out.push(summarize(p, s, join(root, p, s)));
      } catch (e) {
        io.err(`warning: ${p}/${s}: ${(e as Error).message}`);
      }
    }
  }
  return out;
}

const fmtFiles = (f: Record<string, number>) => Object.entries(f).map(([k, n]) => `${k}=${n}`).join(" ") || "-";

function listCmd(profile: string | undefined, root: string, o: Opts, io: IO): number {
  const ss = sessions(root, profile, io);
  if (o.json) {
    io.out(JSON.stringify(ss.map(({ sealed, ...s }) => ({ ...s, files_total: sealed.size }))));
    return 0;
  }
  if (!ss.length) {
    io.out("No evidence sessions");
    return 0;
  }
  const rows = [["PROFILE", "SESSION", "START", "END", "FILES", "BYTES", "STATE"], ...ss.map((s) => [s.profile, s.session, s.start || "-", s.end || "-", fmtFiles(s.files), String(s.bytes), s.state + (s.recovered ? "+recovered" : "")])];
  const w = rows[0]!.map((_, i) => Math.max(...rows.map((r) => r[i]!.length)));
  io.out(rows.map((r) => r.map((c, i) => c.padEnd(w[i]!)).join("  ").trimEnd()).join("\n"));
  return 0;
}

type Journal = { events: Ev[]; lines: Buffer[] | null }; // lines null = RPC fallback (no prev hashes)

function splitLines(b: Buffer): Buffer[] {
  const out: Buffer[] = [];
  for (let o = 0; o < b.length; ) {
    let n = b.indexOf(10, o);
    if (n < 0) n = b.length;
    if (n > o) out.push(b.subarray(o, n));
    o = n + 1;
  }
  return out;
}

/** Raw journal file when readable (explicit --journal: errors are fatal); else the logs RPC (no prev, 1000 events max). */
async function loadJournal(since: string, o: Opts, io: IO, socket?: string): Promise<Journal> {
  try {
    const lines = splitLines(readFileSync(o.journal ?? process.env.VPN_TUI_JOURNAL ?? DEFAULT_JOURNAL));
    return { lines, events: lines.map((l, i) => {
      try {
        return JSON.parse(l.toString()) as Ev;
      } catch {
        throw new Error(`journal line ${i + 1} is not valid JSON`);
      }
    }) };
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (o.journal || (code !== "EACCES" && code !== "ENOENT")) throw e;
    io.err(`warning: journal unreadable (${code}): using the daemon logs RPC (no "prev" hashes, at most 1000 events, chain not checked)`);
    return { lines: null, events: ((await call("logs", { since }, { socket })) as unknown as { events: Ev[] }).events };
  }
}

/** 1-based number of the first line whose prev is not sha256(previous raw line); 0 if intact. The first line must carry the zero hash. */
function checkChain(lines: Buffer[]): number {
  let want = ZERO;
  for (let i = 0; i < lines.length; i++) {
    let v: { prev?: string; kind?: string } | null = null;
    try {
      v = JSON.parse(lines[i]!.toString());
    } catch {}
    if (!v || v.prev !== want) return i + 1;
    want = sha(lines[i]!);
  }
  return 0;
}

async function verifyCmd(spec: string, root: string, o: Opts, io: IO, socket?: string): Promise<number> {
  if (spec.split("/").includes("..")) throw new Error(`invalid path: ${spec}`);
  const rel = !spec.startsWith("/") && !spec.startsWith("./");
  const parts = spec.split("/");
  if (rel && (parts.length !== 2 || !parts[0] || !parts[1])) throw new Error("expected <profile>/<session> or a path (/abs or ./rel)");
  const dir = rel ? join(root, safeName(parts[0]!, "profile"), safeName(parts[1]!, "session")) : resolve(spec);
  if (!rel) nolink(dirname(dir));
  if (rel) {
    nolink(root);
    nolink(join(root, parts[0]!));
  }
  if (!nolink(dir).isDirectory()) throw new Error(`not a directory: ${dir}`);
  const s = summarize("", dir.split("/").pop()!, dir);
  const bad: string[] = [];
  const onDisk = new Set<string>();
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isSymbolicLink()) throw new Error(`refusing symbolic link: ${join(dir, e.name)}`);
    if (e.isFile() && e.name.endsWith(".age")) onDisk.add(e.name);
  }
  for (const f of onDisk) if (!s.sealed.has(f)) bad.push(`EXTRA     ${f} (not in manifest)`);
  for (const [f, h] of s.sealed) {
    if (!onDisk.has(f)) bad.push(`MISSING   ${f}`);
    else if (sha(readFileSync(join(dir, f))) !== h) bad.push(`MODIFIED  ${f} (sha256_sealed differs from the manifest)`);
  }
  let transport = false;
  if (!s.start && !o.journal) io.err("warning: no start date, journal not checked");
  else {
    try {
      const jr = await loadJournal(s.start || "1970-01-01T00:00:00Z", o, io, socket);
      if (jr.lines) {
        const n = checkChain(jr.lines);
        if (n) bad.push(`CHAIN     journal hash chain broken at line ${n}`);
      }
      const seen = new Map<string, Set<string>>();
      for (const e of jr.events.filter((e) => e.kind === "evidence")) {
        const kv = Object.fromEntries([...e.detail.matchAll(/(\w+)=(\S+)/g)].map((m) => [m[1]!, m[2]!]));
        if (kv.file) seen.set(kv.file, (seen.get(kv.file) ?? new Set()).add(kv.sha256_sealed ?? ""));
      }
      for (const [f, h] of s.sealed) {
        if (s.recFiles.has(f)) {
          if (onDisk.has(f)) io.out(`RECOVERED ${f}: recovered after a crash (no journal event)`);
          continue;
        }
        const got = seen.get(f);
        if (!got) bad.push(`NO EVENT  ${f} (no matching journal event)`);
        else if (!got.has(h)) bad.push(`JOURNAL   ${f} (journal sha256_sealed differs from the manifest)`);
      }
    } catch (e) {
      if (o.journal || !(e instanceof RpcError || e instanceof TransportError)) throw e;
      rpcFailure(e, io);
      transport = true;
    }
  }
  if (bad.length) {
    io.out(`${bad.join("\n")}\nDIVERGENCE: ${bad.length} problem(s) in ${dir}`);
    return 4;
  }
  io.out(`OK: ${s.sealed.size} sealed file(s) consistent in ${dir}${transport ? " (journal not checked)" : ""}`);
  return transport ? 3 : 0;
}

// ---- export: streamed ustar writer ----

const enc = new TextEncoder();

function tarHeader(name: string, size: number): Uint8Array {
  let prefix = "";
  let base = name;
  if (enc.encode(name).length > 100) {
    // ustar: split at a "/" so that name <= 100 and prefix <= 155 bytes
    let ok = false;
    for (let i = name.lastIndexOf("/"); i > 0; i = name.lastIndexOf("/", i - 1)) {
      if (enc.encode(name.slice(0, i)).length <= 155 && enc.encode(name.slice(i + 1)).length <= 100) {
        prefix = name.slice(0, i);
        base = name.slice(i + 1);
        ok = true;
        break;
      }
    }
    if (!ok) throw new Error(`path too long for tar (ustar limit 100 + 155 bytes): ${name}`);
  }
  const h = new Uint8Array(512);
  const put = (off: number, s: string) => h.set(enc.encode(s), off);
  put(0, base);
  put(100, "0000644\0");
  put(108, "0000000\0");
  put(116, "0000000\0");
  put(124, size.toString(8).padStart(11, "0") + "\0");
  put(136, Math.floor(Date.now() / 1000).toString(8).padStart(11, "0") + "\0");
  put(148, "        ");
  put(156, "0");
  put(257, "ustar\0" + "00");
  put(345, prefix);
  put(148, h.reduce((a, b) => a + b, 0).toString(8).padStart(6, "0") + "\0 ");
  return h;
}

function writeAll(fd: number, b: Uint8Array) {
  for (let o = 0; o < b.length; ) o += writeSync(fd, b, o);
}
const padTo512 = (n: number) => new Uint8Array((512 - (n % 512)) % 512);

/** Appends a file to the tar by streaming it in CHUNK-sized reads; returns its sha256. Fails if it changes while read. */
function addFile(out: number, name: string, path: string): string {
  const fd = openSync(path, fsc.O_RDONLY | fsc.O_NOFOLLOW);
  try {
    const size = fstatSync(fd).size;
    writeAll(out, tarHeader(name, size));
    const h = createHash("sha256");
    const buf = Buffer.alloc(CHUNK);
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, CHUNK, null);
      if (n === 0) break;
      total += n;
      if (total > size) break;
      h.update(buf.subarray(0, n));
      writeAll(out, buf.subarray(0, n));
    }
    if (total !== size || fstatSync(fd).size !== size) throw new Error(`${path} changed while being read`);
    writeAll(out, padTo512(size));
    return h.digest("hex");
  } finally {
    closeSync(fd);
  }
}

function addBuf(out: number, name: string, b: Uint8Array): string {
  writeAll(out, tarHeader(name, b.length));
  writeAll(out, b);
  writeAll(out, padTo512(b.length));
  return sha(b);
}

const README = `Evidence archive exported by vpn-tui.

Contents: <profile>/<session>/*.age (sealed captures), <profile>/<session>/manifest.jsonl,
journal.jsonl (daemon events of this profile for the period, raw journal lines with their "prev"
hash; other profiles' lines are left out), journal.chain (for every journal line up to the last
exported one: "<lineno> <sha256 of the raw line> <1 if in journal.jsonl, else 0>", which proves the
hash chain without disclosing the other lines), SHA256SUMS.

1. Check the archive integrity:      sha256sum -c SHA256SUMS
2. Decrypt a file (age, your SSH key): age -d -i ~/.ssh/id_ed25519 file.age > file.pcap
3. Compare sha256sum file.pcap with sha256_plain of the matching manifest.jsonl line.
4. Open the capture:                  wireshark file.pcap   or   tcpdump -nn -r file.pcap
   (kind=scope|blocked are pcap, kind=flows is a text log: read it as is once decrypted.)
5. Check everything at once: vpn-tui evidence verify-archive this-archive.tar (hashes, manifest,
   journal events, journal chain; exit 0 if consistent, 4 otherwise).
6. Each sealed file has an "evidence" event in journal.jsonl whose sha256_sealed must match the manifest.
7. Limits: the chain is unsigned and has no external anchor. It detects accidental or naive tampering,
   not a root attacker who rewrites the journal, manifests, evidence tree, SHA256SUMS and journal.chain
   consistently. Keep the SHA256SUMS you received earlier and compare them with this one.
`;

async function exportCmd(profile: string, root: string, o: Opts, io: IO, socket?: string): Promise<number> {
  if (!o.output) {
    io.err("evidence export: -o <file.tar> is required");
    return 1;
  }
  let since: string | null = null;
  if (o.since && !(since = parseSince(o.since))) {
    io.err(`Invalid duration: ${o.since} (expected: 30m, 24h, 7d or an RFC 3339 date)`);
    return 1;
  }
  const ss = sessions(root, profile, io).filter((s) => !since || (s.end || s.start) >= since || s.state === "running");
  if (!ss.length) {
    io.err(`No evidence sessions for ${profile}`);
    return 1;
  }
  const first = ss.map((s) => s.start).filter(Boolean).sort()[0] ?? since ?? "1970-01-01T00:00:00Z";
  const from = since ?? first;
  const jr = await loadJournal(from, o, io, socket);
  // the profile's lines plus the (profile-less) rotation anchors
  const sel = jr.events.map((e, i) => [e, i] as const).filter(([e]) => e.kind === "journal_rotated" || (e.profile === profile && Date.parse(e.time) >= Date.parse(from))).map(([, i]) => i);
  // privacy-preserving chain proof: hash of every raw line up to the last exported one, without their content
  const inc = new Set(sel);
  const chainText = jr.lines ? jr.lines.slice(0, (sel.at(-1) ?? -1) + 1).map((l, i) => `${i + 1} ${sha(l)} ${inc.has(i) ? 1 : 0}\n`).join("") : "";
  const journal = jr.lines ? Buffer.concat(sel.flatMap((i) => [jr.lines![i]!, Buffer.from("\n")])) : enc.encode(sel.map((i) => JSON.stringify(jr.events[i]) + "\n").join(""));
  const fd = openSync(o.output, "wx", 0o600); // O_EXCL: never overwrite (and never delete a file we did not create)
  try {
    const sums: string[] = [];
    for (const s of ss) {
      const d = join(root, s.profile, s.session);
      for (const e of readdirSync(d, { withFileTypes: true })) {
        if (e.isSymbolicLink()) throw new Error(`refusing symbolic link: ${join(d, e.name)}`);
        if (e.isFile() && (e.name.endsWith(".age") || e.name === "manifest.jsonl")) {
          const name = `${s.profile}/${s.session}/${e.name}`;
          sums.push(`${addFile(fd, name, join(d, e.name))}  ${name}\n`);
        }
      }
    }
    sums.push(`${addBuf(fd, "journal.jsonl", journal)}  journal.jsonl\n`);
    sums.push(`${addBuf(fd, "journal.chain", enc.encode(chainText))}  journal.chain\n`);
    sums.push(`${addBuf(fd, "README.txt", enc.encode(README))}  README.txt\n`);
    addBuf(fd, "SHA256SUMS", enc.encode(sums.join("")));
    writeAll(fd, new Uint8Array(1024));
  } catch (e) {
    closeSync(fd);
    unlinkSync(o.output);
    throw e;
  }
  closeSync(fd);
  io.out(`Exported ${ss.length} session(s) to ${o.output}`);
  return 0;
}

// ---- verify-archive ----

type TarEntry = { name: string; sha: string; data?: Buffer };

/** Reads a ustar archive streaming; keeps the content of everything but .age files. */
function readTar(path: string): TarEntry[] {
  const fd = openSync(path, fsc.O_RDONLY | fsc.O_NOFOLLOW);
  const out: TarEntry[] = [];
  try {
    const h = Buffer.alloc(512);
    const str = (a: number, n: number) => h.toString("utf8", a, a + n).replace(/\0.*/s, "");
    for (let pos = 0; ; ) {
      if (readSync(fd, h, 0, 512, pos) < 512 || h.every((b) => b === 0)) break;
      const size = parseInt(str(124, 12), 8);
      if (Number.isNaN(size)) throw new Error("not a valid tar archive");
      const name = (str(345, 155) ? str(345, 155) + "/" : "") + str(0, 100);
      pos += 512;
      if (h[156] === 0x35) continue; // directory entry
      const hash = createHash("sha256");
      const keep: Buffer[] = [];
      const buf = Buffer.alloc(CHUNK);
      for (let done = 0; done < size; ) {
        const n = readSync(fd, buf, 0, Math.min(CHUNK, size - done), pos + done);
        if (n <= 0) throw new Error("truncated tar archive");
        hash.update(buf.subarray(0, n));
        if (!name.endsWith(".age")) keep.push(Buffer.from(buf.subarray(0, n)));
        done += n;
      }
      out.push({ name, sha: hash.digest("hex"), data: name.endsWith(".age") ? undefined : Buffer.concat(keep) });
      pos += Math.ceil(size / 512) * 512;
    }
  } finally {
    closeSync(fd);
  }
  return out;
}

function verifyArchive(path: string, io: IO): number {
  const es = readTar(path);
  const by = new Map(es.map((e) => [e.name, e]));
  const bad: string[] = [];
  const text = (n: string) => by.get(n)?.data?.toString() ?? "";
  for (const e of es) if (e.name.startsWith("/") || e.name.split("/").includes("..")) bad.push(`PATH      ${e.name} (unsafe path)`);
  // SHA256SUMS covers every other entry
  const sums = new Map<string, string>();
  for (const l of text("SHA256SUMS").split("\n").filter(Boolean)) {
    const m = /^([0-9a-f]{64})  (.+)$/.exec(l);
    if (m) sums.set(m[2]!, m[1]!);
    else bad.push(`SUMS      malformed line: ${l}`);
  }
  if (!by.has("SHA256SUMS")) bad.push("SUMS      SHA256SUMS missing");
  for (const e of es) {
    if (e.name === "SHA256SUMS") continue;
    if (!sums.has(e.name)) bad.push(`SUMS      ${e.name} not listed in SHA256SUMS`);
    else if (sums.get(e.name) !== e.sha) bad.push(`MODIFIED  ${e.name} (differs from SHA256SUMS)`);
  }
  for (const n of sums.keys()) if (!by.has(n)) bad.push(`MISSING   ${n} (listed in SHA256SUMS)`);
  // journal: included lines vs the chain proof
  const jl = splitLines(by.get("journal.jsonl")?.data ?? Buffer.alloc(0));
  const chain = text("journal.chain").split("\n").filter(Boolean).map((l) => l.split(" "));
  const events: Ev[] = [];
  for (const l of jl) {
    try {
      events.push(JSON.parse(l.toString()) as Ev);
    } catch {
      bad.push("JOURNAL   journal.jsonl contains an invalid JSON line");
    }
  }
  if (!chain.length) io.err("warning: journal.chain empty (RPC export): journal hash chain not checked");
  else {
    let prevHash = ZERO;
    let k = 0;
    chain.forEach(([no, h, inc], i) => {
      if (Number(no) !== i + 1 || !/^[0-9a-f]{64}$/.test(h ?? "") || (inc !== "0" && inc !== "1")) {
        bad.push(`CHAIN     malformed or non-consecutive chain entry ${i + 1}`);
        return;
      }
      if (inc === "1") {
        const raw = jl[k++];
        if (!raw) return bad.push(`CHAIN     line ${no} is marked included but journal.jsonl has no more lines`);
        if (sha(raw) !== h) bad.push(`CHAIN     journal line ${no} was modified (hash differs from journal.chain)`);
        let prev: string | undefined;
        try {
          prev = JSON.parse(raw.toString()).prev;
        } catch {}
        if (prev !== prevHash) bad.push(`CHAIN     journal line ${no}: prev does not match the previous chain entry`);
      }
      prevHash = h!;
    });
    if (k !== jl.length) bad.push(`CHAIN     journal.jsonl has ${jl.length} lines, journal.chain marks ${k}`);
    if (chain[0]![0] !== "1") bad.push("CHAIN     chain does not start at journal line 1");
  }
  // sessions: sealed hashes vs manifests and journal events
  const seen = new Map<string, Set<string>>();
  for (const e of events.filter((e) => e.kind === "evidence")) {
    const kv = Object.fromEntries([...e.detail.matchAll(/(\w+)=(\S+)/g)].map((m) => [m[1]!, m[2]!]));
    if (kv.file) seen.set(kv.file, (seen.get(kv.file) ?? new Set()).add(kv.sha256_sealed ?? ""));
  }
  let nfiles = 0;
  for (const m of es.filter((e) => e.name.endsWith("/manifest.jsonl"))) {
    const dir = m.name.slice(0, -"manifest.jsonl".length);
    const sm = summarizeEntries("", dir, parseManifest(m.data!.toString(), m.name));
    const ages = es.filter((e) => e.name.startsWith(dir) && e.name.endsWith(".age") && !e.name.slice(dir.length).includes("/"));
    for (const a of ages) if (!sm.sealed.has(a.name.slice(dir.length))) bad.push(`EXTRA     ${a.name} (not in manifest)`);
    for (const [f, h] of sm.sealed) {
      nfiles++;
      const a = by.get(dir + f);
      if (!a) bad.push(`MISSING   ${dir}${f}`);
      else if (a.sha !== h) bad.push(`MODIFIED  ${dir}${f} (sha256_sealed differs from the manifest)`);
      if (sm.recFiles.has(f)) io.out(`RECOVERED ${dir}${f}: recovered after a crash (no journal event)`);
      else if (!seen.get(f)) bad.push(`NO EVENT  ${dir}${f} (no matching journal event)`);
      else if (!seen.get(f)!.has(h)) bad.push(`JOURNAL   ${dir}${f} (journal sha256_sealed differs from the manifest)`);
    }
  }
  if (bad.length) {
    io.out(`${bad.join("\n")}\nDIVERGENCE: ${bad.length} problem(s) in ${path}`);
    return 4;
  }
  io.out(`OK: ${es.length} entries, ${nfiles} sealed file(s) and the journal chain are consistent in ${path}`);
  return 0;
}

export async function evidenceCmd(rest: string[], o: Opts, io: IO, socket?: string): Promise<number> {
  const usage = "Usage: vpn-tui evidence list [profile] [--json] | verify <profile>/<session>|<path> [--journal FILE] | verify-archive <file.tar> | export <profile> [--since D] -o FILE.tar   (--dir DIR)";
  const [sub, ...args] = rest;
  const root = o.dir ?? process.env.VPN_TUI_EVIDENCE_DIR ?? DEFAULT_ROOT;
  try {
    if (sub === "list" && args.length <= 1) return listCmd(args[0], root, o, io);
    if (sub === "verify" && args.length === 1) return await verifyCmd(args[0]!, root, o, io, socket);
    if (sub === "verify-archive" && args.length === 1) return verifyArchive(args[0]!, io);
    if (sub === "export" && args.length === 1) return await exportCmd(safeName(args[0]!, "profile"), root, o, io, socket);
  } catch (e) {
    if (e instanceof RpcError || e instanceof TransportError) return rpcFailure(e, io);
    io.err(`evidence: ${(e as Error).message}`);
    return 1;
  }
  io.err(usage);
  return 1;
}
