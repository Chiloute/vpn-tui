import type { Secrets } from "../import";

export const keyringRef = (id: string) => `vpn-tui/${id}`;

const ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

async function run(id: string, args: string[], stdin?: string) {
  if (!ID_RE.test(id)) throw new Error(`invalid profile id: "${id}"`);
  const bin = process.env.VPN_TUI_SECRET_TOOL || "secret-tool";
  try {
    const p = Bun.spawn([bin, ...args], {
      stdin: stdin === undefined ? "ignore" : new Blob([stdin]),
      stdout: "pipe",
      stderr: "pipe",
      timeout: 60_000, // a keyring unlock prompt left unanswered must not leave the TUI busy forever
      killSignal: "SIGKILL",
    });
    const [out, err, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited]);
    if (p.signalCode) throw new Error(`secret-tool ${args[0]} did not finish (${p.signalCode}): keyring prompt not answered?`);
    return { out, err, code };
  } catch (e: any) {
    if (e?.code === "ENOENT") throw new Error("secret-tool not found: install libsecret");
    throw e;
  }
}

export async function storeSecrets(id: string, s: Secrets): Promise<void> {
  const r = await run(id, ["store", "--label", `vpn-tui ${id}`, "service", "vpn-tui", "profile", id], JSON.stringify(s));
  if (r.code !== 0) throw new Error(`secret-tool store failed (${r.code}) : ${r.err.trim()}`);
}

export async function loadSecrets(id: string): Promise<Secrets | null> {
  const r = await run(id, ["lookup", "service", "vpn-tui", "profile", id]);
  if (r.code !== 0 && r.out === "" && r.err.trim() === "") return null; // not found: exit 1, silent
  if (r.code !== 0) throw new Error(`secret-tool lookup failed (${r.code}): ${r.err.trim()}`);
  let v: any;
  try {
    v = JSON.parse(r.out);
  } catch {
    throw new Error("unreadable keyring secret (invalid JSON)");
  }
  const str = (x: unknown) => typeof x === "string" && x !== "";
  const inl = v?.inline;
  const inlineOk =
    inl !== undefined &&
    inl !== null && typeof inl === "object" &&
    Object.keys(inl).length > 0 &&
    Object.entries(inl).every(([k, x]) => ["key", "tls_auth", "tls_crypt", "tls_crypt_v2"].includes(k) && str(x));
  const ok =
    v && typeof v === "object" &&
    ((str(v.username) && str(v.password) && (inl === undefined || inlineOk)) ||
      (v.username === undefined && v.password === undefined && inlineOk) ||
      (str(v.private_key) && (v.preshared_key === undefined || str(v.preshared_key))));
  if (!ok) throw new Error("keyring secret has an invalid shape");
  return v;
}

export async function deleteSecrets(id: string): Promise<void> {
  const r = await run(id, ["clear", "service", "vpn-tui", "profile", id]);
  if (r.code !== 0) throw new Error(`secret-tool clear failed (${r.code}) : ${r.err.trim()}`);
}
