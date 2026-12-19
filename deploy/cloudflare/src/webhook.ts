// Per-participant wake webhook URL checks (SSRF). The Worker POSTs only metadata
// ({event, to, ts}); this module never fetches. Loopback is refused unless the
// operator sets WEBHOOK_ALLOW_LOOPBACK=1 (local wrangler tests only).

const MAX_URL = 500;

function ipv4Octets(host: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const o = m.slice(1).map((x) => Number(x));
  if (o.some((n) => n > 255)) return null;
  return o;
}

function ipv4Blocked(o: number[]): boolean {
  const [a, b] = o;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local + cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && b === 0 && o[2] === 0) return true;
  if (a === 192 && b === 0 && o[2] === 2) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && o[2] === 100) return true;
  if (a === 203 && b === 0 && o[2] === 113) return true;
  if (a >= 224) return true; // multicast / reserved
  if (a === 255) return true;
  return false;
}

function parseIpv6(host: string): number[] | null {
  let h = host.toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  if (!h.includes(":")) return null;
  if (h.includes(".")) {
    const last = h.lastIndexOf(":");
    const v4 = ipv4Octets(h.slice(last + 1));
    if (!v4) return null;
    h = h.slice(0, last) + ":" + ((v4[0] << 8) | v4[1]).toString(16) + ":" + ((v4[2] << 8) | v4[3]).toString(16);
  }
  const halves = h.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (left.some((p) => !/^[0-9a-f]{1,4}$/.test(p)) || right.some((p) => !/^[0-9a-f]{1,4}$/.test(p))) return null;
  const fill = 8 - left.length - right.length;
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && fill < 0) return null;
  const parts = halves.length === 2 ? [...left, ...Array(fill).fill("0"), ...right] : left;
  if (parts.length !== 8) return null;
  return parts.map((p) => parseInt(p, 16));
}

function ipv6Blocked(parts: number[]): boolean {
  if (parts.every((n) => n === 0)) return true; // ::
  if (parts.slice(0, 7).every((n) => n === 0) && parts[7] === 1) return true; // ::1
  if ((parts[0] & 0xfe00) === 0xfc00) return true; // unique local
  if ((parts[0] & 0xffc0) === 0xfe80) return true; // link-local
  if ((parts[0] & 0xff00) === 0xff00) return true; // multicast
  // IPv4-mapped
  if (parts.slice(0, 5).every((n) => n === 0) && parts[5] === 0xffff) {
    return ipv4Blocked([(parts[6] >> 8) & 255, parts[6] & 255, (parts[7] >> 8) & 255, parts[7] & 255]);
  }
  return false;
}

function hostBlocked(host: string, allowLoopback: boolean): string | null {
  const h = host.replace(/\.$/, "").toLowerCase();
  if (!h) return "url host is empty";
  if (h === "localhost" || h.endsWith(".localhost") || h === "localhost.localdomain") {
    return allowLoopback ? null : "loopback hosts are not allowed";
  }
  if (h === "metadata.google.internal" || h.endsWith(".internal") || h === "metadata" || h.endsWith(".metadata.google.internal")) {
    return "metadata hosts are not allowed";
  }
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return "numeric hosts are not allowed";
  const v4 = ipv4Octets(h);
  if (v4) {
    if (allowLoopback && v4[0] === 127) return null;
    if (ipv4Blocked(v4)) return "private, loopback, link-local or metadata addresses are not allowed";
    return null;
  }
  const v6 = parseIpv6(h);
  if (v6) {
    const loop = v6.slice(0, 7).every((n) => n === 0) && v6[7] === 1;
    if (allowLoopback && loop) return null;
    if (ipv6Blocked(v6)) return "private, loopback, link-local or metadata addresses are not allowed";
    return null;
  }
  if (h.includes(":")) return "invalid IPv6 host";
  return null;
}

export function allowLoopback(flag: string | undefined): boolean {
  return flag === "1" || flag === "true";
}

/** Returns a public https URL, or a reason. Never logs the URL. */
export function validaUrlWebhook(
  raw: unknown,
  opts: { allowLoopback?: boolean } = {},
): { ok: true; url: string } | { ok: false; motivo: string } {
  if (typeof raw !== "string") return { ok: false, motivo: "url must be a string" };
  const url = raw.trim();
  if (!url || url.length > MAX_URL) return { ok: false, motivo: "url must be 1-500 characters" };
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return { ok: false, motivo: "url is invalid" };
  }
  if (u.username || u.password) return { ok: false, motivo: "url must not carry credentials" };
  const loop = !!opts.allowLoopback;
  const host = u.hostname;
  const blocked = hostBlocked(host, loop);
  if (blocked) return { ok: false, motivo: blocked };
  const loopHost =
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "[::1]" ||
    host === "::1" ||
    (ipv4Octets(host)?.[0] === 127);
  if (u.protocol === "https:") return { ok: true, url: u.toString() };
  if (u.protocol === "http:" && loop && loopHost) return { ok: true, url: u.toString() };
  return { ok: false, motivo: "url must use https://" };
}

export function validaSegredoWebhook(raw: unknown): { ok: true; segredo: string | null } | { ok: false; motivo: string } {
  if (raw === undefined || raw === null || raw === "") return { ok: true, segredo: null };
  if (typeof raw !== "string") return { ok: false, motivo: "secret must be a string" };
  const s = raw.trim();
  if (!s) return { ok: true, segredo: null };
  if (s.length < 8 || s.length > 256) return { ok: false, motivo: "secret must be 8-256 characters" };
  if (/[\u0000-\u001F\u007F]/.test(s)) return { ok: false, motivo: "secret must not contain control characters" };
  return { ok: true, segredo: s };
}
