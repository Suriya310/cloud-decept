// Client-side mirror of backend/api/source_classification.py (display labelling only;
// all counting/filtering is done server-side). Keep the two lists in step.
export const SYNTHETIC_SESSION_PREFIXES = ['e2e', 'debug', 'final-e2e', 'story-a'];

function ipv4ToInt(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim());
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3];
}

function inCidr(ip: string, base: string, bits: number): boolean {
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(base);
  if (a === null || b === null) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

// RFC 5737 documentation ranges: never real attacker addresses
const DOCUMENTATION_NETS: [string, number][] = [['192.0.2.0', 24], ['198.51.100.0', 24], ['203.0.113.0', 24]];

export function isSyntheticSession(sessionId?: string | null, ip?: string | null): boolean {
  const sid = (sessionId || '').toLowerCase();
  if (SYNTHETIC_SESSION_PREFIXES.some((p) => sid.startsWith(p))) return true;
  return Boolean(ip) && DOCUMENTATION_NETS.some(([b, n]) => inCidr(ip as string, b, n));
}
