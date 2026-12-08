/**
 * Dashboard settings saved by the Settings page (localStorage 'clouddecept_settings').
 * The refresh interval drives Header polling of /stats; the server caches /stats for 60 s,
 * so intervals below that re-read the cached answer rather than new data.
 */
export const SETTINGS_KEY = 'clouddecept_settings';
export const SETTINGS_EVENT = 'clouddecept-settings-changed';
export const DEFAULT_REFRESH_SECONDS = 30;
const ALLOWED = new Set([5, 10, 30, 60, 300]);

export function getRefreshSeconds(): number {
  if (typeof window === 'undefined') return DEFAULT_REFRESH_SECONDS;
  try {
    const raw = window.localStorage.getItem(SETTINGS_KEY);
    const n = raw ? Number(JSON.parse(raw).refreshInterval) : NaN;
    return ALLOWED.has(n) ? n : DEFAULT_REFRESH_SECONDS;
  } catch {
    return DEFAULT_REFRESH_SECONDS;
  }
}

export function notifySettingsChanged() {
  if (typeof window !== 'undefined') window.dispatchEvent(new Event(SETTINGS_EVENT));
}
