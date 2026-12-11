const numberFmt = new Intl.NumberFormat('en-US')
const compactFmt = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 })

export const fmtNum = (n: number | null | undefined) => (n == null ? '-' : numberFmt.format(n))
export const fmtCompact = (n: number | null | undefined) => (n == null ? '-' : compactFmt.format(n))

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return '-'
  const d = new Date(iso)
  return d.toLocaleString('en-US', {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
    // show the year only when it isn't this year (real logs can be years old)
    ...(d.getFullYear() !== new Date().getFullYear() ? { year: 'numeric' } : {}),
  })
}

// axis ticks: "Dec 3"
export function fmtDay(iso: string): string {
  return new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
}

/** "3m", "2h 5m", "4d" - human duration between two timestamps. */
export function fmtDuration(fromIso: string, toIso: string): string {
  const s = Math.max(0, Math.round((new Date(toIso).getTime() - new Date(fromIso).getTime()) / 1000))
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m ${s % 60}s`
  const h = Math.floor(m / 60)
  if (h < 48) return `${h}h ${m % 60}m`
  return `${Math.floor(h / 24)}d`
}

export function timeAgo(iso: string, now: Date = new Date()): string {
  const s = Math.round((now.getTime() - new Date(iso).getTime()) / 1000)
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  if (s < 30 * 86400) return `${Math.floor(s / 86400)}d ago`
  // "3256d ago" is unreadable; past a month, show the date instead
  return new Date(iso).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
}

export const STATUS_LABEL: Record<string, string> = {
  open: 'Open', investigating: 'Investigating', resolved: 'Resolved', false_positive: 'False positive',
}

export const EVENT_LABEL: Record<string, string> = {
  auth_success: 'Login success', auth_failure: 'Login failure',
  invalid_user: 'Invalid user', http_request: 'HTTP request',
  honeypot_login: 'Honeypot login', shell_command: 'Command typed', file_download: 'File download',
  connection: 'Honeypot connection', ssh_client: 'SSH client',
  file_write: 'File written', file_upload: 'File upload',
}

/** MITRE ATT&CK technique id -> URL, e.g. T1110.001 -> .../T1110/001/ */
export function mitreUrl(technique: string): string {
  return `https://attack.mitre.org/techniques/${technique.replace('.', '/')}/`
}

/** snake_case key -> "Sentence case" label */
export const humanize = (key: string) =>
  key.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase())

const countryNames = new Intl.DisplayNames(['en'], { type: 'region' })

/** "New York, US" / "China" (country only, e.g. from threat intel) / null */
export function fmtLocation(city: string | null | undefined, countryCode: string | null | undefined): string | null {
  if (city && countryCode) return `${city}, ${countryCode}`
  if (countryCode && countryCode !== '??') {
    try {
      return countryNames.of(countryCode.trim()) ?? countryCode
    } catch {
      return countryCode
    }
  }
  return city ?? null
}

/** 0.4 -> "0.4 s", 75 -> "1 min 15 s", 4000 -> "1 h 6 min" */
export function fmtSeconds(seconds: number): string {
  if (seconds < 10) return `${seconds.toFixed(1)} s`
  if (seconds < 60) return `${Math.round(seconds)} s`
  const m = Math.floor(seconds / 60)
  if (m < 60) return `${m} min ${Math.round(seconds % 60)} s`
  return `${Math.floor(m / 60)} h ${m % 60} min`
}
