// Thin fetch wrapper. The session lives in an httpOnly cookie, so there is no
// token to store or attach here - the browser sends it automatically.

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

export const UNAUTHORIZED_EVENT = 'loghound:unauthorized'

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const isForm = init.body instanceof FormData
  const res = await fetch(`/api${path}`, {
    credentials: 'same-origin',
    ...init,
    headers: isForm ? init.headers : { 'Content-Type': 'application/json', ...init.headers },
  })
  if (res.status === 401 && !path.startsWith('/auth/')) {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
  }
  if (!res.ok) {
    let message = res.statusText
    try {
      const body = await res.json()
      message = typeof body.detail === 'string' ? body.detail : 'Invalid request'
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, message)
  }
  return res.status === 204 ? (undefined as T) : res.json()
}

export const post = <T>(path: string, body: unknown) =>
  api<T>(path, { method: 'POST', body: JSON.stringify(body) })
export const patch = <T>(path: string, body: unknown) =>
  api<T>(path, { method: 'PATCH', body: JSON.stringify(body) })

/** Build a query string, skipping empty values. */
export function qs(params: Record<string, string | number | undefined | null>): string {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v))
  }
  const s = p.toString()
  return s ? `?${s}` : ''
}

// ---- shared types -----------------------------------------------------------
export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type AlertStatus = 'open' | 'investigating' | 'resolved' | 'false_positive'

export interface User {
  id: number
  username: string
  role: 'admin' | 'analyst'
}

export interface AlertRow {
  id: number
  status: AlertStatus
  src_ip: string | null
  username: string | null
  first_seen: string
  last_seen: string
  event_count: number
  rule_slug: string
  rule_name: string
  severity: Severity
  mitre_technique: string
  assigned_to: string | null
  src_network?: string | null
  is_network?: boolean
  ip_count?: number | null
}

export interface EventRow {
  id: number
  event_time: string
  event_type: string
  src_ip: string
  username: string | null
  http_method: string | null
  http_path: string | null
  http_status: number | null
  user_agent?: string | null   // web: browser User-Agent; honeypot ssh_client: SSH banner
  raw: string
  command?: string | null
  password?: string | null
}

export interface Intel {
  ip: string
  abuse_confidence: number | null
  total_reports: number | null
  distinct_reporters: number | null
  country_code: string | null
  isp: string | null
  domain: string | null
  usage_type: string | null
  is_tor: boolean | null
  last_reported_at: string | null
  checked_at: string
  stale: boolean
}
