import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import type { AlertStatus, Severity } from '../lib/api'
import { STATUS_LABEL, humanize } from '../lib/format'

export function Card({ title, actions, children, className = '' }:
  { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-head">
          {title && <h2>{title}</h2>}
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  )
}

export function Kpi({ label, value, hint, tone }:
  { label: string; value: ReactNode; hint?: ReactNode; tone?: 'critical' | 'serious' }) {
  return (
    <div className={`kpi ${tone ? `kpi-${tone}` : ''}`}>
      <div className="kpi-label">{label}</div>
      <div className="kpi-value">{value}</div>
      {hint && <div className="kpi-hint">{hint}</div>}
    </div>
  )
}

// Severity uses the reserved status colors, and ALWAYS pairs color with an icon
// shape + text label so it never relies on color alone (colorblind-safe).
const SEVERITY_ICON: Record<Severity, string> = { critical: '◆', high: '▲', medium: '●', low: '○' }

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`badge sev-${severity}`}>
      <span aria-hidden>{SEVERITY_ICON[severity]}</span> {humanize(severity)}
    </span>
  )
}

export function StatusBadge({ status }: { status: AlertStatus }) {
  return <span className={`badge status status-${status}`}>{STATUS_LABEL[status]}</span>
}

export function IpLink({ ip }: { ip: string | null }) {
  if (!ip) return <span className="muted">-</span>
  return <Link className="mono link" to={`/ips/${ip}`}>{ip}</Link>
}

export function Loading() {
  return <div className="state">Loading…</div>
}

export function ErrorBox({ error }: { error: string }) {
  return <div className="state state-error" role="alert">{error}</div>
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="state">{children}</div>
}

export function Pagination({ page, pageSize, total, onPage }:
  { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  return (
    <div className="pagination">
      <span className="muted">
        {total === 0 ? 'No results' : `${(page - 1) * pageSize + 1}-${Math.min(page * pageSize, total)} of ${total}`}
      </span>
      <button className="btn" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
      <button className="btn" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
    </div>
  )
}

/** Renders a JSON object (alert details) as a readable definition list. */
export function DetailsList({ details }: { details: Record<string, unknown> }) {
  return (
    <dl className="details">
      {Object.entries(details).map(([k, v]) => (
        <div key={k}>
          <dt>{humanize(k)}</dt>
          <dd className={Array.isArray(v) ? 'mono' : ''}>
            {Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v)}
          </dd>
        </div>
      ))}
    </dl>
  )
}

export function RiskBar({ score }: { score: number }) {
  const tone = score >= 70 ? 'critical' : score >= 40 ? 'serious' : score >= 20 ? 'warning' : 'low'
  return (
    <span className="risk" title={`Risk score ${score}/100`}>
      <span className="risk-track"><span className={`risk-fill risk-${tone}`} style={{ width: `${score}%` }} /></span>
      <span className="risk-num">{score}</span>
    </span>
  )
}

/** Where an alert came from: one IP, or a subnet campaign ("5.188.10.0/24 · 3 IPs"). */
export function AlertSource({ ip, network, isNetwork, ipCount }:
  { ip: string | null; network?: string | null; isNetwork?: boolean; ipCount?: number }) {
  if (!ip) return <span className="muted">-</span>
  if (!isNetwork || !network) return <IpLink ip={ip} />
  return (
    <span className="source-net">
      <Link className="mono link" to={`/events?ip=${encodeURIComponent(network)}`}
            title="All events from this network">{network}</Link>
      <span className="muted small">{ipCount ? `${ipCount} IPs` : 'network'} · busiest <IpLink ip={ip} /></span>
    </span>
  )
}
