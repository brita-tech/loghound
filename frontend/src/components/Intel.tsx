import { useState } from 'react'
import { api, type Intel } from '../lib/api'
import { fmtLocation, fmtNum, fmtTime, timeAgo } from '../lib/format'
import { Card } from './ui'

/** AbuseIPDB confidence 0-100, colored with the reserved status palette and
 *  always labeled (never color alone). */
export function AbuseBadge({ score }: { score: number | null | undefined }) {
  if (score == null) return <span className="muted small">not checked</span>
  const tone = score >= 75 ? 'critical' : score >= 25 ? 'high' : score > 0 ? 'medium' : 'low'
  const label = score >= 75 ? 'Known bad' : score >= 25 ? 'Suspicious' : score > 0 ? 'Some reports' : 'Clean'
  return (
    <span className={`badge sev-${tone}`} title={`AbuseIPDB confidence ${score}%`}>
      {label} · {score}%
    </span>
  )
}

/** Threat intel panel for one IP. `onChange` lets the page update after a lookup. */
export function IntelCard({ ip, intel, isPrivate, compact = false, onChange }: {
  ip: string
  intel: Intel | null
  isPrivate?: boolean
  compact?: boolean
  onChange?: (intel: Intel) => void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function check() {
    setBusy(true)
    setError(null)
    try {
      onChange?.(await api<Intel>(`/intel/${encodeURIComponent(ip)}?refresh=true`))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const link = (
    <a className="link small" href={`https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`}
       target="_blank" rel="noreferrer">View on AbuseIPDB ↗</a>
  )

  return (
    <Card title="Threat intelligence" actions={!isPrivate && link}>
      {isPrivate ? (
        <p className="muted small">Private/internal address: not looked up.</p>
      ) : !intel ? (
        <div className="stack-sm">
          <p className="muted small">This IP hasn't been checked against AbuseIPDB yet.</p>
          <button className="btn" onClick={check} disabled={busy}>{busy ? 'Checking…' : 'Check reputation'}</button>
        </div>
      ) : (
        <>
          <div className="intel-score">
            <AbuseBadge score={intel.abuse_confidence} />
            <span className="muted small">
              {fmtNum(intel.total_reports)} reports from {fmtNum(intel.distinct_reporters)} organisations
            </span>
          </div>
          {!compact && (
            <dl className="details intel-details">
              <div><dt>Country</dt><dd>{fmtLocation(null, intel.country_code) ?? '-'}</dd></div>
              <div><dt>Network (ISP)</dt><dd>{intel.isp ?? '-'}</dd></div>
              <div><dt>Usage type</dt><dd>{intel.usage_type ?? '-'}</dd></div>
              <div><dt>Tor exit node</dt><dd>{intel.is_tor ? 'Yes' : 'No'}</dd></div>
              <div><dt>Last reported</dt><dd>{intel.last_reported_at ? fmtTime(intel.last_reported_at) : 'Never'}</dd></div>
            </dl>
          )}
          <div className="row gap small muted">
            Checked {timeAgo(intel.checked_at)}{intel.stale && ' (stale)'}
            {intel.stale && <button className="btn btn-ghost" onClick={check} disabled={busy}>Refresh</button>}
          </div>
        </>
      )}
      {error && <div className="state-error form-error">{error}</div>}
    </Card>
  )
}
