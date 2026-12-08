import { useEffect, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Card, Empty, ErrorBox, IpLink, Loading } from '../components/ui'
import { api, qs, type EventRow } from '../lib/api'
import { EVENT_LABEL, fmtTime } from '../lib/format'

interface EventPage { items: EventRow[]; next_cursor: { before_time: string; before_id: number } | null }

const FIELDS = ['ip', 'username', 'event_type', 'path', 'status_min'] as const

export default function Events() {
  const [params, setParams] = useSearchParams()
  const [form, setForm] = useState(() => Object.fromEntries(FIELDS.map((f) => [f, params.get(f) ?? ''])))
  const [rows, setRows] = useState<EventRow[]>([])
  const [cursor, setCursor] = useState<EventPage['next_cursor']>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const filterQs = qs(Object.fromEntries(FIELDS.map((f) => [f, params.get(f)])))

  // new filters -> start over from the newest event
  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)
    api<EventPage>(`/events${filterQs}`)
      .then((p) => { if (!cancelled) { setRows(p.items); setCursor(p.next_cursor) } })
      .catch((e: Error) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false))
    return () => { cancelled = true }
  }, [filterQs])

  async function loadMore() {
    if (!cursor) return
    setLoading(true)
    try {
      // keyset pagination: ask for rows older than the last one we have
      const sep = filterQs ? '&' : '?'
      const p = await api<EventPage>(`/events${filterQs}${sep}${qs(cursor).slice(1)}`)
      setRows((r) => [...r, ...p.items])
      setCursor(p.next_cursor)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    const next = new URLSearchParams()
    for (const f of FIELDS) if (form[f]) next.set(f, form[f])
    setParams(next)
  }

  const field = (name: (typeof FIELDS)[number]) => ({
    value: form[name],
    onChange: (e: { target: { value: string } }) => setForm({ ...form, [name]: e.target.value }),
  })

  return (
    <div className="page">
      <header className="page-head"><h1>Event explorer</h1></header>

      <form className="filters" onSubmit={submit}>
        <input placeholder="IP or CIDR (e.g. 185.220.0.0/16)" {...field('ip')} aria-label="IP or CIDR" />
        <input placeholder="Username" {...field('username')} aria-label="Username" />
        <select {...field('event_type')} aria-label="Event type">
          <option value="">Any type</option>
          {Object.entries(EVENT_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <input placeholder="Path contains…" {...field('path')} aria-label="Path contains" />
        <select {...field('status_min')} aria-label="HTTP status">
          <option value="">Any HTTP status</option>
          <option value="400">4xx and 5xx</option>
          <option value="500">5xx only</option>
        </select>
        <button className="btn btn-primary">Search</button>
        <button type="button" className="btn btn-ghost"
                onClick={() => { setForm(Object.fromEntries(FIELDS.map((f) => [f, '']))); setParams({}) }}>
          Clear
        </button>
        {/* a plain link: the browser streams the file straight to disk and the
            session cookie goes along automatically (same origin) */}
        <a className="btn export-btn" href={`/api/events/export.csv${filterQs}`} download
           title="Download every event matching these filters (up to 500,000 rows)">
          Export CSV
        </a>
      </form>

      <Card>
        {error ? <ErrorBox error={error} /> : loading && rows.length === 0 ? <Loading /> : rows.length === 0 ? (
          <Empty>No events match.</Empty>
        ) : (
          <>
            <table className="table compact">
              <thead>
                <tr><th>Time</th><th>Type</th><th>Source IP</th><th>User</th><th>Request</th><th className="num">Status</th></tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.id} className={`ev-${e.event_type}`} title={e.raw}>
                    <td className="nowrap">{fmtTime(e.event_time)}</td>
                    <td className="nowrap">{EVENT_LABEL[e.event_type]}</td>
                    <td><IpLink ip={e.src_ip} /></td>
                    <td className="mono">{e.username ?? ''}</td>
                    <td className="mono truncate">{e.http_method ? `${e.http_method} ${e.http_path}` : e.command ?? (e.password != null ? `password: ${e.password}` : e.event_type === 'ssh_client' ? e.user_agent ?? '' : '')}</td>
                    <td className="num">{e.http_status ?? ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="pagination">
              <span className="muted">{rows.length} events shown</span>
              {cursor && <button className="btn" onClick={loadMore} disabled={loading}>{loading ? 'Loading…' : 'Load more'}</button>}
            </div>
          </>
        )}
      </Card>
    </div>
  )
}
