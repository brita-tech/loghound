import { useEffect, useState, type FormEvent } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Card, Empty, ErrorBox, IpLink, Loading } from '../components/ui'
import { api, qs, type SessionRow } from '../lib/api'
import { fmtSeconds, fmtNum, fmtTime } from '../lib/format'

interface SessionPage { items: SessionRow[]; next_cursor: { before_time: string; before_id: string } | null }

const ACTIVITY: Record<string, string> = {
  commands: 'Typed commands',
  malware: 'Dropped malware',
  files: 'Transferred files',
  login: 'Logged in',
  all: 'All connections',
}

export default function Sessions() {
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const activity = params.get('activity') ?? 'commands'
  const [ip, setIp] = useState(params.get('ip') ?? '')
  const [rows, setRows] = useState<SessionRow[]>([])
  const [cursor, setCursor] = useState<SessionPage['next_cursor']>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const filterQs = qs({ activity, ip: params.get('ip'), protocol: params.get('protocol') })

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)
    api<SessionPage>(`/sessions${filterQs}`)
      .then((p) => { if (!cancelled) { setRows(p.items); setCursor(p.next_cursor) } })
      .catch((e: Error) => !cancelled && setError(e.message))
      .finally(() => !cancelled && setLoading(false))
    return () => { cancelled = true }
  }, [filterQs])

  async function loadMore() {
    if (!cursor) return
    setLoading(true)
    try {
      const p = await api<SessionPage>(`/sessions${filterQs}&${qs(cursor).slice(1)}`)
      setRows((r) => [...r, ...p.items])
      setCursor(p.next_cursor)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  function set(key: string, value: string) {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setParams(next)
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    set('ip', ip.trim())
  }

  return (
    <div className="page">
      <header className="page-head">
        <h1>Honeypot sessions</h1>
        <p className="muted">One row per connection to the fake SSH/Telnet server. Open one to replay what the bot did.</p>
      </header>

      <form className="filters" onSubmit={submit}>
        <select value={activity} onChange={(e) => set('activity', e.target.value)} aria-label="Activity">
          {Object.entries(ACTIVITY).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select value={params.get('protocol') ?? ''} onChange={(e) => set('protocol', e.target.value)} aria-label="Protocol">
          <option value="">SSH and Telnet</option>
          <option value="ssh">SSH only</option>
          <option value="telnet">Telnet only</option>
        </select>
        <input placeholder="IP or CIDR" value={ip} onChange={(e) => setIp(e.target.value)} aria-label="IP or CIDR" />
        <button className="btn btn-primary">Search</button>
        {(params.get('ip') || params.get('protocol')) && (
          <button type="button" className="btn btn-ghost"
                  onClick={() => { setIp(''); setParams(activity === 'commands' ? {} : { activity }) }}>Clear</button>
        )}
      </form>

      <Card>
        {error ? <ErrorBox error={error} /> : loading && rows.length === 0 ? <Loading /> : rows.length === 0 ? (
          <Empty>No sessions match.</Empty>
        ) : (
          <>
            <table className="table compact clickable">
              <thead>
                <tr>
                  <th>Started</th><th>Source IP</th><th>Protocol</th><th>Logged in as</th>
                  <th className="num">Failed logins</th><th className="num">Commands</th>
                  <th className="num">Files</th><th className="num">Duration</th><th />
                </tr>
              </thead>
              <tbody>
                {rows.map((s) => (
                  <tr key={s.session_id} onClick={() => navigate(`/sessions/${s.session_id}`)}>
                    <td className="nowrap">{fmtTime(s.started_at)}</td>
                    <td onClick={(e) => e.stopPropagation()}><IpLink ip={s.ip} /></td>
                    <td className="nowrap">{s.protocol === 'telnet' ? 'Telnet' : 'SSH'}
                      {s.client && <span className="muted small mono"> {s.client.replace(/^SSH-2\.0-/, '')}</span>}
                    </td>
                    {/* attacker-supplied strings: rendered as text, never HTML */}
                    <td className="mono truncate">{s.login_username ? `${s.login_username} / ${s.login_password ?? ''}` : <span className="muted">-</span>}</td>
                    <td className="num">{fmtNum(s.failed_logins)}</td>
                    <td className="num">{fmtNum(s.commands)}</td>
                    <td className="num">{fmtNum(s.files)}</td>
                    <td className="num nowrap">{fmtSeconds(s.duration_s)}</td>
                    <td>{s.malware && <span className="badge sev-high" title="Brought an executable onto the box">▲ Malware</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="pagination">
              <span className="muted">{rows.length} sessions shown</span>
              {cursor && <button className="btn" onClick={loadMore} disabled={loading}>{loading ? 'Loading…' : 'Load more'}</button>}
            </div>
          </>
        )}
      </Card>
    </div>
  )
}
