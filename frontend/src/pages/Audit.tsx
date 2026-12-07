import { Card, ErrorBox, Loading } from '../components/ui'
import { useAuth } from '../lib/auth'
import { fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

interface AuditRow {
  id: number; action: string; target: string | null; details: Record<string, unknown>
  created_at: string; actor: string | null
}

export default function Audit() {
  const { user } = useAuth()
  // the server enforces this too; hiding it here is just for UX
  const { data, error, loading } = useApi<AuditRow[]>(user?.role === 'admin' ? '/audit?limit=200' : null)
  if (user?.role !== 'admin') return <ErrorBox error="Only admins can view the audit log." />
  if (loading && !data) return <Loading />
  if (error) return <ErrorBox error={error} />

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>Audit log</h1>
          <p className="muted">Append-only: a database trigger rejects any UPDATE or DELETE, even from the app.</p>
        </div>
      </header>
      <Card>
        <table className="table compact">
          <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Target</th><th>Details</th></tr></thead>
          <tbody>{data?.map((r) => (
            <tr key={r.id} className={r.action.includes('failed') || r.action.includes('blocked') ? 'row-warn' : ''}>
              <td className="nowrap">{fmtTime(r.created_at)}</td>
              <td>{r.actor ?? <span className="muted">anonymous</span>}</td>
              <td className="mono">{r.action}</td>
              <td className="mono">{r.target}</td>
              <td className="mono small muted">{Object.keys(r.details).length ? JSON.stringify(r.details) : ''}</td>
            </tr>
          ))}</tbody>
        </table>
      </Card>
    </div>
  )
}
