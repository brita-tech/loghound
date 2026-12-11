import { Link, useParams } from 'react-router-dom'
import { Card, ErrorBox, IpLink, Kpi, Loading } from '../components/ui'
import type { SessionEvent, SessionRow } from '../lib/api'
import { fmtSeconds, fmtNum, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

interface Timeline { session: SessionRow; events: SessionEvent[]; truncated: boolean }

// what each step of an attack looks like on the timeline
const STEP: Record<string, { label: string; tone?: 'bad' | 'warn' | 'quiet' }> = {
  connection: { label: 'Connected', tone: 'quiet' },
  ssh_client: { label: 'SSH client', tone: 'quiet' },
  auth_failure: { label: 'Login failed' },
  honeypot_login: { label: 'Logged in', tone: 'warn' },
  shell_command: { label: 'Typed' },
  file_download: { label: 'Downloaded', tone: 'bad' },
  file_upload: { label: 'Uploaded', tone: 'bad' },
  file_write: { label: 'Wrote file' },
}

function VtVerdict({ e }: { e: SessionEvent }) {
  if (!e.sha256) return null
  if (!e.file_type) return <span className="muted small"> · file type not synced yet</span>
  return (
    <div className="tl-file">
      <span className={e.kind === 'executable' ? 'tl-exe' : 'muted'}>{e.file_type}</span>
      {e.size_bytes != null && <span className="muted"> · {fmtNum(e.size_bytes)} bytes</span>}
      {e.vt_total != null ? (
        <div className="tl-vt">
          VirusTotal: <strong>{e.vt_malicious}/{e.vt_total}</strong> engines flag it
          {e.vt_label && <> as <strong className="mono">{e.vt_label}</strong></>}
        </div>
      ) : e.vt_checked_at ? (
        <div className="tl-vt muted">VirusTotal has never seen this file</div>
      ) : null}
      <div className="mono muted small" title="SHA-256">{e.sha256}</div>
    </div>
  )
}

function Step({ e }: { e: SessionEvent }) {
  const step = STEP[e.event_type] ?? { label: e.event_type }
  // everything below is attacker-controlled: rendered as text, never as HTML
  let body
  switch (e.event_type) {
    case 'connection': body = <span className="muted">New connection</span>; break
    case 'ssh_client': body = <code>{e.user_agent}</code>; break
    case 'auth_failure':
    case 'honeypot_login': body = <code>{e.username} / {e.password}</code>; break
    case 'shell_command': body = <code className="tl-cmd">{e.command}</code>; break
    default: body = <><code>{e.command}</code><VtVerdict e={e} /></>
  }
  return (
    <li className={`tl-step ${step.tone ? `tl-${step.tone}` : ''}`}>
      <span className="tl-time mono" title={fmtTime(e.event_time)}>+{fmtSeconds(e.offset_s)}</span>
      <span className="tl-label">{step.label}</span>
      <div className="tl-body">{body}</div>
    </li>
  )
}

export default function SessionDetail() {
  const { id } = useParams()
  const { data, error, loading } = useApi<Timeline>(`/sessions/${id}`)
  if (error) return <div className="page"><ErrorBox error={error} /></div>
  if (loading || !data) return <div className="page"><Loading /></div>
  const s = data.session

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <Link to="/sessions" className="muted small">← All sessions</Link>
          <h1>Session <span className="mono">{s.session_id}</span></h1>
          <p className="muted">
            {s.protocol === 'telnet' ? 'Telnet' : 'SSH'} from <IpLink ip={s.ip} /> · {fmtTime(s.started_at)}
            {s.client && <> · <span className="mono">{s.client}</span></>}
          </p>
        </div>
        {s.malware && <span className="badge sev-high">▲ Dropped malware</span>}
      </header>

      <div className="kpi-row">
        <Kpi label="Duration" value={fmtSeconds(s.duration_s)} />
        <Kpi label="Failed logins" value={fmtNum(s.failed_logins)} />
        <Kpi label="Logged in as" value={s.login_username ? <span className="mono">{s.login_username}</span> : '-'}
             hint={s.login_password != null ? <>password <span className="mono">{s.login_password}</span></> : undefined} />
        <Kpi label="Commands" value={fmtNum(s.commands)} />
        <Kpi label="Files" value={fmtNum(s.files)} tone={s.malware ? 'serious' : undefined} />
      </div>

      <Card title="What happened, in order">
        <ol className="timeline">
          {data.events.map((e) => <Step key={e.id} e={e} />)}
        </ol>
        {data.truncated && <p className="muted small">Showing the first 2,000 events of this session.</p>}
      </Card>
    </div>
  )
}
