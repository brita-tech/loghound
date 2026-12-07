import { useRef, useState, type DragEvent, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Card, ErrorBox } from '../components/ui'
import { api } from '../lib/api'
import { fmtNum, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

interface IngestResult {
  batch_id: number; lines: number; parsed: number; skipped: number; load_ms: number; total_ms: number
  first_event: string | null; last_event: string | null; new_alerts: number
  detections: { rule_slug: string; new_alerts: number; duration_ms: number }[]
}
interface Batch {
  id: number; filename: string; source_type: string; line_count: number; parsed_count: number
  created_at: string; uploaded_by: string | null
}

export default function Upload() {
  const [file, setFile] = useState<File | null>(null)
  const [sourceType, setSourceType] = useState<'ssh' | 'web' | 'honeypot'>('ssh')
  const [busy, setBusy] = useState(false)
  const [dragging, setDragging] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<IngestResult | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const batches = useApi<Batch[]>('/ingest/batches')

  function pick(f: File | undefined) {
    if (!f) return
    setFile(f)
    setResult(null)
    // guess the log type from the file name
    if (/cowrie|honeypot/i.test(f.name)) setSourceType('honeypot')
    else if (/access|nginx|apache|http/i.test(f.name)) setSourceType('web')
    else if (/auth|ssh|secure/i.test(f.name)) setSourceType('ssh')
  }

  function onDrop(e: DragEvent) {
    e.preventDefault()
    setDragging(false)
    pick(e.dataTransfer.files[0])
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!file) return
    const body = new FormData()
    body.append('file', file)
    body.append('source_type', sourceType)
    setBusy(true)
    setError(null)
    try {
      setResult(await api<IngestResult>('/ingest', { method: 'POST', body }))
      batches.reload()
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>Upload logs</h1>
          <p className="muted">
            Logs are parsed, bulk-loaded with PostgreSQL <code>COPY</code>, and scanned by every detection rule in one
            transaction. Try the samples: <a className="link" href="/samples/sample-auth.log" download>sample-auth.log</a>
            {' · '}<a className="link" href="/samples/sample-access.log" download>sample-access.log</a>
          </p>
        </div>
      </header>

      <div className="grid-main-side">
        <Card title="New upload">
          <form onSubmit={submit} className="stack">
            <div className={`dropzone ${dragging ? 'dragging' : ''}`}
                 onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
                 onDragLeave={() => setDragging(false)} onDrop={onDrop}
                 onClick={() => inputRef.current?.click()} role="button" tabIndex={0}
                 onKeyDown={(e) => e.key === 'Enter' && inputRef.current?.click()}>
              <input ref={inputRef} type="file" accept=".log,.txt,text/plain" hidden
                     onChange={(e) => pick(e.target.files?.[0])} />
              {file ? <><b>{file.name}</b><span className="muted">{fmtNum(file.size)} bytes</span></>
                : <><b>Drop a log file here</b><span className="muted">or click to choose (max 50 MB)</span></>}
            </div>
            <fieldset className="radio-row">
              <legend>Log format</legend>
              <label><input type="radio" checked={sourceType === 'ssh'} onChange={() => setSourceType('ssh')} />
                SSH auth log <span className="muted small">(/var/log/auth.log)</span></label>
              <label><input type="radio" checked={sourceType === 'web'} onChange={() => setSourceType('web')} />
                Web access log <span className="muted small">(nginx / Apache combined)</span></label>
              <label><input type="radio" checked={sourceType === 'honeypot'} onChange={() => setSourceType('honeypot')} />
                Honeypot log <span className="muted small">(Cowrie JSON: cowrie.json)</span></label>
            </fieldset>
            <button className="btn btn-primary" disabled={!file || busy}>{busy ? 'Processing…' : 'Upload and analyze'}</button>
            {error && <ErrorBox error={error} />}
          </form>
        </Card>

        {result && (
          <Card title="Result">
            <dl className="details">
              <div><dt>Lines read</dt><dd>{fmtNum(result.lines)}</dd></div>
              <div><dt>Parsed into events</dt><dd>{fmtNum(result.parsed)}</dd></div>
              <div><dt>Skipped (unrecognized)</dt><dd>{fmtNum(result.skipped)}</dd></div>
              <div><dt>Time range</dt><dd>{fmtTime(result.first_event)} → {fmtTime(result.last_event)}</dd></div>
              <div><dt>Bulk load</dt><dd>{fmtNum(result.load_ms)} ms</dd></div>
              <div><dt>Total incl. detection</dt><dd>{fmtNum(result.total_ms)} ms</dd></div>
            </dl>
            <table className="table compact">
              <thead><tr><th>Rule</th><th className="num">New alerts</th><th className="num">ms</th></tr></thead>
              <tbody>{result.detections.map((d) => (
                <tr key={d.rule_slug}><td>{d.rule_slug}</td><td className="num">{d.new_alerts}</td>
                  <td className="num">{d.duration_ms}</td></tr>
              ))}</tbody>
            </table>
            {result.new_alerts > 0 && (
              <Link className="btn btn-primary" to="/alerts?sort=newest">See {result.new_alerts} new alerts</Link>
            )}
          </Card>
        )}
      </div>

      <Card title="Upload history">
        <table className="table compact">
          <thead><tr><th>#</th><th>File</th><th>Type</th><th className="num">Lines</th><th className="num">Parsed</th>
            <th>Uploaded by</th><th>When</th></tr></thead>
          <tbody>{batches.data?.map((b) => (
            <tr key={b.id}><td>{b.id}</td><td className="mono">{b.filename}</td><td>{b.source_type}</td>
              <td className="num">{fmtNum(b.line_count)}</td><td className="num">{fmtNum(b.parsed_count)}</td>
              <td>{b.uploaded_by ?? <span className="muted">seed script</span>}</td><td>{fmtTime(b.created_at)}</td></tr>
          ))}</tbody>
        </table>
      </Card>
    </div>
  )
}
