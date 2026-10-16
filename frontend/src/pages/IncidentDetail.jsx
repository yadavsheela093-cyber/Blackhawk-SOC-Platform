import React, { useState, useEffect } from 'react'
import { apiGet, apiPost, apiDownload } from '../api.js'
import { AttackBadge, StatusBadge, SeverityBadge, SeverityScoreBar, fmtTime, panelStyles } from '../components/Badges.jsx'

const STATUS_OPTIONS = ['OPEN', 'INVESTIGATING', 'CONTAINED', 'CLOSED', 'FALSE_POSITIVE']
const EVENT_COLORS = { ALERT: '#ffb300', RESPONSE: '#ff3d5a', NOTE: '#00c8ff' }

export default function IncidentDetail({ incidentId, onBack }) {
  const [detail, setDetail] = useState(null)
  const [error, setError] = useState(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState('')

  const load = async () => {
    try {
      const d = await apiGet(`/incidents/${incidentId}`)
      setDetail(d)
      setError(null)
    } catch (e) {
      setError(e.message || 'Failed to load incident')
    }
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 2000)
    return () => clearInterval(id)
  }, [incidentId])

  const setStatus = async (status) => {
    setBusy(true)
    try {
      await apiPost(`/incidents/${incidentId}/status`, { status })
      setMsg(`Status updated to ${status}`)
      await load()
    } catch (e) {
      setMsg(e.message)
    } finally {
      setBusy(false)
    }
  }

  const submitNote = async () => {
    if (!note.trim()) return
    setBusy(true)
    try {
      await apiPost(`/incidents/${incidentId}/notes`, { note })
      setNote('')
      await load()
    } catch (e) {
      setMsg(e.message)
    } finally {
      setBusy(false)
    }
  }

  const blockIp = async () => {
    setBusy(true)
    try {
      await apiPost('/response/block', { ip: detail.ip, reason: `Manual block from incident #${incidentId}` })
      await apiPost(`/incidents/${incidentId}/status`, { status: 'CONTAINED', note: 'IP blocked by analyst' })
      setMsg(`Blocked ${detail.ip} and marked incident CONTAINED`)
      await load()
    } catch (e) {
      setMsg(e.message)
    } finally {
      setBusy(false)
    }
  }

  const preserveEvidence = async () => {
    setBusy(true)
    try {
      await apiPost('/response/preserve-evidence', { incident_id: incidentId })
      setMsg('Evidence preserved and logged to audit trail')
      await load()
    } catch (e) { setMsg(e.message) }
    finally { setBusy(false) }
  }

  const generateIoc = async () => {
    setBusy(true)
    try {
      await apiPost('/response/generate-ioc', { incident_id: incidentId })
      setMsg('IOC generated and logged')
      await load()
    } catch (e) { setMsg(e.message) }
    finally { setBusy(false) }
  }

  const escalate = async () => {
    setBusy(true)
    try {
      await apiPost('/response/escalate', { incident_id: incidentId, note: `Escalated from incident #${incidentId}` })
      setMsg('Escalated to senior analyst')
      await load()
    } catch (e) { setMsg(e.message) }
    finally { setBusy(false) }
  }

  const exportFile = async (path, filename) => {
    try {
      await apiDownload(path, filename)
      setMsg(`Downloaded ${filename}`)
    } catch (e) {
      setMsg(`Export failed: ${e.message || 'could not reach backend'}`)
    }
  }

  if (error) return <div style={panelStyles.errBadge}>⚠ {error}</div>
  if (!detail) return <div style={panelStyles.empty}>Loading incident...</div>

  return (
    <div>
      <button onClick={onBack} style={styles.backBtn}>← Back to Incidents</button>

      <div style={styles.header}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <h1 style={panelStyles.h1}>Incident #{detail.id}</h1>
            <AttackBadge type={detail.attack_type} />
            <StatusBadge status={detail.status} />
          </div>
          <div style={panelStyles.sub}>
            Source IP <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent)' }}>{detail.ip}</span>
            {' · '}First seen {fmtTime(detail.first_seen)} · Last seen {fmtTime(detail.last_seen)}
          </div>
        </div>
        <SeverityScoreBar score={detail.severity_score} />
      </div>

      {msg && <div style={styles.msg}>{msg}</div>}

      {/* Executive Summary */}
      <div style={{ ...panelStyles.panel, marginBottom: 16 }}>
        <div style={panelStyles.panelHead}>Executive Summary</div>
        <div style={{ fontSize: 14, color: 'var(--text-primary)', lineHeight: 1.6 }}>{detail.executive_summary}</div>
      </div>

      <div style={styles.twoCol}>
        {/* IOC Panel */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>IOC Details</div>
          <IocRow label="Observed IP" value={detail.ioc.observed_ip} mono />
          <IocRow label="Attack Type" value={detail.ioc.attack_type.replace(/_/g, ' ')} />
          <IocRow label="Target Endpoint(s)" value={detail.ioc.target_endpoints.join(', ')} mono />
          <IocRow label="Request Count" value={detail.ioc.request_count} />
          <IocRow label="First Seen" value={fmtTime(detail.ioc.first_seen)} />
          <IocRow label="Last Seen" value={fmtTime(detail.ioc.last_seen)} />
          <IocRow label="Triggered Rules" value={detail.ioc.triggered_rules.join(', ')} />
        </div>

        {/* Recommended Actions */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Recommended Next Actions</div>
          <ul style={styles.actionList}>
            {detail.recommended_actions.map((a, i) => <li key={i} style={styles.actionItem}>{a}</li>)}
          </ul>
        </div>
      </div>

      {/* Timeline */}
      <div style={{ ...panelStyles.panel, marginTop: 16 }}>
        <div style={panelStyles.panelHead}>Attack Timeline</div>
        {detail.timeline.length === 0
          ? <div style={panelStyles.empty}>No timeline events yet</div>
          : (
            <div style={styles.timeline}>
              {detail.timeline.map((t, i) => (
                <div key={i} style={styles.timelineRow}>
                  <span style={{ ...styles.timelineDot, background: EVENT_COLORS[t.type] || '#7a8fa8' }} />
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <span style={{ fontSize: 11, fontWeight: 700, color: EVENT_COLORS[t.type] || '#7a8fa8', letterSpacing: '0.05em' }}>{t.type}</span>
                      <span style={{ fontSize: 13, fontWeight: 600 }}>{t.label}</span>
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 2 }}>{t.detail}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-dim)', marginTop: 2 }}>{fmtTime(t.timestamp)}{t.actor ? ` · ${t.actor}` : ''}</div>
                  </div>
                </div>
              ))}
            </div>
          )
        }
      </div>

      {/* Related Logs */}
      <div style={{ ...panelStyles.panel, marginTop: 16 }}>
        <div style={panelStyles.panelHead}>Related Logs ({detail.related_logs.length})</div>
        {detail.related_logs.length === 0
          ? <div style={panelStyles.empty}>No request logs linked yet</div>
          : (
            <div style={{ maxHeight: 260, overflowY: 'auto' }}>
              <table style={panelStyles.table}>
                <thead>
                  <tr>{['Time', 'Method', 'Endpoint', 'Status', 'Response'].map(h => <th key={h} style={panelStyles.th}>{h}</th>)}</tr>
                </thead>
                <tbody>
                  {detail.related_logs.map(l => (
                    <tr key={l.id} style={panelStyles.tr}>
                      <td style={{ ...panelStyles.td, fontSize: 11, color: 'var(--text-dim)' }}>{fmtTime(l.timestamp)}</td>
                      <td style={panelStyles.td}>{l.method}</td>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', fontSize: 12 }}>{l.endpoint}</td>
                      <td style={panelStyles.td}>{l.status_code}</td>
                      <td style={{ ...panelStyles.td, fontSize: 12, color: 'var(--text-secondary)' }}>{l.response_taken !== 'NONE' ? l.response_taken : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </div>

      {/* Related Incidents */}
      {detail.related_incidents.length > 0 && (
        <div style={{ ...panelStyles.panel, marginTop: 16 }}>
          <div style={panelStyles.panelHead}>Related Incidents (same source IP)</div>
          {detail.related_incidents.map(r => (
            <div key={r.id} style={{ display: 'flex', gap: 10, alignItems: 'center', padding: '6px 0', borderBottom: '1px solid var(--border-dim)' }}>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-dim)' }}>#{r.id}</span>
              <AttackBadge type={r.attack_type} />
              <StatusBadge status={r.status} />
              <span style={{ fontSize: 11, color: 'var(--text-dim)' }}>{fmtTime(r.created_at)}</span>
            </div>
          ))}
        </div>
      )}

      {/* Investigation Notes */}
      <div style={{ ...panelStyles.panel, marginTop: 16 }}>
        <div style={panelStyles.panelHead}>Investigation Notes</div>
        {detail.notes.length === 0 && <div style={panelStyles.empty}>No notes yet</div>}
        {detail.notes.map(n => (
          <div key={n.id} style={{ padding: '8px 0', borderBottom: '1px solid var(--border-dim)' }}>
            <div style={{ fontSize: 12, color: 'var(--text-dim)' }}>{n.author} · {fmtTime(n.created_at)}</div>
            <div style={{ fontSize: 13, marginTop: 2 }}>{n.note}</div>
          </div>
        ))}
        <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
          <input style={{ ...panelStyles.input, flex: 1 }} placeholder="Add an investigation note..." value={note}
                 onChange={e => setNote(e.target.value)} onKeyDown={e => e.key === 'Enter' && submitNote()} />
          <button style={panelStyles.btn} disabled={busy} onClick={submitNote}>Add Note</button>
        </div>
      </div>

      {/* Response Actions */}
      <div style={{ ...panelStyles.panel, marginTop: 16, marginBottom: 30 }}>
        <div style={panelStyles.panelHead}>Response Actions</div>
        <div style={styles.actionsRow}>
          {STATUS_OPTIONS.map(s => (
            <button key={s} disabled={busy || detail.status === s} onClick={() => setStatus(s)}
                    style={{ ...panelStyles.btnGhost, ...(detail.status === s ? { opacity: 0.4, cursor: 'default' } : {}) }}>
              Mark {s.replace(/_/g, ' ')}
            </button>
          ))}
          <button disabled={busy} onClick={blockIp} style={panelStyles.btnDanger}>Block {detail.ip}</button>
          <button disabled={busy} onClick={escalate} style={panelStyles.btnGhost}>↑ Escalate</button>
          <button disabled={busy} onClick={preserveEvidence} style={panelStyles.btnGhost}>📋 Preserve Evidence</button>
          <button disabled={busy} onClick={generateIoc} style={panelStyles.btnGhost}>⊕ Generate IOC</button>
          <button style={panelStyles.btnGhost} onClick={() => exportFile(`/incidents/${incidentId}/export/pdf`, `incident_${incidentId}.pdf`)}>
            Export PDF
          </button>
          <button style={panelStyles.btnGhost} onClick={() => exportFile(`/incidents/${incidentId}/export?format=markdown`, `incident_${incidentId}.md`)}>
            Export MD
          </button>
          <button style={panelStyles.btnGhost} onClick={() => exportFile(`/incidents/${incidentId}/export?format=json`, `incident_${incidentId}.json`)}>
            Export JSON
          </button>
        </div>
      </div>
    </div>
  )
}

function IocRow({ label, value, mono }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, padding: '6px 0', borderBottom: '1px solid var(--border-dim)' }}>
      <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{label}</span>
      <span style={{ fontSize: 12, fontFamily: mono ? 'var(--font-mono)' : 'inherit', color: 'var(--text-primary)', textAlign: 'right', wordBreak: 'break-word' }}>{value}</span>
    </div>
  )
}

const styles = {
  backBtn: { background: 'none', border: 'none', color: 'var(--text-secondary)', fontSize: 13, cursor: 'pointer', marginBottom: 16, padding: 0 },
  header: { display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 16, flexWrap: 'wrap', gap: 12 },
  msg: { background: 'rgba(0,200,255,0.08)', border: '1px solid rgba(0,200,255,0.3)', color: 'var(--accent)', borderRadius: 8, padding: '8px 14px', fontSize: 12, marginBottom: 16 },
  twoCol: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 },
  actionList: { listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 8 },
  actionItem: { fontSize: 13, color: 'var(--text-secondary)', paddingLeft: 14, borderLeft: '2px solid var(--accent)' },
  timeline: { display: 'flex', flexDirection: 'column', gap: 14 },
  timelineRow: { display: 'flex', gap: 12, alignItems: 'flex-start' },
  timelineDot: { width: 10, height: 10, borderRadius: '50%', marginTop: 4, flexShrink: 0 },
  actionsRow: { display: 'flex', gap: 8, flexWrap: 'wrap' },
}
