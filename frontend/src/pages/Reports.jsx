import React, { useState, useEffect } from 'react'
import { apiGet, apiDownload } from '../api.js'
import { AttackBadge, StatusBadge, SeverityScoreBar, fmtTime, panelStyles, StatCard } from '../components/Badges.jsx'

export default function Reports({ onOpenIncident }) {
  const [report, setReport] = useState(null)
  const [incidents, setIncidents] = useState([])
  const [error, setError] = useState(null)
  const [msg, setMsg] = useState('')

  const load = async () => {
    try {
      const [r, i] = await Promise.all([apiGet('/report'), apiGet('/incidents')])
      setReport(r)
      setIncidents(i)
      setError(null)
    } catch { setError('Failed to fetch report data') }
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 3000)
    return () => clearInterval(id)
  }, [])

  const exportFile = async (path, filename) => {
    try {
      await apiDownload(path, filename)
      setMsg(`Downloaded ${filename}`)
      setTimeout(() => setMsg(''), 3000)
    } catch (e) {
      setMsg(`Export failed: ${e.message || 'could not reach backend'}`)
    }
  }

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Reports</h1>
          <div style={panelStyles.sub}>System-wide statistics and the per-incident investigation library</div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button style={panelStyles.btnGhost} onClick={() => exportFile('/report/export/pdf', 'blackhawk_report.pdf')}>Export PDF</button>
          <button style={panelStyles.btnGhost} onClick={() => exportFile('/report/export?format=markdown', 'blackhawk_report.md')}>Export Markdown</button>
          <button style={panelStyles.btnGhost} onClick={() => exportFile('/report/export?format=json', 'blackhawk_report.json')}>Export JSON</button>
        </div>
      </div>
      {error && <div style={{ ...panelStyles.errBadge, marginBottom: 16 }}>⚠ {error}</div>}
      {msg && <div style={styles.msg}>{msg}</div>}

      <div style={styles.statRow}>
        <StatCard label="Total Requests" value={report?.total_requests} color="var(--accent)" />
        <StatCard label="Total Incidents" value={report?.total_incidents} color="var(--orange)" />
        <StatCard label="Blocked IPs" value={report?.blocked_ip_count} color="var(--red)" />
        <StatCard label="Rate Limited IPs" value={report?.rate_limited_count} color="var(--yellow)" />
      </div>

      <div style={styles.twoCol}>
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Incident Statistics</div>
          {['open_incidents', 'investigating_incidents', 'contained_incidents', 'closed_incidents', 'false_positive_count'].map(k => (
            <div key={k} style={styles.statLine}>
              <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{labelFor(k)}</span>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 13, fontWeight: 700 }}>{report?.[k] ?? 0}</span>
            </div>
          ))}
        </div>
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Response Statistics</div>
          <div style={styles.statLine}><span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Block actions</span><span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700 }}>{report?.block_actions ?? 0}</span></div>
          <div style={styles.statLine}><span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Unblock actions</span><span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700 }}>{report?.unblock_actions ?? 0}</span></div>
          <div style={styles.statLine}><span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Critical alerts</span><span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: 'var(--red)' }}>{report?.critical_alerts ?? 0}</span></div>
          <div style={styles.statLine}><span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>High alerts</span><span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: 'var(--yellow)' }}>{report?.high_alerts ?? 0}</span></div>
        </div>
      </div>

      <div style={{ ...panelStyles.panel, marginTop: 20 }}>
        <div style={panelStyles.panelHead}>Investigation Library — Per-Incident Reports</div>
        {incidents.length === 0
          ? <div style={panelStyles.empty}>No incidents have been recorded yet</div>
          : (
            <table style={panelStyles.table}>
              <thead>
                <tr>{['#', 'IP', 'Attack Type', 'Status', 'Threat Score', 'Duration', 'Export (PDF/MD/JSON)'].map(h => <th key={h} style={panelStyles.th}>{h}</th>)}</tr>
              </thead>
              <tbody>
                {incidents.map(inc => (
                  <tr key={inc.id} style={panelStyles.tr}>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: 'var(--text-dim)', cursor: 'pointer' }} onClick={() => onOpenIncident?.(inc.id)}>#{inc.id}</td>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: 'var(--accent)' }}>{inc.ip}</td>
                    <td style={panelStyles.td}><AttackBadge type={inc.attack_type} /></td>
                    <td style={panelStyles.td}><StatusBadge status={inc.status} /></td>
                    <td style={panelStyles.td}><SeverityScoreBar score={inc.severity_score} /></td>
                    <td style={{ ...panelStyles.td, fontSize: 12, color: 'var(--text-dim)' }}>{fmtTime(inc.first_seen)} → {fmtTime(inc.last_seen)}</td>
                    <td style={panelStyles.td}>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button style={styles.smallBtn} onClick={() => exportFile(`/incidents/${inc.id}/export/pdf`, `incident_${inc.id}.pdf`)}>PDF</button>
                        <button style={styles.smallBtn} onClick={() => exportFile(`/incidents/${inc.id}/export?format=markdown`, `incident_${inc.id}.md`)}>MD</button>
                        <button style={styles.smallBtn} onClick={() => exportFile(`/incidents/${inc.id}/export?format=json`, `incident_${inc.id}.json`)}>JSON</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        }
      </div>
    </div>
  )
}

function labelFor(k) {
  return {
    open_incidents: 'Open', investigating_incidents: 'Investigating', contained_incidents: 'Contained',
    closed_incidents: 'Closed', false_positive_count: 'False Positive',
  }[k] || k
}

const styles = {
  msg: { background: 'rgba(0,200,255,0.08)', border: '1px solid rgba(0,200,255,0.3)', color: 'var(--accent)', borderRadius: 8, padding: '8px 14px', fontSize: 12, marginBottom: 16 },
  statRow: { display: 'flex', gap: 16, marginBottom: 20, flexWrap: 'wrap' },
  twoCol: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 },
  statLine: { display: 'flex', justifyContent: 'space-between', padding: '7px 0', borderBottom: '1px solid var(--border-dim)' },
  smallBtn: {
    background: 'var(--bg-base)', border: '1px solid var(--border)', borderRadius: 4, padding: '3px 8px',
    fontSize: 11, fontWeight: 700, color: 'var(--text-secondary)', cursor: 'pointer',
  },
}
