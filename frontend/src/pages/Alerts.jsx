import React, { useState, useEffect } from 'react'
import { apiGet } from '../api.js'
import { AttackBadge, SeverityBadge, SeverityScoreBar, fmtTime, timeAgo, panelStyles } from '../components/Badges.jsx'

const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

export default function Alerts({ goToIncident }) {
  const [alerts, setAlerts]   = useState([])
  const [filter, setFilter]   = useState('ALL')
  const [search, setSearch]   = useState('')
  const [error, setError]     = useState(null)

  const load = async () => {
    try {
      const data = await apiGet('/alerts')
      setAlerts(data)
      setError(null)
    } catch { setError('Failed to load alerts') }
  }

  useEffect(() => { load(); const id = setInterval(load, 2000); return () => clearInterval(id) }, [])

  const FILTERS = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
  const filtered = alerts
    .filter(a => filter === 'ALL' || a.severity === filter)
    .filter(a => !search || a.ip.includes(search) || a.attack_type.includes(search) || a.reason?.toLowerCase().includes(search.toLowerCase()))
    .sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9))

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
  alerts.forEach(a => { if (counts[a.severity] !== undefined) counts[a.severity]++ })

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Alert Feed</h1>
          <div style={panelStyles.sub}>
            {alerts.length} total · {counts.CRITICAL} critical · {counts.HIGH} high
          </div>
        </div>
        {error && <div style={panelStyles.errBadge}>⚠ {error}</div>}
      </div>

      {/* Severity summary cards */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 18, flexWrap: 'wrap' }}>
        {Object.entries(counts).map(([sev, cnt]) => {
          const COLORS = { CRITICAL: '#ff3d5a', HIGH: '#ff7700', MEDIUM: '#ffb300', LOW: '#00e676' }
          return (
            <div key={sev} onClick={() => setFilter(f => f === sev ? 'ALL' : sev)}
                 style={{
                   background: filter === sev ? `${COLORS[sev]}20` : 'var(--bg-panel)',
                   border: `1px solid ${filter === sev ? COLORS[sev] : 'var(--border)'}`,
                   borderRadius: 10, padding: '12px 18px', cursor: 'pointer', minWidth: 100, textAlign: 'center',
                 }}>
              <div style={{ fontSize: 22, fontWeight: 800, color: COLORS[sev], fontFamily: 'var(--font-mono)' }}>{cnt}</div>
              <div style={{ fontSize: 10, color: 'var(--text-secondary)', fontWeight: 700, marginTop: 2 }}>{sev}</div>
            </div>
          )
        })}
        <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center' }}>
          <input style={{ ...panelStyles.input, width: 200 }} placeholder="Filter IP / type / reason…"
                 value={search} onChange={e => setSearch(e.target.value)} />
        </div>
      </div>

      {/* Filter tabs */}
      <div style={{ display: 'flex', gap: 6, marginBottom: 16 }}>
        {FILTERS.map(f => (
          <button key={f} onClick={() => setFilter(f)} style={{
            ...panelStyles.btnGhost,
            ...(filter === f ? { background: 'var(--accent-dim)', borderColor: 'var(--accent)', color: 'var(--accent)' } : {}),
            padding: '5px 14px', fontSize: 12,
          }}>{f}</button>
        ))}
      </div>

      {/* Alert table */}
      <div style={panelStyles.panel}>
        {filtered.length === 0
          ? <div style={panelStyles.empty}>No alerts match the current filter</div>
          : (
            <table style={panelStyles.table}>
              <thead>
                <tr>
                  {['#', 'Severity', 'Attack Type', 'Source IP', 'Threat Score', 'Hits', 'Reason', 'Last Seen'].map(h => (
                    <th key={h} style={panelStyles.th}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filtered.map(a => (
                  <tr key={a.id}
                      style={{ ...panelStyles.trClickable }}
                      onClick={() => a.incident_id && goToIncident?.(a.incident_id)}>
                    <td style={{ ...panelStyles.td, color: 'var(--text-dim)', fontSize: 11, fontFamily: 'var(--font-mono)' }}>#{a.id}</td>
                    <td style={panelStyles.td}><SeverityBadge severity={a.severity} /></td>
                    <td style={panelStyles.td}><AttackBadge type={a.attack_type} /></td>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: 'var(--accent)', fontSize: 12 }}>{a.ip}</td>
                    <td style={panelStyles.td}><SeverityScoreBar score={a.threat_score} /></td>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', fontSize: 12 }}>{a.count || 1}</td>
                    <td style={{ ...panelStyles.td, fontSize: 12, color: 'var(--text-secondary)', maxWidth: 280 }}>
                      <span title={a.reason}>{a.reason?.length > 80 ? a.reason.slice(0, 80) + '…' : a.reason}</span>
                    </td>
                    <td style={{ ...panelStyles.td, fontSize: 11, color: 'var(--text-dim)', whiteSpace: 'nowrap' }}>
                      {timeAgo(a.last_seen || a.timestamp)}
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
