import React, { useState, useEffect } from 'react'
import { apiGet } from '../api.js'
import { panelStyles, fmtTime } from '../components/Badges.jsx'

const ACTION_COLORS = {
  LOGIN: '#00e676', AUTO_BLOCK: '#ff3d5a', AUTO_BLOCKED: '#ff3d5a', BLOCK: '#ff3d5a',
  UNBLOCK: '#00c8ff', RATE_LIMIT: '#ffb300', AUTO_RATE_LIMITED: '#ffb300', RATE_LIMIT_REMOVE: '#00c8ff',
  STATUS_CHANGE: '#bf6fff', NOTE_ADDED: '#00c8ff', MONITORING_INCREASED: '#ffb300',
  ALERT_RAISED: '#7a8fa8', SETTINGS_UPDATE: '#7a8fa8',
}

export default function AuditLog() {
  const [logs, setLogs] = useState([])
  const [filter, setFilter] = useState('ALL')
  const [error, setError] = useState(null)

  const load = async () => {
    try {
      setLogs(await apiGet('/audit-log'))
      setError(null)
    } catch { setError('Failed to fetch audit log') }
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 3000)
    return () => clearInterval(id)
  }, [])

  const filtered = filter === 'ALL' ? logs
    : filter === 'SYSTEM' ? logs.filter(l => l.actor === 'SYSTEM')
    : logs.filter(l => l.actor !== 'SYSTEM')

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Audit Log</h1>
          <div style={panelStyles.sub}>All system and analyst actions · {logs.length} entries</div>
        </div>
        {error && <div style={panelStyles.errBadge}>⚠ {error}</div>}
      </div>

      <div style={styles.filters}>
        {['ALL', 'SYSTEM', 'ANALYST'].map(f => (
          <button key={f} onClick={() => setFilter(f)} style={{
            ...styles.filterBtn,
            ...(filter === f ? { background: 'var(--accent-dim)', color: 'var(--accent)', borderColor: 'var(--accent)' } : {}),
          }}>{f === 'SYSTEM' ? 'Automatic (System)' : f === 'ANALYST' ? 'Analyst Actions' : 'All'}</button>
        ))}
      </div>

      <div style={panelStyles.panel}>
        <table style={styles.table}>
          <thead>
            <tr>
              {['Time', 'Actor', 'Action', 'Target IP', 'Incident', 'Detail'].map(h => (
                <th key={h} style={styles.th}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0
              ? <tr><td colSpan={6} style={{ ...styles.td, textAlign: 'center', color: 'var(--text-dim)', padding: 24 }}>No audit entries in this category</td></tr>
              : filtered.map(l => {
                const color = ACTION_COLORS[l.action] || '#7a8fa8'
                return (
                  <tr key={l.id} style={styles.tr}>
                    <td style={{ ...styles.td, color: 'var(--text-dim)', fontSize: 12, fontFamily: 'var(--font-mono)', whiteSpace: 'nowrap' }}>
                      {fmtTime(l.timestamp)}
                    </td>
                    <td style={{ ...styles.td, color: l.actor === 'SYSTEM' ? '#7a8fa8' : 'var(--accent)', fontFamily: 'var(--font-mono)', fontSize: 13 }}>
                      {l.actor}
                    </td>
                    <td style={styles.td}>
                      <span style={{
                        background: color + '18', color, border: `1px solid ${color}33`,
                        borderRadius: 4, padding: '2px 8px', fontSize: 11, fontWeight: 700,
                      }}>{l.action.replace(/_/g, ' ')}</span>
                    </td>
                    <td style={{ ...styles.td, fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-secondary)' }}>{l.ip || '—'}</td>
                    <td style={{ ...styles.td, fontFamily: 'var(--font-mono)', fontSize: 12, color: l.incident_id ? 'var(--accent)' : 'var(--text-dim)' }}>
                      {l.incident_id ? `#${l.incident_id}` : '—'}
                    </td>
                    <td style={{ ...styles.td, color: 'var(--text-secondary)', fontSize: 13 }}>{l.detail}</td>
                  </tr>
                )
              })
            }
          </tbody>
        </table>
      </div>
    </div>
  )
}

const styles = {
  header: { display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 16 },
  h1: { fontSize: 22, fontWeight: 700 },
  sub: { fontSize: 12, color: 'var(--text-dim)', marginTop: 4 },
  err: { background: '#ff3d5a15', border: '1px solid #ff3d5a44', color: '#ff3d5a', borderRadius: 8, padding: '8px 14px', fontSize: 12 },
  filters: { display: 'flex', gap: 8, marginBottom: 16, flexWrap: 'wrap' },
  filterBtn: {
    background: 'var(--bg-card)', border: '1px solid var(--border)', borderRadius: 8,
    color: 'var(--text-secondary)', padding: '6px 16px', fontSize: 12, fontWeight: 600,
    cursor: 'pointer', transition: 'all 0.15s',
  },
  tableWrap: { background: 'var(--bg-card)', border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)', overflow: 'auto' },
  table: { width: '100%', borderCollapse: 'collapse' },
  th: { textAlign: 'left', fontSize: 11, fontWeight: 700, color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.06em', padding: '12px 20px', background: 'var(--bg-panel)', borderBottom: '1px solid var(--border)', whiteSpace: 'nowrap' },
  tr: { borderBottom: '1px solid var(--border-dim)' },
  td: { padding: '11px 20px', fontSize: 13, color: 'var(--text-primary)', verticalAlign: 'middle' },
}
