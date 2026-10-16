import React, { useState, useEffect } from 'react'
import { apiGet } from '../api.js'
import { AttackBadge, fmtTime, panelStyles } from '../components/Badges.jsx'

const STATUS_COLOR = c => c >= 500 ? '#ff3d5a' : c >= 400 ? '#ffb300' : c >= 300 ? '#00c8ff' : '#00e676'
const RESP_COLORS  = { AUTO_BLOCKED: '#ff3d5a', AUTO_RATE_LIMITED: '#ffb300', MONITORING_INCREASED: '#00c8ff', RATE_LIMITED: '#ffb300', BLOCKED: '#ff3d5a', NONE: '#7a8fa8' }

export default function NetworkActivity({ goToIncident }) {
  const [logs, setLogs]       = useState([])
  const [filter, setFilter]   = useState('ALL')
  const [search, setSearch]   = useState('')
  const [page, setPage]       = useState(0)
  const [error, setError]     = useState(null)
  const PAGE_SIZE = 50

  const load = async () => {
    try {
      const data = await apiGet('/logs?limit=500')
      setLogs(data)
      setError(null)
    } catch { setError('Failed to load logs') }
  }

  useEffect(() => { load(); const id = setInterval(load, 2000); return () => clearInterval(id) }, [])

  const FILTERS = ['ALL', 'ATTACKS', 'BLOCKED', 'CLEAN']
  const filtered = logs.filter(l => {
    if (filter === 'ATTACKS') return !!l.rule_triggered
    if (filter === 'BLOCKED') return l.response_taken === 'BLOCKED' || l.response_taken === 'AUTO_BLOCKED' || l.response_taken === 'RATE_LIMITED'
    if (filter === 'CLEAN')   return !l.rule_triggered
    return true
  }).filter(l => !search || l.ip?.includes(search) || l.endpoint?.includes(search) || l.rule_triggered?.includes(search))

  const paged     = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE)
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))

  const attackCount  = logs.filter(l => l.rule_triggered).length
  const blockedCount = logs.filter(l => ['BLOCKED','AUTO_BLOCKED','RATE_LIMITED'].includes(l.response_taken)).length

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Network Activity</h1>
          <div style={panelStyles.sub}>
            {logs.length} total requests · {attackCount} malicious · {blockedCount} blocked/limited
          </div>
        </div>
        {error && <div style={panelStyles.errBadge}>⚠ {error}</div>}
      </div>

      <div style={{ display: 'flex', gap: 8, marginBottom: 16, flexWrap: 'wrap', alignItems: 'center' }}>
        {FILTERS.map(f => (
          <button key={f} onClick={() => { setFilter(f); setPage(0) }} style={{
            ...panelStyles.btnGhost,
            ...(filter === f ? { background: 'var(--accent-dim)', borderColor: 'var(--accent)', color: 'var(--accent)' } : {}),
            padding: '5px 14px', fontSize: 12,
          }}>{f}</button>
        ))}
        <input style={{ ...panelStyles.input, width: 200, marginLeft: 'auto' }}
               placeholder="Search IP / endpoint / rule…"
               value={search} onChange={e => { setSearch(e.target.value); setPage(0) }} />
      </div>

      <div style={{ ...panelStyles.panel }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
          <span style={{ fontSize: 11, color: 'var(--text-dim)' }}>
            {filtered.length} entries · page {page+1}/{totalPages}
          </span>
          <div style={{ display: 'flex', gap: 6 }}>
            <button style={panelStyles.btnGhost} onClick={() => setPage(p => Math.max(0,p-1))} disabled={page===0}>← Prev</button>
            <button style={panelStyles.btnGhost} onClick={() => setPage(p => Math.min(totalPages-1,p+1))} disabled={page>=totalPages-1}>Next →</button>
          </div>
        </div>

        {filtered.length === 0
          ? <div style={panelStyles.empty}>No log entries match the current filter</div>
          : (
            <div style={{ overflowX: 'auto' }}>
              <table style={panelStyles.table}>
                <thead>
                  <tr>
                    {['Time', 'Source IP', 'Method', 'Endpoint', 'Status', 'Latency', 'Rule', 'Response'].map(h => (
                      <th key={h} style={panelStyles.th}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {paged.map(l => (
                    <tr key={l.id}
                        style={{ ...panelStyles.tr, cursor: l.incident_id ? 'pointer' : 'default', background: l.rule_triggered ? 'rgba(255,61,90,0.03)' : undefined }}
                        onClick={() => l.incident_id && goToIncident?.(l.incident_id)}>
                      <td style={{ ...panelStyles.td, fontSize: 11, color: 'var(--text-dim)', whiteSpace: 'nowrap' }}>{fmtTime(l.timestamp)}</td>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: 'var(--accent)', fontSize: 12 }}>{l.ip}</td>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-secondary)' }}>{l.method}</td>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', fontSize: 11, maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                          title={l.endpoint}>{l.endpoint}</td>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: STATUS_COLOR(l.status_code), fontSize: 12 }}>{l.status_code}</td>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-dim)' }}>
                        {l.latency_ms != null ? `${l.latency_ms}ms` : '—'}
                      </td>
                      <td style={panelStyles.td}>
                        {l.rule_triggered
                          ? l.rule_triggered.split(',').map(r => <AttackBadge key={r} type={r.trim()} />)
                          : <span style={{ color: 'var(--text-dim)', fontSize: 11 }}>—</span>
                        }
                      </td>
                      <td style={{ ...panelStyles.td, fontSize: 11, fontWeight: 600, color: RESP_COLORS[l.response_taken] || 'var(--text-dim)' }}>
                        {l.response_taken && l.response_taken !== 'NONE' ? l.response_taken.replace(/_/g,' ') : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </div>
    </div>
  )
}
