import React, { useState, useEffect } from 'react'
import { apiGet } from '../api.js'
import { AttackBadge, StatusBadge, SeverityScoreBar, fmtTime, timeAgo, panelStyles } from '../components/Badges.jsx'

const STATUS_ORDER = { OPEN: 0, INVESTIGATING: 1, CONTAINED: 2, CLOSED: 3, FALSE_POSITIVE: 4 }

export default function Incidents({ onOpenIncident }) {
  const [incidents, setIncidents] = useState([])
  const [filter, setFilter]       = useState('ACTIVE')
  const [search, setSearch]       = useState('')
  const [error, setError]         = useState(null)

  const load = async () => {
    try {
      const data = await apiGet('/incidents')
      setIncidents(data)
      setError(null)
    } catch { setError('Failed to load incidents') }
  }

  useEffect(() => { load(); const id = setInterval(load, 2000); return () => clearInterval(id) }, [])

  const FILTERS = ['ACTIVE', 'ALL', 'OPEN', 'INVESTIGATING', 'CONTAINED', 'CLOSED', 'FALSE_POSITIVE']
  const filtered = incidents
    .filter(i => {
      if (filter === 'ACTIVE') return ['OPEN','INVESTIGATING'].includes(i.status)
      if (filter === 'ALL')    return true
      return i.status === filter
    })
    .filter(i => !search || i.ip.includes(search) || i.attack_type.includes(search))
    .sort((a, b) => {
      if (a.status !== b.status) return (STATUS_ORDER[a.status] ?? 9) - (STATUS_ORDER[b.status] ?? 9)
      return (b.severity_score || 0) - (a.severity_score || 0)
    })

  const counts = {}
  incidents.forEach(i => { counts[i.status] = (counts[i.status] || 0) + 1 })

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Incidents</h1>
          <div style={panelStyles.sub}>
            {(counts.OPEN || 0)} open · {(counts.INVESTIGATING || 0)} investigating ·{' '}
            {(counts.CONTAINED || 0)} contained · {(counts.CLOSED || 0)} closed
          </div>
        </div>
        {error && <div style={panelStyles.errBadge}>⚠ {error}</div>}
      </div>

      <div style={{ display: 'flex', gap: 8, marginBottom: 16, flexWrap: 'wrap', alignItems: 'center' }}>
        {FILTERS.map(f => (
          <button key={f} onClick={() => setFilter(f)} style={{
            ...panelStyles.btnGhost,
            ...(filter === f ? { background: 'var(--accent-dim)', borderColor: 'var(--accent)', color: 'var(--accent)' } : {}),
            padding: '5px 12px', fontSize: 11,
          }}>
            {f === 'ACTIVE' ? `Active (${(counts.OPEN||0)+(counts.INVESTIGATING||0)})` : f}
            {f !== 'ACTIVE' && f !== 'ALL' && counts[f] ? ` (${counts[f]})` : ''}
          </button>
        ))}
        <input style={{ ...panelStyles.input, width: 180, marginLeft: 'auto' }}
               placeholder="Search IP / type…" value={search} onChange={e => setSearch(e.target.value)} />
      </div>

      <div style={panelStyles.panel}>
        {filtered.length === 0
          ? <div style={panelStyles.empty}>
              {filter === 'ACTIVE' ? 'No open incidents — system is clear' : 'No incidents match the current filter'}
            </div>
          : (
            <table style={panelStyles.table}>
              <thead>
                <tr>
                  {['#', 'IP', 'Attack Type', 'Status', 'Threat Score', 'Alerts', 'Requests', 'Duration', 'Updated'].map(h => (
                    <th key={h} style={panelStyles.th}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {filtered.map(inc => {
                  const duration = inc.first_seen && inc.last_seen
                    ? Math.round((new Date(inc.last_seen) - new Date(inc.first_seen)) / 1000)
                    : null
                  const durLabel = duration === null ? '—'
                    : duration < 60 ? `${duration}s`
                    : duration < 3600 ? `${Math.floor(duration/60)}m ${duration%60}s`
                    : `${Math.floor(duration/3600)}h ${Math.floor((duration%3600)/60)}m`
                  return (
                    <tr key={inc.id}
                        style={{ ...panelStyles.trClickable, opacity: ['CLOSED','FALSE_POSITIVE'].includes(inc.status) ? 0.6 : 1 }}
                        onClick={() => onOpenIncident?.(inc.id)}>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: 'var(--text-dim)', fontSize: 11 }}>#{inc.id}</td>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: 'var(--accent)', fontSize: 12 }}>{inc.ip}</td>
                      <td style={panelStyles.td}><AttackBadge type={inc.attack_type} /></td>
                      <td style={panelStyles.td}><StatusBadge status={inc.status} /></td>
                      <td style={panelStyles.td}><SeverityScoreBar score={inc.severity_score} /></td>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', fontSize: 12 }}>{inc.alert_count}</td>
                      <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', fontSize: 12 }}>{inc.request_count ?? '—'}</td>
                      <td style={{ ...panelStyles.td, fontSize: 11, color: 'var(--text-dim)' }}>{durLabel}</td>
                      <td style={{ ...panelStyles.td, fontSize: 11, color: 'var(--text-dim)' }}>{timeAgo(inc.updated_at)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )
        }
      </div>
    </div>
  )
}
