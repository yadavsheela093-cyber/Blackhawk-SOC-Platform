import React, { useState, useEffect, useRef } from 'react'
import { apiGet, apiPost } from '../api.js'
import { AttackBadge, SeverityScoreBar, fmtTime, panelStyles } from '../components/Badges.jsx'

// Simple SVG world map projection (equirectangular) using lon/lat -> x/y
function lonLatToXY(lon, lat, width, height) {
  const x = ((lon + 180) / 360) * width
  const y = ((90 - lat) / 180) * height
  return { x, y }
}

const SEVERITY_COLOR = (score) => {
  if (score >= 81) return '#ff3d5a'
  if (score >= 61) return '#ffb300'
  if (score >= 41) return '#00c8ff'
  return '#00e676'
}

// Minimal world map SVG paths (simplified continent outlines for SOC aesthetic)
const WORLD_PATHS = [
  // North America
  "M 80,60 L 85,55 L 120,58 L 155,70 L 160,80 L 150,100 L 135,115 L 120,125 L 110,140 L 100,135 L 90,120 L 80,100 L 75,80 Z",
  // South America
  "M 130,145 L 145,140 L 165,155 L 170,180 L 155,210 L 140,220 L 125,200 L 120,175 L 125,155 Z",
  // Europe
  "M 265,55 L 300,50 L 315,60 L 310,80 L 290,85 L 270,80 L 260,70 Z",
  // Africa
  "M 275,90 L 310,85 L 330,100 L 335,140 L 320,175 L 295,180 L 270,155 L 260,120 L 265,100 Z",
  // Asia
  "M 315,45 L 430,40 L 460,60 L 450,90 L 420,100 L 380,95 L 340,85 L 315,70 Z",
  // Australia
  "M 395,165 L 435,155 L 455,165 L 450,190 L 420,195 L 395,185 Z",
]

export default function ThreatMap() {
  const [data, setData] = useState(null)
  const [selected, setSelected] = useState(null)
  const [error, setError] = useState(null)
  const [actionMsg, setActionMsg] = useState('')
  const svgW = 560
  const svgH = 280

  const load = async () => {
    try {
      const r = await apiGet('/threat-map')
      setData(r)
      setError(null)
    } catch (e) {
      setError('Failed to load threat map: ' + (e.message || ''))
    }
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 5000)
    return () => clearInterval(id)
  }, [])

  const handleBlock = async (ip) => {
    try {
      await apiPost('/response/block', { ip, reason: 'Blocked via Threat Map' })
      setActionMsg(`Blocked ${ip}`)
      load()
      setTimeout(() => setActionMsg(''), 3000)
    } catch (e) {
      setActionMsg('Block failed: ' + e.message)
    }
  }

  const handleWatchlist = async (ip) => {
    try {
      await apiPost('/response/watchlist', { ip, reason: 'Added via Threat Map', level: 'ELEVATED' })
      setActionMsg(`Added ${ip} to watchlist`)
      setTimeout(() => setActionMsg(''), 3000)
    } catch (e) {
      setActionMsg('Watchlist failed: ' + e.message)
    }
  }

  const points = (data?.points || []).filter(p => p.has_geo)
  const unknownPoints = (data?.points || []).filter(p => !p.has_geo)
  const summary = data?.summary || {}

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Threat Map</h1>
          <div style={panelStyles.sub}>
            Real-time attack origin visualization · Last 24 hours
          </div>
        </div>
        <div style={{ fontSize: 12, color: 'var(--text-secondary)', textAlign: 'right' }}>
          <div>Sources: <b style={{ color: 'var(--accent)' }}>{summary.total_sources || 0}</b></div>
          <div>Geo-located: <b style={{ color: 'var(--accent)' }}>{summary.geo_located || 0}</b></div>
          <div>Blocked: <b style={{ color: 'var(--red)' }}>{summary.blocked || 0}</b></div>
          <div>Critical: <b style={{ color: 'var(--red)' }}>{summary.critical_sources || 0}</b></div>
        </div>
      </div>

      {error && <div style={{ ...panelStyles.errBadge, marginBottom: 12 }}>⚠ {error}</div>}
      {actionMsg && (
        <div style={{ background: 'rgba(0,200,255,0.08)', border: '1px solid rgba(0,200,255,0.3)', color: 'var(--accent)', borderRadius: 8, padding: '8px 14px', fontSize: 12, marginBottom: 12 }}>
          {actionMsg}
        </div>
      )}

      {/* SVG World Map */}
      <div style={{ ...panelStyles.panel, padding: 0, overflow: 'hidden', marginBottom: 16 }}>
        <div style={{ padding: '12px 16px 8px', borderBottom: '1px solid var(--border-dim)', fontSize: 12, color: 'var(--text-secondary)', fontWeight: 600, letterSpacing: '0.08em' }}>
          GLOBAL ATTACK ORIGINS — LAST 24H
          {points.length === 0 && data && (
            <span style={{ marginLeft: 12, color: 'var(--text-dim)', fontWeight: 400 }}>
              No geo-located sources in this window. Run an attack with a known demo IP (see attacker.py).
            </span>
          )}
        </div>
        <svg
          viewBox={`0 0 ${svgW} ${svgH}`}
          style={{ width: '100%', display: 'block', background: 'var(--bg-panel)' }}
        >
          {/* Ocean background */}
          <rect width={svgW} height={svgH} fill="#060c14" />

          {/* Grid lines */}
          {[0, 1, 2, 3].map(i => (
            <line key={`h${i}`} x1={0} y1={(svgH / 4) * i} x2={svgW} y2={(svgH / 4) * i}
              stroke="#0d1f33" strokeWidth={0.5} />
          ))}
          {[0, 1, 2, 3, 4, 5, 6].map(i => (
            <line key={`v${i}`} x1={(svgW / 6) * i} y1={0} x2={(svgW / 6) * i} y2={svgH}
              stroke="#0d1f33" strokeWidth={0.5} />
          ))}

          {/* Continent fills */}
          {WORLD_PATHS.map((d, i) => (
            <path key={i} d={d}
              transform={`scale(${svgW / 540}, ${svgH / 270})`}
              fill="#0d2033" stroke="#1e3a52" strokeWidth={0.8} />
          ))}

          {/* Equator */}
          <line x1={0} y1={svgH / 2} x2={svgW} y2={svgH / 2} stroke="#0d3055" strokeWidth={0.5} strokeDasharray="4,4" />

          {/* Attack points */}
          {points.map((p, i) => {
            const pos = lonLatToXY(p.lon, p.lat, svgW, svgH)
            const c = SEVERITY_COLOR(p.severity_score)
            const r = Math.min(5 + (p.severity_score / 100) * 8, 13)
            const isSelected = selected?.ip === p.ip
            return (
              <g key={p.ip + i} onClick={() => setSelected(p)} style={{ cursor: 'pointer' }}>
                {/* Pulse ring */}
                <circle cx={pos.x} cy={pos.y} r={r + 4} fill="none"
                  stroke={c} strokeWidth={0.8} opacity={0.3} />
                {/* Main dot */}
                <circle cx={pos.x} cy={pos.y} r={r}
                  fill={c + '33'} stroke={c} strokeWidth={isSelected ? 2 : 1}
                  opacity={isSelected ? 1 : 0.85} />
                {p.blocked && (
                  <text x={pos.x} y={pos.y + 4} textAnchor="middle" fontSize={8} fill={c}>✕</text>
                )}
              </g>
            )
          })}
        </svg>

        {/* Legend */}
        <div style={{ padding: '8px 16px', display: 'flex', gap: 20, fontSize: 11, color: 'var(--text-secondary)', borderTop: '1px solid var(--border-dim)' }}>
          {[['#ff3d5a', 'Critical (81+)'], ['#ffb300', 'High (61-80)'], ['#00c8ff', 'Medium (41-60)'], ['#00e676', 'Low (<41)']].map(([c, l]) => (
            <span key={l} style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
              <span style={{ width: 10, height: 10, borderRadius: '50%', background: c, display: 'inline-block' }} />
              {l}
            </span>
          ))}
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: selected ? '1fr 320px' : '1fr', gap: 16 }}>
        {/* Source table */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Active Threat Sources</div>
          {(data?.points || []).length === 0 ? (
            <div style={panelStyles.empty}>No threat sources detected in the last 24 hours.<br />Run attacker.py to generate traffic.</div>
          ) : (
            <table style={panelStyles.table}>
              <thead>
                <tr>{['Source IP', 'Attack Type', 'Score', 'Incidents', 'Last Seen', 'Geo', 'Status'].map(h => (
                  <th key={h} style={panelStyles.th}>{h}</th>
                ))}</tr>
              </thead>
              <tbody>
                {(data?.points || []).map(p => (
                  <tr key={p.ip} style={{ ...panelStyles.tr, cursor: 'pointer', background: selected?.ip === p.ip ? 'rgba(0,200,255,0.06)' : undefined }}
                    onClick={() => setSelected(selected?.ip === p.ip ? null : p)}>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: 'var(--accent)' }}>{p.ip}</td>
                    <td style={panelStyles.td}><AttackBadge type={p.attack_type} /></td>
                    <td style={panelStyles.td}><SeverityScoreBar score={p.severity_score} /></td>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)' }}>{p.incident_count}</td>
                    <td style={{ ...panelStyles.td, fontSize: 11, color: 'var(--text-dim)' }}>{fmtTime(p.last_seen)}</td>
                    <td style={{ ...panelStyles.td, fontSize: 11 }}>
                      {p.has_geo ? `${p.city}, ${p.country}` : <span style={{ color: 'var(--text-dim)' }}>Unknown</span>}
                      {p.has_geo && p.continent && <span style={{ color: 'var(--text-dim)', fontSize: 10 }}> · {p.continent}</span>}
                    </td>
                    <td style={panelStyles.td}>
                      {p.blocked
                        ? <span style={{ color: 'var(--red)', fontSize: 11, fontWeight: 700 }}>BLOCKED</span>
                        : <span style={{ color: 'var(--green)', fontSize: 11 }}>ACTIVE</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {unknownPoints.length > 0 && (
            <div style={{ marginTop: 8, fontSize: 11, color: 'var(--text-dim)', padding: '0 4px' }}>
              {unknownPoints.length} source(s) with no geo data (not shown on map): {unknownPoints.map(p => p.ip).join(', ')}
            </div>
          )}
        </div>

        {/* Detail panel */}
        {selected && (
          <div style={panelStyles.panel}>
            <div style={{ ...panelStyles.panelHead, display: 'flex', justifyContent: 'space-between' }}>
              Source Detail
              <button onClick={() => setSelected(null)} style={{ background: 'none', border: 'none', color: 'var(--text-dim)', cursor: 'pointer', fontSize: 14 }}>✕</button>
            </div>
            <div style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
              {[
                ['IP', selected.ip],
                ['Country', selected.country],
                ['City', selected.city],
                ['Region', selected.region],
                ['Continent', selected.continent || '—'],
                ['Attack Type', selected.attack_type],
                ['Severity Score', selected.severity_score + '/100'],
                ['Incidents', selected.incident_count],
                ['Last Seen', fmtTime(selected.last_seen)],
                ['Status', selected.blocked ? 'BLOCKED' : 'ACTIVE'],
              ].map(([k, v]) => (
                <div key={k} style={{ display: 'flex', justifyContent: 'space-between', padding: '5px 0', borderBottom: '1px solid var(--border-dim)' }}>
                  <span style={{ color: 'var(--text-dim)' }}>{k}</span>
                  <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text)' }}>{v || '—'}</span>
                </div>
              ))}
            </div>
            <div style={{ marginTop: 14, display: 'flex', flexDirection: 'column', gap: 6 }}>
              {!selected.blocked && (
                <button style={{ ...panelStyles.btnDanger, width: '100%' }} onClick={() => handleBlock(selected.ip)}>
                  Block IP
                </button>
              )}
              <button style={{ ...panelStyles.btnGhost, width: '100%' }} onClick={() => handleWatchlist(selected.ip)}>
                Add to Watchlist
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
