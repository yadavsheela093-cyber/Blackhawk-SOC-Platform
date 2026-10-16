import React from 'react'

export const ATTACK_COLORS = {
  SQL_INJECTION:  { bg: 'rgba(255,61,90,0.15)',  color: '#ff3d5a', label: 'SQLi'        },
  BRUTE_FORCE:    { bg: 'rgba(255,179,0,0.15)',   color: '#ffb300', label: 'Brute Force' },
  ENDPOINT_SCAN:  { bg: 'rgba(0,200,255,0.15)',   color: '#00c8ff', label: 'Scan'        },
  REQUEST_FLOOD:  { bg: 'rgba(191,111,255,0.15)', color: '#bf6fff', label: 'Flood'       },
  XSS_ATTEMPT:    { bg: 'rgba(255,112,0,0.15)',   color: '#ff7000', label: 'XSS'         },
  SUSPICIOUS_UA:  { bg: 'rgba(122,143,168,0.15)', color: '#7a8fa8', label: 'Scanner UA'  },
}
export const SEVERITY_COLORS = {
  CRITICAL: { bg: 'rgba(255,61,90,0.15)',  color: '#ff3d5a' },
  HIGH:     { bg: 'rgba(255,119,0,0.15)',  color: '#ff7700' },
  MEDIUM:   { bg: 'rgba(255,179,0,0.15)',  color: '#ffb300' },
  LOW:      { bg: 'rgba(0,230,118,0.15)',  color: '#00e676' },
}
export const STATUS_COLORS = {
  OPEN:          { color: '#ff3d5a', label: 'Open'          },
  INVESTIGATING: { color: '#ffb300', label: 'Investigating'  },
  CONTAINED:     { color: '#00c8ff', label: 'Contained'      },
  CLOSED:        { color: '#00e676', label: 'Closed'         },
  FALSE_POSITIVE:{ color: '#7a8fa8', label: 'False Positive' },
}

export function AttackBadge({ type }) {
  const c = ATTACK_COLORS[type] || { bg: 'rgba(122,143,168,0.15)', color: '#7a8fa8', label: type }
  return (
    <span style={{
      background: c.bg, color: c.color,
      border: `1px solid ${c.color}44`,
      borderRadius: 5, padding: '2px 8px',
      fontSize: 11, fontWeight: 700, letterSpacing: '0.05em', whiteSpace: 'nowrap',
    }}>
      {c.label}
    </span>
  )
}

export function StatusBadge({ status }) {
  const c = STATUS_COLORS[status] || { color: '#7a8fa8', label: status }
  return (
    <span style={{
      color: c.color, border: `1px solid ${c.color}55`,
      borderRadius: 5, padding: '2px 8px',
      fontSize: 11, fontWeight: 600, whiteSpace: 'nowrap',
    }}>
      {c.label}
    </span>
  )
}

export function SeverityBadge({ severity }) {
  const c = SEVERITY_COLORS[severity] || { bg: '#7a8fa822', color: '#7a8fa8' }
  return (
    <span style={{
      background: c.bg, color: c.color, borderRadius: 5,
      padding: '2px 8px', fontSize: 11, fontWeight: 600,
    }}>
      {severity}
    </span>
  )
}

export function SeverityScoreBar({ score }) {
  const s = score || 0
  const color = s >= 81 ? '#ff3d5a' : s >= 61 ? '#ff7700' : s >= 41 ? '#ffb300' : '#00e676'
  const label = s >= 81 ? 'CRITICAL' : s >= 61 ? 'HIGH' : s >= 41 ? 'MEDIUM' : 'LOW'
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 110 }}>
      <div style={{ flex: 1, height: 5, background: 'var(--border)', borderRadius: 3, overflow: 'hidden' }}>
        <div style={{ height: '100%', width: `${s}%`, background: color, borderRadius: 3, transition: 'width 0.3s' }} />
      </div>
      <span style={{ fontSize: 10, fontWeight: 700, color, minWidth: 28, fontFamily: 'var(--font-mono)' }}>{s}</span>
      <span style={{ fontSize: 9, color: 'var(--text-dim)', minWidth: 44 }}>{label}</span>
    </div>
  )
}

export function StatCard({ label, value, color, sub }) {
  return (
    <div style={{
      background: 'var(--bg-panel)', border: '1px solid var(--border)',
      borderRadius: 12, padding: '16px 20px', flex: 1, minWidth: 130,
    }}>
      <div style={{ fontSize: 11, color: 'var(--text-secondary)', fontWeight: 600, letterSpacing: '0.06em', marginBottom: 8 }}>
        {label.toUpperCase()}
      </div>
      <div style={{ fontSize: 28, fontWeight: 800, color: color || 'var(--text-primary)', fontFamily: 'var(--font-mono)', lineHeight: 1 }}>
        {value ?? '—'}
      </div>
      {sub && <div style={{ fontSize: 11, color: 'var(--text-dim)', marginTop: 5 }}>{sub}</div>}
    </div>
  )
}

const IST_OPTS = { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }

export function fmtTime(iso) {
  if (!iso) return '—'
  try {
    const d = new Date(iso.endsWith('Z') ? iso : iso + 'Z')
    return d.toLocaleString('en-IN', IST_OPTS) + ' IST'
  } catch { return iso?.slice(0, 19) || '—' }
}

export function timeAgo(iso) {
  if (!iso) return '—'
  try {
    const diff = Math.floor((Date.now() - new Date(iso.endsWith('Z') ? iso : iso + 'Z')) / 1000)
    if (diff < 60)   return `${diff}s ago`
    if (diff < 3600) return `${Math.floor(diff/60)}m ago`
    if (diff < 86400)return `${Math.floor(diff/3600)}h ago`
    return `${Math.floor(diff/86400)}d ago`
  } catch { return '—' }
}

const P = 'var(--bg-panel)'
const B = 'var(--border)'
const BD = 'var(--border-dim)'

export const panelStyles = {
  panel:     { background: P, border: `1px solid ${B}`, borderRadius: 12, padding: '16px 20px', marginBottom: 0 },
  panelHead: { fontSize: 11, fontWeight: 700, color: 'var(--text-secondary)', letterSpacing: '0.1em', marginBottom: 14, textTransform: 'uppercase' },
  header:    { display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 24, flexWrap: 'wrap', gap: 12 },
  h1:        { fontSize: 22, fontWeight: 800, color: 'var(--text-primary)', margin: 0 },
  sub:       { fontSize: 13, color: 'var(--text-secondary)', marginTop: 4 },
  empty:     { color: 'var(--text-dim)', fontSize: 13, padding: '20px 0', textAlign: 'center' },
  errBadge:  { background: 'rgba(255,61,90,0.08)', border: '1px solid rgba(255,61,90,0.3)', color: 'var(--red)', borderRadius: 7, padding: '6px 12px', fontSize: 12 },
  table:     { width: '100%', borderCollapse: 'collapse', fontSize: 13 },
  th:        { textAlign: 'left', fontWeight: 600, fontSize: 11, color: 'var(--text-secondary)', padding: '6px 10px', borderBottom: `1px solid ${B}`, whiteSpace: 'nowrap' },
  td:        { padding: '9px 10px', borderBottom: `1px solid ${BD}`, verticalAlign: 'middle' },
  tr:        { transition: 'background 0.1s' },
  trClickable: { cursor: 'pointer', transition: 'background 0.1s' },
  btn:       { background: 'var(--accent-dim)', border: '1px solid var(--accent)', color: 'var(--accent)', borderRadius: 7, padding: '7px 14px', fontSize: 12, fontWeight: 600, cursor: 'pointer', transition: 'opacity 0.15s' },
  btnGhost:  { background: 'transparent', border: `1px solid ${B}`, color: 'var(--text-secondary)', borderRadius: 7, padding: '7px 14px', fontSize: 12, cursor: 'pointer' },
  btnDanger: { background: 'rgba(255,61,90,0.12)', border: '1px solid rgba(255,61,90,0.4)', color: 'var(--red)', borderRadius: 7, padding: '7px 14px', fontSize: 12, fontWeight: 600, cursor: 'pointer' },
  input:     { background: 'var(--bg-base)', border: `1px solid ${B}`, color: 'var(--text-primary)', borderRadius: 7, padding: '8px 12px', fontSize: 13, width: '100%', outline: 'none' },
}
