import React, { useState, useEffect } from 'react'
import { apiGet } from '../api.js'
import { StatCard, AttackBadge, StatusBadge, SeverityScoreBar, fmtTime, timeAgo, panelStyles } from '../components/Badges.jsx'

const THREAT_BANNERS = {
  NORMAL:             { icon: '🟢', label: 'All Clear — Monitoring Normally',         color: '#00e676' },
  SUSPICIOUS:         { icon: '🟡', label: 'Suspicious Activity Detected',             color: '#ffb300' },
  MULTIPLE_INCIDENTS: { icon: '🟠', label: 'Multiple Active Incidents',                color: '#ff7700' },
  CRITICAL:           { icon: '🔴', label: 'Critical Attack In Progress',              color: '#ff3d5a' },
  CONTAINED:          { icon: '🔵', label: 'Threats Contained — Continued Monitoring', color: '#00c8ff' },
}

export default function Dashboard({ goToIncident }) {
  const [report, setReport]   = useState(null)
  const [alerts, setAlerts]   = useState([])
  const [incidents, setInc]   = useState([])
  const [error, setError]     = useState(null)

  const load = async () => {
    try {
      const [r, a, i] = await Promise.all([
        apiGet('/report'),
        apiGet('/alerts?limit=5'),
        apiGet('/incidents'),
      ])
      setReport(r); setAlerts(a); setInc(i); setError(null)
    } catch { setError('Failed to fetch dashboard data') }
  }

  useEffect(() => { load(); const id = setInterval(load, 2000); return () => clearInterval(id) }, [])

  // Only truly open/investigating incidents count as "active threats"
  const openIncidents      = incidents.filter(i => ['OPEN','INVESTIGATING'].includes(i.status))
  const containedIncidents = incidents.filter(i => i.status === 'CONTAINED')
  const banner = THREAT_BANNERS[report?.threat_level] || THREAT_BANNERS.NORMAL

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Security Operations Dashboard</h1>
          <div style={panelStyles.sub}>Live threat intelligence · auto-refreshes every 2s</div>
        </div>
        {error && <div style={panelStyles.errBadge}>⚠ {error}</div>}
      </div>

      {/* Threat level banner */}
      <div style={{
        display: 'flex', alignItems: 'center', gap: 10,
        border: `1px solid ${banner.color}44`,
        background: `${banner.color}0d`,
        borderRadius: 10, padding: '12px 18px', marginBottom: 22, fontSize: 13,
      }}>
        <span style={{ fontSize: 18 }}>{banner.icon}</span>
        <strong style={{ color: banner.color }}>{banner.label}</strong>
        {openIncidents.length > 0 && (
          <span style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
            — {openIncidents.length} open incident{openIncidents.length !== 1 ? 's' : ''}:&nbsp;
            {openIncidents.slice(0,3).map(i => i.attack_type.replace(/_/g,' ')).join(', ')}
            {openIncidents.length > 3 ? '…' : ''}
          </span>
        )}
        {openIncidents.length === 0 && containedIncidents.length > 0 && (
          <span style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
            — {containedIncidents.length} incident{containedIncidents.length !== 1 ? 's' : ''} contained
          </span>
        )}
        <div style={{ marginLeft: 'auto', fontSize: 11, color: 'var(--text-dim)' }}>
          Last updated {new Date().toLocaleTimeString('en-IN', { timeZone: 'Asia/Kolkata', hour12: false })} IST
        </div>
      </div>

      {/* Stats row */}
      <div style={{ display: 'flex', gap: 14, marginBottom: 24, flexWrap: 'wrap' }}>
        <StatCard label="Total Requests"   value={report?.total_requests}  color="var(--accent)"
                  sub={report ? `${report.requests_per_minute ?? 0}/min` : undefined} />
        <StatCard label="Alerts"           value={report?.total_alerts}    color="var(--yellow)" />
        <StatCard label="Open Incidents"   value={openIncidents.length}    color="var(--orange)"
                  sub={containedIncidents.length > 0 ? `${containedIncidents.length} contained` : undefined} />
        <StatCard label="Blocked IPs"      value={report?.blocked_ip_count} color="var(--red)"
                  sub={`${report?.rate_limited_count ?? 0} rate limited`} />
        <StatCard label="Critical Alerts"  value={report?.critical_alerts}  color="#ff3d5a"
                  sub={`${report?.high_alerts ?? 0} HIGH`} />
        <StatCard label="Avg Response"     value={report?.avg_latency_ms != null ? `${report.avg_latency_ms}ms` : '—'} color="var(--accent)" />
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 18, marginBottom: 18 }}>
        {/* Recent Alerts */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Recent Alerts</div>
          {alerts.length === 0
            ? <div style={panelStyles.empty}>No alerts — run attacker.py to generate traffic</div>
            : alerts.map(a => (
              <div key={a.id} style={{ borderBottom: '1px solid var(--border-dim)', padding: '10px 0', cursor: a.incident_id ? 'pointer' : 'default' }}
                   onClick={() => a.incident_id && goToIncident?.(a.incident_id)}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <AttackBadge type={a.attack_type} />
                  <span style={{ background: '#7a8fa820', color: '#7a8fa8', borderRadius: 4, padding: '2px 7px', fontSize: 10, fontWeight: 700 }}>{a.severity}</span>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--accent)' }}>{a.ip}</span>
                  {a.count > 1 && <span style={{ fontSize: 11, color: 'var(--text-dim)' }}>×{a.count}</span>}
                  {a.threat_score > 0 && (
                    <span style={{ fontSize: 10, color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>
                      score {a.threat_score}
                    </span>
                  )}
                </div>
                <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>{a.reason}</div>
                <div style={{ fontSize: 11, color: 'var(--text-dim)', marginTop: 2 }}>{timeAgo(a.last_seen || a.timestamp)}</div>
              </div>
            ))
          }
        </div>

        {/* Attack Breakdown + Top IPs */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Attack Breakdown (all time)</div>
          {!report?.attack_breakdown?.length
            ? <div style={panelStyles.empty}>No attacks detected yet</div>
            : report.attack_breakdown.map(ab => {
              const pct = Math.min(100, (ab.count / (report.total_alerts || 1)) * 100)
              return (
                <div key={ab.attack_type} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '7px 0', borderBottom: '1px solid var(--border-dim)' }}>
                  <AttackBadge type={ab.attack_type} />
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flex: 1, marginLeft: 12 }}>
                    <div style={{ flex: 1, height: 5, background: 'var(--border)', borderRadius: 3, overflow: 'hidden' }}>
                      <div style={{ height: '100%', width: `${pct}%`, background: 'var(--accent)', borderRadius: 3 }} />
                    </div>
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: 13, minWidth: 24, textAlign: 'right' }}>{ab.count}</span>
                  </div>
                </div>
              )
            })
          }

          {report?.top_ips?.length > 0 && (
            <>
              <div style={{ ...panelStyles.panelHead, marginTop: 20, paddingTop: 14, borderTop: '1px solid var(--border-dim)' }}>
                Top Source IPs
              </div>
              {report.top_ips.slice(0,5).map(row => (
                <div key={row.ip} style={{ display: 'flex', justifyContent: 'space-between', padding: '5px 0', borderBottom: '1px solid var(--border-dim)' }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--accent)' }}>{row.ip}</span>
                  <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{row.count} req</span>
                </div>
              ))}
            </>
          )}
        </div>
      </div>

      {/* Latest activity row */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 14, marginBottom: 18 }}>
        <LatestPanel title="Latest Analyst Action"
          entry={report?.latest_analyst_action} empty="No analyst actions yet" />
        <LatestPanel title="Latest Automatic Response"
          entry={report?.latest_automatic_response} empty="No automatic responses yet" />
        <LatestPanel title="Latest Investigation"
          entry={report?.latest_investigation ? {
            actor:     report.latest_investigation.ip,
            action:    report.latest_investigation.attack_type,
            detail:    `Incident #${report.latest_investigation.id} · score ${report.latest_investigation.severity_score} · ${report.latest_investigation.status}`,
            timestamp: report.latest_investigation.updated_at,
          } : null}
          empty="No ongoing investigations" />
      </div>

      {/* Active Incidents table */}
      <div style={panelStyles.panel}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
          <div style={panelStyles.panelHead} style={{ margin: 0 }}>Active Incidents</div>
          <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>
            {openIncidents.length} open · {containedIncidents.length} contained
          </div>
        </div>
        {openIncidents.length === 0 && containedIncidents.length === 0
          ? <div style={panelStyles.empty}>No active incidents — system is clear</div>
          : (
            <table style={panelStyles.table}>
              <thead>
                <tr>
                  {['#', 'IP', 'Attack Type', 'Status', 'Threat Score', 'Alerts', 'Requests', 'Updated'].map(h => (
                    <th key={h} style={panelStyles.th}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {[...openIncidents, ...containedIncidents].slice(0,10).map(inc => (
                  <tr key={inc.id}
                      style={{ ...panelStyles.trClickable, opacity: inc.status === 'CONTAINED' ? 0.75 : 1 }}
                      onClick={() => goToIncident?.(inc.id)}>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: 'var(--text-dim)', fontSize: 12 }}>#{inc.id}</td>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', color: 'var(--accent)', fontSize: 12 }}>{inc.ip}</td>
                    <td style={panelStyles.td}><AttackBadge type={inc.attack_type} /></td>
                    <td style={panelStyles.td}><StatusBadge status={inc.status} /></td>
                    <td style={panelStyles.td}><SeverityScoreBar score={inc.severity_score} /></td>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', fontSize: 12 }}>{inc.alert_count}</td>
                    <td style={{ ...panelStyles.td, fontFamily: 'var(--font-mono)', fontSize: 12 }}>{inc.request_count ?? '—'}</td>
                    <td style={{ ...panelStyles.td, color: 'var(--text-dim)', fontSize: 11 }}>{timeAgo(inc.updated_at)}</td>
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

function LatestPanel({ title, entry, empty }) {
  return (
    <div style={panelStyles.panel}>
      <div style={panelStyles.panelHead}>{title}</div>
      {!entry
        ? <div style={panelStyles.empty}>{empty}</div>
        : (
          <div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--accent)' }}>{entry.actor}</span>
              <span style={{ fontSize: 12, fontWeight: 700 }}>{entry.action?.replace(/_/g,' ')}</span>
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 6, lineHeight: 1.5 }}>{entry.detail}</div>
            <div style={{ fontSize: 11, color: 'var(--text-dim)', marginTop: 4 }}>{fmtTime(entry.timestamp)}</div>
          </div>
        )
      }
    </div>
  )
}
