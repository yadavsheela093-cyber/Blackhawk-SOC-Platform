import React, { useState, useEffect } from 'react'
import { apiGet } from '../api.js'
import { panelStyles } from '../components/Badges.jsx'

const ATTACK_COLORS = {
  SQL_INJECTION: '#ff3d5a',
  BRUTE_FORCE: '#ffb300',
  ENDPOINT_SCAN: '#00c8ff',
  REQUEST_FLOOD: '#bf6fff',
}
const SEVERITY_COLORS = {
  CRITICAL: '#ff3d5a',
  HIGH: '#ffb300',
  MEDIUM: '#00c8ff',
  LOW: '#00e676',
}

function BarChart({ data, labelKey, valueKey, colorFn, maxHeight = 120 }) {
  const max = Math.max(1, ...data.map(d => d[valueKey] || 0))
  return (
    <div style={{ display: 'flex', alignItems: 'flex-end', gap: 4, height: maxHeight + 30, padding: '0 4px' }}>
      {data.map((d, i) => {
        const h = Math.max(2, ((d[valueKey] || 0) / max) * maxHeight)
        const c = colorFn ? colorFn(d, i) : 'var(--accent)'
        return (
          <div key={i} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', flex: 1, minWidth: 0 }}>
            <div style={{ fontSize: 9, color: 'var(--text-dim)', marginBottom: 2, fontFamily: 'var(--font-mono)' }}>
              {d[valueKey] > 0 ? d[valueKey] : ''}
            </div>
            <div style={{ width: '100%', height: h, background: c, borderRadius: '2px 2px 0 0', opacity: 0.85,
              boxShadow: `0 0 6px ${c}44`, transition: 'height 0.3s ease', minHeight: 2 }} />
            <div style={{ fontSize: 9, color: 'var(--text-dim)', marginTop: 4, textAlign: 'center',
              whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: '100%' }}>
              {d[labelKey]}
            </div>
          </div>
        )
      })}
    </div>
  )
}

function HeatCell({ value, max, label }) {
  const intensity = max > 0 ? value / max : 0
  const alpha = 0.08 + intensity * 0.85
  const bg = `rgba(0, 200, 255, ${alpha})`
  const border = intensity > 0.5 ? 'rgba(0,200,255,0.5)' : 'var(--border-dim)'
  return (
    <div title={`${label}: ${value} attacks`} style={{
      background: bg, border: `1px solid ${border}`, borderRadius: 4,
      padding: '8px 4px', textAlign: 'center', cursor: 'default',
      transition: 'background 0.3s',
    }}>
      <div style={{ fontSize: 14, fontWeight: 700, color: intensity > 0.4 ? '#fff' : 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
        {value}
      </div>
      <div style={{ fontSize: 9, color: intensity > 0.6 ? '#cde' : 'var(--text-dim)', marginTop: 2 }}>
        {label}
      </div>
    </div>
  )
}

export default function Heatmap() {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)

  const load = async () => {
    try {
      const r = await apiGet('/heatmap')
      setData(r)
      setError(null)
    } catch (e) {
      setError('Failed to load heatmap data: ' + (e.message || ''))
    }
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 5000)
    return () => clearInterval(id)
  }, [])

  const hasData = data && (
    (data.hourly_attack_frequency?.some(h => h.count > 0)) ||
    (data.attack_type_distribution?.length > 0)
  )

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Attack Heatmap</h1>
          <div style={panelStyles.sub}>Attack patterns, density, and distribution — powered by live incident data</div>
        </div>
      </div>

      {error && <div style={{ ...panelStyles.errBadge, marginBottom: 12 }}>⚠ {error}</div>}

      {!hasData && !error && (
        <div style={{ ...panelStyles.panel, textAlign: 'center', padding: 40 }}>
          <div style={{ fontSize: 32, marginBottom: 12 }}>▦</div>
          <div style={{ color: 'var(--text-secondary)', fontSize: 14 }}>No attack data yet.</div>
          <div style={{ color: 'var(--text-dim)', fontSize: 12, marginTop: 6 }}>Run <code style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent)' }}>python attacker.py --mode all</code> to generate traffic, then check back here.</div>
        </div>
      )}

      {hasData && (
        <>
          {/* Row 1: Hourly heatmap grid + DoW bar */}
          <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 16, marginBottom: 16 }}>
            {/* Hour-of-day heatmap */}
            <div style={panelStyles.panel}>
              <div style={panelStyles.panelHead}>Attack Frequency by Hour of Day (Last 7 Days)</div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(24, 1fr)', gap: 3, marginTop: 8 }}>
                {(data.hourly_attack_frequency || []).map(h => (
                  <HeatCell
                    key={h.hour}
                    value={h.count}
                    max={Math.max(1, ...data.hourly_attack_frequency.map(x => x.count))}
                    label={`${h.hour}:00`}
                  />
                ))}
              </div>
              <div style={{ marginTop: 8, fontSize: 10, color: 'var(--text-dim)' }}>
                Darker cells = more attacks in that hour window. Based on requests that triggered detection rules.
              </div>
            </div>

            {/* Day of week */}
            <div style={panelStyles.panel}>
              <div style={panelStyles.panelHead}>Day of Week Distribution (Last 7 Days)</div>
              <BarChart
                data={data.day_of_week_distribution || []}
                labelKey="day"
                valueKey="count"
                colorFn={() => '#00c8ff'}
                maxHeight={100}
              />
            </div>
          </div>

          {/* Row 2: Attack types + Severity */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 16 }}>
            {/* Attack type distribution */}
            <div style={panelStyles.panel}>
              <div style={panelStyles.panelHead}>Attack Type Distribution (Last 24h)</div>
              {(!data.attack_type_distribution || data.attack_type_distribution.length === 0) ? (
                <div style={panelStyles.empty}>No incidents in last 24 hours</div>
              ) : (
                <>
                  <BarChart
                    data={data.attack_type_distribution}
                    labelKey="attack_type"
                    valueKey="count"
                    colorFn={(d) => ATTACK_COLORS[d.attack_type] || '#7a8fa8'}
                    maxHeight={110}
                  />
                  <div style={{ marginTop: 8 }}>
                    {data.attack_type_distribution.map(d => (
                      <div key={d.attack_type} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid var(--border-dim)', fontSize: 12 }}>
                        <span style={{ color: ATTACK_COLORS[d.attack_type] || '#7a8fa8', fontWeight: 600 }}>{d.attack_type?.replace(/_/g, ' ')}</span>
                        <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text)' }}>{d.count} incidents</span>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>

            {/* Severity distribution */}
            <div style={panelStyles.panel}>
              <div style={panelStyles.panelHead}>Incident Severity Distribution (All Time)</div>
              <BarChart
                data={data.severity_distribution || []}
                labelKey="label"
                valueKey="count"
                colorFn={(d) => SEVERITY_COLORS[d.label] || '#7a8fa8'}
                maxHeight={110}
              />
              <div style={{ marginTop: 8 }}>
                {(data.severity_distribution || []).map(d => (
                  <div key={d.label} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid var(--border-dim)', fontSize: 12 }}>
                    <span style={{ color: SEVERITY_COLORS[d.label] || '#7a8fa8', fontWeight: 600 }}>{d.label}</span>
                    <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text)' }}>{d.count}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Row 3: Endpoint targeting + Top IPs */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 16 }}>
            {/* Endpoint targeting */}
            <div style={panelStyles.panel}>
              <div style={panelStyles.panelHead}>Endpoint Targeting Patterns (Last 24h)</div>
              {(!data.endpoint_targeting || data.endpoint_targeting.length === 0) ? (
                <div style={panelStyles.empty}>No endpoint data</div>
              ) : (
                <div>
                  {data.endpoint_targeting.map((e, i) => {
                    const max = data.endpoint_targeting[0]?.count || 1
                    const pct = (e.count / max) * 100
                    return (
                      <div key={e.endpoint} style={{ marginBottom: 8 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
                          <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '75%' }}>{e.endpoint}</span>
                          <span style={{ color: 'var(--text-secondary)' }}>{e.count}</span>
                        </div>
                        <div style={{ height: 4, background: 'var(--bg-base)', borderRadius: 2 }}>
                          <div style={{ height: '100%', width: `${pct}%`, background: 'var(--accent)', borderRadius: 2, opacity: 0.7 }} />
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </div>

            {/* Top source IPs */}
            <div style={panelStyles.panel}>
              <div style={panelStyles.panelHead}>Top Attack Sources (Last 24h)</div>
              {(!data.top_source_ips || data.top_source_ips.length === 0) ? (
                <div style={panelStyles.empty}>No source data</div>
              ) : (
                <div>
                  {data.top_source_ips.map((ip, i) => {
                    const max = data.top_source_ips[0]?.count || 1
                    const pct = (ip.count / max) * 100
                    const rank_color = i === 0 ? '#ff3d5a' : i < 3 ? '#ffb300' : 'var(--accent)'
                    return (
                      <div key={ip.ip} style={{ marginBottom: 8 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 3 }}>
                          <span style={{ fontFamily: 'var(--font-mono)', color: rank_color }}>{ip.ip}</span>
                          <span style={{ color: 'var(--text-secondary)' }}>{ip.count} hits</span>
                        </div>
                        <div style={{ height: 4, background: 'var(--bg-base)', borderRadius: 2 }}>
                          <div style={{ height: '100%', width: `${pct}%`, background: rank_color, borderRadius: 2, opacity: 0.7 }} />
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Row 4: Hourly timeline */}
          {data.hourly_timeline_24h && data.hourly_timeline_24h.length > 0 && (
            <div style={panelStyles.panel}>
              <div style={panelStyles.panelHead}>Request vs Attack Volume — Last 24h by Hour</div>
              <div style={{ display: 'flex', alignItems: 'flex-end', gap: 4, height: 90, padding: '0 4px', marginTop: 8 }}>
                {data.hourly_timeline_24h.map((h, i) => {
                  const maxTotal = Math.max(1, ...data.hourly_timeline_24h.map(x => x.total || 0))
                  const totalH = Math.max(2, ((h.total || 0) / maxTotal) * 70)
                  const attackH = Math.max(0, ((h.attacks || 0) / maxTotal) * 70)
                  return (
                    <div key={h.hour} title={`Hour ${h.hour}:00 — ${h.total} total, ${h.attacks} attacks`}
                      style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', flex: 1, minWidth: 0 }}>
                      <div style={{ width: '100%', position: 'relative', height: totalH }}>
                        <div style={{ position: 'absolute', bottom: 0, width: '100%', height: totalH, background: 'rgba(0,200,255,0.2)', borderRadius: '2px 2px 0 0' }} />
                        {attackH > 0 && (
                          <div style={{ position: 'absolute', bottom: 0, width: '100%', height: attackH, background: '#ff3d5a99', borderRadius: '2px 2px 0 0' }} />
                        )}
                      </div>
                      <div style={{ fontSize: 8, color: 'var(--text-dim)', marginTop: 3 }}>{h.hour}</div>
                    </div>
                  )
                })}
              </div>
              <div style={{ marginTop: 6, display: 'flex', gap: 16, fontSize: 10, color: 'var(--text-dim)' }}>
                <span><span style={{ display: 'inline-block', width: 10, height: 10, background: 'rgba(0,200,255,0.35)', borderRadius: 2, marginRight: 4 }} />Total requests</span>
                <span><span style={{ display: 'inline-block', width: 10, height: 10, background: '#ff3d5a99', borderRadius: 2, marginRight: 4 }} />Detected attacks</span>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}
