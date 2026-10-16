import React, { useState, useEffect, useRef } from 'react'
import { apiGet } from '../api.js'
import { fmtTime, panelStyles } from '../components/Badges.jsx'

const EVENT_COLORS = { REQUEST: '#00c8ff', ALERT: '#ffb300', RESPONSE: '#ff3d5a' }
const PLAY_INTERVAL_MS = 500

export default function ReplayLab({ initialIncidentId }) {
  const [mode, setMode] = useState(initialIncidentId ? 'incident' : 'ip')
  const [ipInput, setIpInput] = useState('')
  const [incidentInput, setIncidentInput] = useState(initialIncidentId ? String(initialIncidentId) : '')
  const [events, setEvents] = useState([])
  const [stepIndex, setStepIndex] = useState(0)
  const [playing, setPlaying] = useState(false)
  const [live, setLive] = useState(false)
  const [error, setError] = useState(null)
  const [loaded, setLoaded] = useState(false)
  const wasAtEndRef = useRef(true)

  const fetchReplay = async (silent) => {
    try {
      const params = new URLSearchParams()
      if (mode === 'ip' && ipInput.trim()) params.set('ip', ipInput.trim())
      if (mode === 'incident' && incidentInput.trim()) params.set('incident_id', incidentInput.trim())
      if (!params.toString()) { if (!silent) setError('Enter an IP or Incident ID'); return }
      const data = await apiGet(`/replay?${params.toString()}`)
      wasAtEndRef.current = stepIndex >= events.length
      setEvents(data.events)
      setStepIndex(prev => (wasAtEndRef.current ? data.events.length : prev))
      setLoaded(true)
      setError(null)
    } catch (e) {
      setError(e.message || 'Failed to load replay data')
    }
  }

  useEffect(() => {
    if (!loaded || !live) return
    const id = setInterval(() => fetchReplay(true), 2000)
    return () => clearInterval(id)
  }, [live, loaded, mode, ipInput, incidentInput])

  useEffect(() => {
    if (!playing) return
    if (stepIndex >= events.length) { setPlaying(false); return }
    const id = setTimeout(() => setStepIndex(i => Math.min(events.length, i + 1)), PLAY_INTERVAL_MS)
    return () => clearTimeout(id)
  }, [playing, stepIndex, events.length])

  const visibleEvents = events.slice(0, stepIndex)
  const current = visibleEvents[visibleEvents.length - 1]

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Replay Lab</h1>
          <div style={panelStyles.sub}>Step through an attack chronologically — request → rule → alert → response</div>
        </div>
        {error && <div style={panelStyles.errBadge}>⚠ {error}</div>}
      </div>

      <div style={panelStyles.panel}>
        <div style={styles.controlsRow}>
          <select style={{ ...panelStyles.input, width: 140 }} value={mode} onChange={e => setMode(e.target.value)}>
            <option value="ip">By IP</option>
            <option value="incident">By Incident ID</option>
          </select>
          {mode === 'ip'
            ? <input style={panelStyles.input} placeholder="Source IP, e.g. 127.0.0.1" value={ipInput} onChange={e => setIpInput(e.target.value)} />
            : <input style={panelStyles.input} placeholder="Incident ID, e.g. 3" value={incidentInput} onChange={e => setIncidentInput(e.target.value)} />
          }
          <button style={panelStyles.btn} onClick={() => fetchReplay(false)}>Load Timeline</button>
          {loaded && (
            <button style={{ ...panelStyles.btnGhost, ...(live ? { color: 'var(--green)', borderColor: 'var(--green)' } : {}) }} onClick={() => setLive(l => !l)}>
              {live ? '⦿ Live tracking' : 'Enable live tracking'}
            </button>
          )}
        </div>

        {loaded && (
          <>
            <div style={styles.playbackRow}>
              <button style={panelStyles.btnGhost} onClick={() => { setPlaying(false); setStepIndex(0) }}>⏮ Reset</button>
              <button style={panelStyles.btnGhost} onClick={() => { setPlaying(false); setStepIndex(i => Math.max(0, i - 1)) }}>◀ Step Back</button>
              <button style={panelStyles.btn} onClick={() => setPlaying(p => !p)}>{playing ? '⏸ Pause' : '▶ Play'}</button>
              <button style={panelStyles.btnGhost} onClick={() => { setPlaying(false); setStepIndex(i => Math.min(events.length, i + 1)) }}>Step Forward ▶</button>
              <button style={panelStyles.btnGhost} onClick={() => setStepIndex(events.length)}>Skip to End ⏭</button>
              <span style={{ fontSize: 12, color: 'var(--text-dim)', marginLeft: 'auto' }}>{stepIndex} / {events.length} events</span>
            </div>
            <div style={styles.progressTrack}>
              <div style={{ ...styles.progressFill, width: `${events.length ? (stepIndex / events.length) * 100 : 0}%` }} />
            </div>
          </>
        )}
      </div>

      {loaded && (
        <div style={{ ...panelStyles.panel, marginTop: 16 }}>
          <div style={panelStyles.panelHead}>Timeline ({mode === 'ip' ? ipInput : `Incident #${incidentInput}`})</div>
          {visibleEvents.length === 0
            ? <div style={panelStyles.empty}>Press Play or Step Forward to begin replay</div>
            : (
              <div style={styles.timeline}>
                {visibleEvents.map((e, i) => {
                  const isCurrent = i === visibleEvents.length - 1
                  return (
                    <div key={i} style={{ ...styles.row, opacity: isCurrent ? 1 : 0.55 }}>
                      <span style={{ ...styles.dot, background: EVENT_COLORS[e.type] || '#7a8fa8', boxShadow: isCurrent ? `0 0 8px ${EVENT_COLORS[e.type] || '#7a8fa8'}` : 'none' }} />
                      <div style={{ flex: 1 }}>
                        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                          <span style={{ fontSize: 11, fontWeight: 700, color: EVENT_COLORS[e.type] || '#7a8fa8' }}>{e.type}</span>
                          <span style={{ fontSize: 13, fontWeight: 600 }}>{e.label}</span>
                          {e.incident_id && <span style={{ fontSize: 11, color: 'var(--text-dim)', fontFamily: 'var(--font-mono)' }}>#{e.incident_id}</span>}
                        </div>
                        <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{e.detail}</div>
                        <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{fmtTime(e.timestamp)}</div>
                      </div>
                    </div>
                  )
                })}
              </div>
            )
          }
        </div>
      )}
    </div>
  )
}

const styles = {
  controlsRow: { display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' },
  playbackRow: { display: 'flex', gap: 8, alignItems: 'center', marginTop: 16, flexWrap: 'wrap' },
  progressTrack: { height: 4, background: 'var(--border)', borderRadius: 2, marginTop: 10, overflow: 'hidden' },
  progressFill: { height: '100%', background: 'var(--accent)', transition: 'width 0.2s' },
  timeline: { display: 'flex', flexDirection: 'column', gap: 14, maxHeight: 480, overflowY: 'auto' },
  row: { display: 'flex', gap: 12, alignItems: 'flex-start' },
  dot: { width: 10, height: 10, borderRadius: '50%', marginTop: 4, flexShrink: 0 },
}
