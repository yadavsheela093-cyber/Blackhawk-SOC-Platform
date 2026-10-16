import React, { useState, useEffect } from 'react'
import { apiGet, apiPost, BASE_URL } from '../api.js'
import { panelStyles } from '../components/Badges.jsx'

const FIELDS = [
  { key: 'auto_response_enabled', label: 'Automatic Response Engine', type: 'toggle',
    help: 'When off, the platform still detects and raises alerts/incidents but takes no automatic containment action.' },
  { key: 'brute_force_threshold', label: 'Brute Force Threshold', type: 'number', help: 'Failed /login attempts within 120s before BRUTE_FORCE fires.' },
  { key: 'scan_threshold', label: 'Endpoint Scan Threshold', type: 'number', help: 'Unique endpoints probed within 120s before ENDPOINT_SCAN fires.' },
  { key: 'flood_burst_threshold', label: 'Request Flood Burst Threshold', type: 'number', help: 'Requests within 10s before REQUEST_FLOOD fires.' },
  { key: 'flood_sustained_threshold', label: 'Request Flood Sustained Threshold', type: 'number', help: 'Requests within 60s before REQUEST_FLOOD fires.' },
  { key: 'poll_interval_ms', label: 'Suggested Polling Interval (ms)', type: 'number', help: 'Informational — how often the frontend should poll for updates.' },
]

export default function Settings({ user }) {
  const [settings, setSettings] = useState(null)
  const [error, setError] = useState(null)
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)

  const load = async () => {
    try {
      const s = await apiGet('/settings')
      setSettings(s)
      setError(null)
    } catch { setError('Failed to load settings') }
  }

  useEffect(() => { load() }, [])

  const save = async (partial) => {
    setBusy(true)
    try {
      const updated = await apiPost('/settings', partial)
      setSettings(updated)
      setMsg('Settings saved')
      setTimeout(() => setMsg(''), 2000)
    } catch (e) {
      setMsg(e.message || 'Failed to save')
    } finally {
      setBusy(false)
    }
  }

  if (error) return <div style={panelStyles.errBadge}>⚠ {error}</div>
  if (!settings) return <div style={panelStyles.empty}>Loading settings...</div>

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Settings</h1>
          <div style={panelStyles.sub}>Detection thresholds and response engine configuration</div>
        </div>
      </div>

      {msg && <div style={styles.msg}>{msg}</div>}

      <div style={panelStyles.panel}>
        <div style={panelStyles.panelHead}>Response Engine</div>
        {FIELDS.filter(f => f.type === 'toggle').map(f => (
          <div key={f.key} style={styles.row}>
            <div style={{ flex: 1 }}>
              <div style={{ fontSize: 13, fontWeight: 600 }}>{f.label}</div>
              <div style={{ fontSize: 12, color: 'var(--text-dim)', marginTop: 2 }}>{f.help}</div>
            </div>
            <button
              disabled={busy}
              onClick={() => save({ [f.key]: !settings[f.key] })}
              style={{
                ...styles.toggle,
                background: settings[f.key] ? 'var(--green)' : 'var(--border)',
              }}
            >
              <span style={{ ...styles.toggleKnob, transform: settings[f.key] ? 'translateX(18px)' : 'translateX(0)' }} />
            </button>
          </div>
        ))}
      </div>

      <div style={{ ...panelStyles.panel, marginTop: 16 }}>
        <div style={panelStyles.panelHead}>Detection Thresholds</div>
        {FIELDS.filter(f => f.type === 'number').map(f => (
          <div key={f.key} style={styles.row}>
            <div style={{ flex: 1 }}>
              <div style={{ fontSize: 13, fontWeight: 600 }}>{f.label}</div>
              <div style={{ fontSize: 12, color: 'var(--text-dim)', marginTop: 2 }}>{f.help}</div>
            </div>
            <input
              type="number"
              style={{ ...panelStyles.input, width: 90 }}
              defaultValue={settings[f.key]}
              onBlur={e => {
                const v = Number(e.target.value)
                if (!Number.isNaN(v) && v !== settings[f.key]) save({ [f.key]: v })
              }}
            />
          </div>
        ))}
      </div>

      <div style={{ ...panelStyles.panel, marginTop: 16, marginBottom: 30 }}>
        <div style={panelStyles.panelHead}>System Information</div>
        <InfoRow label="Logged in as" value={user} />
        <InfoRow label="Backend URL" value={BASE_URL} mono />
        <InfoRow label="Frontend" value="React + Vite, polling every 1-2s (no WebSockets)" />
        <InfoRow label="Database" value="SQLite (blackhawk.db), WAL mode, auto-initializes on first run" />
        <InfoRow label="Localhost (127.0.0.1)" value="Fully excluded from detection, logging, and all statistics" />
        <InfoRow label="Theme" value="Toggle dark/light using the ☀/🌙 button in the top bar" />
      </div>
    </div>
  )
}

function InfoRow({ label, value, mono }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', padding: '7px 0', borderBottom: '1px solid var(--border-dim)' }}>
      <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{label}</span>
      <span style={{ fontSize: 12, fontFamily: mono ? 'var(--font-mono)' : 'inherit', color: 'var(--text-primary)' }}>{value}</span>
    </div>
  )
}

const styles = {
  msg: { background: 'rgba(0,200,255,0.08)', border: '1px solid rgba(0,200,255,0.3)', color: 'var(--accent)', borderRadius: 8, padding: '8px 14px', fontSize: 12, marginBottom: 16 },
  row: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16, padding: '10px 0', borderBottom: '1px solid var(--border-dim)' },
  toggle: { width: 38, height: 20, borderRadius: 10, border: 'none', cursor: 'pointer', position: 'relative', flexShrink: 0, transition: 'background 0.2s' },
  toggleKnob: { position: 'absolute', top: 2, left: 2, width: 16, height: 16, borderRadius: '50%', background: '#fff', transition: 'transform 0.2s' },
}
