import React, { useState, useEffect } from 'react'
import { apiGet, apiPost } from '../api.js'
import { fmtTime, panelStyles } from '../components/Badges.jsx'

const ALL_RESPONSE_ACTIONS = ['BLOCK', 'AUTO_BLOCK', 'AUTO_BLOCKED', 'UNBLOCK', 'RATE_LIMIT', 'RATE_LIMIT_REMOVE',
  'AUTO_RATE_LIMITED', 'TEMP_BLOCK', 'WATCHLIST_ADD', 'WATCHLIST_REMOVE',
  'QUARANTINE', 'QUARANTINE_REMOVE', 'ESCALATE', 'EVIDENCE_PRESERVED', 'IOC_GENERATED']

export default function ResponseCenter() {
  const [blocked, setBlocked] = useState([])
  const [rateLimited, setRateLimited] = useState([])
  const [watchlist, setWatchlist] = useState([])
  const [quarantine, setQuarantine] = useState([])
  const [recentActions, setRecentActions] = useState([])
  const [error, setError] = useState(null)
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)

  // Form state
  const [blockIp, setBlockIp] = useState('')
  const [blockReason, setBlockReason] = useState('')
  const [unblockIp, setUnblockIp] = useState('')
  const [rlIp, setRlIp] = useState('')
  const [rlMax, setRlMax] = useState(5)
  const [rlWindow, setRlWindow] = useState(10)
  const [rlDuration, setRlDuration] = useState(300)
  const [tempBlockIp, setTempBlockIp] = useState('')
  const [tempBlockDuration, setTempBlockDuration] = useState(300)
  const [watchlistIp, setWatchlistIp] = useState('')
  const [watchlistLevel, setWatchlistLevel] = useState('ELEVATED')
  const [quarantineIp, setQuarantineIp] = useState('')

  const load = async () => {
    try {
      const [b, r, a, wl, q] = await Promise.all([
        apiGet('/blocked-ips'), apiGet('/rate-limits'), apiGet('/audit-log'),
        apiGet('/watchlist'), apiGet('/quarantine'),
      ])
      setBlocked(b)
      setRateLimited(r)
      setWatchlist(wl)
      setQuarantine(q)
      setRecentActions(a.filter(x => ALL_RESPONSE_ACTIONS.includes(x.action)).slice(0, 30))
      setError(null)
    } catch { setError('Failed to fetch response data') }
  }

  useEffect(() => {
    load()
    const id = setInterval(load, 2000)
    return () => clearInterval(id)
  }, [])

  const run = async (fn, successMsg) => {
    setBusy(true)
    setMsg('')
    try {
      await fn()
      setMsg(successMsg)
      await load()
    } catch (e) {
      setMsg('⚠ ' + (e.message || 'Action failed'))
    } finally {
      setBusy(false)
    }
  }

  const doBlock = () => {
    if (!blockIp.trim()) return
    run(() => apiPost('/response/block', { ip: blockIp.trim(), reason: blockReason || undefined }),
        `✓ Permanently blocked ${blockIp.trim()}`)
    setBlockIp(''); setBlockReason('')
  }

  const doTempBlock = () => {
    if (!tempBlockIp.trim()) return
    run(() => apiPost('/response/temp-block', { ip: tempBlockIp.trim(), duration_seconds: Number(tempBlockDuration) }),
        `✓ Temporarily blocked ${tempBlockIp.trim()} for ${tempBlockDuration}s`)
    setTempBlockIp('')
  }

  const doUnblock = (ip) => {
    const target = ip || unblockIp.trim()
    if (!target) return
    run(() => apiPost(`/unblock/${target}`, {}), `✓ Unblocked ${target}`)
    if (!ip) setUnblockIp('')
  }

  const doRateLimit = () => {
    if (!rlIp.trim()) return
    run(() => apiPost('/response/rate-limit', {
      ip: rlIp.trim(), max_per_window: Number(rlMax), window_seconds: Number(rlWindow), duration_seconds: Number(rlDuration),
    }), `✓ Rate limited ${rlIp.trim()}`)
    setRlIp('')
  }

  const doRemoveRateLimit = (ip) => run(() => apiPost(`/response/rate-limit/${ip}/remove`, {}), `✓ Rate limit removed for ${ip}`)

  const doWatchlist = () => {
    if (!watchlistIp.trim()) return
    run(() => apiPost('/response/watchlist', { ip: watchlistIp.trim(), level: watchlistLevel, reason: 'Added via Response Center' }),
        `✓ Added ${watchlistIp.trim()} to watchlist [${watchlistLevel}]`)
    setWatchlistIp('')
  }

  const doRemoveWatchlist = (ip) => run(() => apiPost(`/response/watchlist/${ip}/remove`, {}), `✓ Removed ${ip} from watchlist`)

  const doQuarantine = () => {
    if (!quarantineIp.trim()) return
    run(() => apiPost('/response/quarantine', { ip: quarantineIp.trim(), reason: 'Quarantined via Response Center' }),
        `✓ Quarantined ${quarantineIp.trim()}`)
    setQuarantineIp('')
  }

  const doReleaseQuarantine = (ip) => run(() => apiPost(`/response/quarantine/${ip}/remove`, {}), `✓ Released ${ip} from quarantine`)

  return (
    <div>
      <div style={panelStyles.header}>
        <div>
          <h1 style={panelStyles.h1}>Response Center</h1>
          <div style={panelStyles.sub}>Containment actions — block, rate limit, watchlist, quarantine, escalate</div>
        </div>
        {error && <div style={panelStyles.errBadge}>⚠ {error}</div>}
      </div>

      {msg && (
        <div style={{
          background: msg.startsWith('⚠') ? 'rgba(255,61,90,0.08)' : 'rgba(0,200,255,0.08)',
          border: msg.startsWith('⚠') ? '1px solid rgba(255,61,90,0.3)' : '1px solid rgba(0,200,255,0.3)',
          color: msg.startsWith('⚠') ? 'var(--red)' : 'var(--accent)',
          borderRadius: 8, padding: '8px 14px', fontSize: 12, marginBottom: 16
        }}>{msg}</div>
      )}

      {/* ─── Action forms ─────────────────────────────────────────────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 16, marginBottom: 16 }}>
        {/* Permanent block */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>⊘ Permanent Block</div>
          <div style={formCol}>
            <input style={panelStyles.input} placeholder="IP address" value={blockIp} onChange={e => setBlockIp(e.target.value)} />
            <input style={panelStyles.input} placeholder="Reason (optional)" value={blockReason} onChange={e => setBlockReason(e.target.value)} />
            <button style={panelStyles.btnDanger} disabled={busy || !blockIp.trim()} onClick={doBlock}>Block IP</button>
          </div>
        </div>

        {/* Temporary block */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>⏱ Temporary Block</div>
          <div style={formCol}>
            <input style={panelStyles.input} placeholder="IP address" value={tempBlockIp} onChange={e => setTempBlockIp(e.target.value)} />
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <input style={{ ...panelStyles.input, flex: 1 }} type="number" min={30} value={tempBlockDuration} onChange={e => setTempBlockDuration(e.target.value)} />
              <span style={{ fontSize: 11, color: 'var(--text-dim)', whiteSpace: 'nowrap' }}>seconds</span>
            </div>
            <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>Auto-expires after {Math.round(tempBlockDuration / 60)}m {tempBlockDuration % 60}s</div>
            <button style={panelStyles.btnDanger} disabled={busy || !tempBlockIp.trim()} onClick={doTempBlock}>Temp Block</button>
          </div>
        </div>

        {/* Unblock */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>✓ Unblock IP</div>
          <div style={formCol}>
            <input style={panelStyles.input} placeholder="IP address" value={unblockIp} onChange={e => setUnblockIp(e.target.value)} />
            <button style={panelStyles.btn} disabled={busy || !unblockIp.trim()} onClick={() => doUnblock()}>Unblock IP</button>
          </div>
        </div>

        {/* Rate limit */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>⧖ Rate Limit</div>
          <div style={formCol}>
            <input style={panelStyles.input} placeholder="IP address" value={rlIp} onChange={e => setRlIp(e.target.value)} />
            <div style={{ display: 'flex', gap: 8 }}>
              <input style={{ ...panelStyles.input, flex: 1 }} type="number" min={1} value={rlMax} onChange={e => setRlMax(e.target.value)} title="Max requests" />
              <input style={{ ...panelStyles.input, flex: 1 }} type="number" min={1} value={rlWindow} onChange={e => setRlWindow(e.target.value)} title="Window (s)" />
            </div>
            <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{rlMax} req / {rlWindow}s · active for {rlDuration}s</div>
            <input style={panelStyles.input} type="number" min={10} value={rlDuration} onChange={e => setRlDuration(e.target.value)} placeholder="Duration (s)" />
            <button style={panelStyles.btn} disabled={busy || !rlIp.trim()} onClick={doRateLimit}>Apply Rate Limit</button>
          </div>
        </div>

        {/* Watchlist */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>◉ Watchlist</div>
          <div style={formCol}>
            <input style={panelStyles.input} placeholder="IP address" value={watchlistIp} onChange={e => setWatchlistIp(e.target.value)} />
            <select style={{ ...panelStyles.input, cursor: 'pointer' }} value={watchlistLevel} onChange={e => setWatchlistLevel(e.target.value)}>
              <option value="MONITOR">MONITOR</option>
              <option value="ELEVATED">ELEVATED</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
            <button style={panelStyles.btn} disabled={busy || !watchlistIp.trim()} onClick={doWatchlist}>Add to Watchlist</button>
          </div>
        </div>

        {/* Quarantine */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>◈ Quarantine</div>
          <div style={formCol}>
            <input style={panelStyles.input} placeholder="IP address" value={quarantineIp} onChange={e => setQuarantineIp(e.target.value)} />
            <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>Isolates IP for deep investigation. Logs all subsequent traffic for evidence.</div>
            <button style={{ ...panelStyles.btnDanger, background: 'rgba(191,111,255,0.15)', borderColor: '#bf6fff55', color: '#bf6fff' }}
              disabled={busy || !quarantineIp.trim()} onClick={doQuarantine}>Quarantine IP</button>
          </div>
        </div>
      </div>

      {/* ─── Active lists ──────────────────────────────────────────────────── */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 16 }}>
        {/* Blocked IPs */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Blocked IPs ({blocked.length})</div>
          {blocked.length === 0
            ? <div style={panelStyles.empty}>No IPs currently blocked</div>
            : blocked.map(b => (
              <div key={b.id} style={itemRow}>
                <div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: 13, color: 'var(--red)' }}>{b.ip}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{b.reason}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{fmtTime(b.blocked_at)} · by {b.blocked_by || 'SYSTEM'}</div>
                </div>
                <button style={panelStyles.btnGhost} disabled={busy} onClick={() => doUnblock(b.ip)}>Unblock</button>
              </div>
            ))
          }
        </div>

        {/* Rate limited */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Rate Limited IPs ({rateLimited.length})</div>
          {rateLimited.length === 0
            ? <div style={panelStyles.empty}>No IPs currently rate limited</div>
            : rateLimited.map(r => (
              <div key={r.id} style={itemRow}>
                <div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: 13, color: 'var(--yellow)' }}>{r.ip}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{r.max_per_window} req / {r.window_seconds}s · until {fmtTime(r.limited_until)}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{r.reason}</div>
                </div>
                <button style={panelStyles.btnGhost} disabled={busy} onClick={() => doRemoveRateLimit(r.ip)}>Remove</button>
              </div>
            ))
          }
        </div>

        {/* Watchlist */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Watchlist ({watchlist.length})</div>
          {watchlist.length === 0
            ? <div style={panelStyles.empty}>No IPs on watchlist</div>
            : watchlist.map(w => (
              <div key={w.ip} style={itemRow}>
                <div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: 13, color: 'var(--accent)' }}>{w.ip}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>Level: <b style={{ color: w.level === 'CRITICAL' ? 'var(--red)' : w.level === 'ELEVATED' ? 'var(--yellow)' : 'var(--text)' }}>{w.level}</b></div>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{w.reason} · {fmtTime(w.added_at)}</div>
                </div>
                <button style={panelStyles.btnGhost} disabled={busy} onClick={() => doRemoveWatchlist(w.ip)}>Remove</button>
              </div>
            ))
          }
        </div>

        {/* Quarantine */}
        <div style={panelStyles.panel}>
          <div style={panelStyles.panelHead}>Quarantine ({quarantine.length})</div>
          {quarantine.length === 0
            ? <div style={panelStyles.empty}>No IPs in quarantine</div>
            : quarantine.map(q => (
              <div key={q.ip} style={itemRow}>
                <div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontSize: 13, color: '#bf6fff' }}>{q.ip}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{q.reason}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>Quarantined {fmtTime(q.added_at)} by {q.added_by}</div>
                </div>
                <button style={panelStyles.btnGhost} disabled={busy} onClick={() => doReleaseQuarantine(q.ip)}>Release</button>
              </div>
            ))
          }
        </div>
      </div>

      {/* Recent response actions */}
      <div style={{ ...panelStyles.panel, marginBottom: 30 }}>
        <div style={panelStyles.panelHead}>Recent Response Actions</div>
        {recentActions.length === 0
          ? <div style={panelStyles.empty}>No response actions recorded yet</div>
          : (
            <table style={panelStyles.table}>
              <thead><tr>{['Time', 'Actor', 'Action', 'Detail'].map(h => <th key={h} style={panelStyles.th}>{h}</th>)}</tr></thead>
              <tbody>
                {recentActions.map(a => (
                  <tr key={a.id} style={panelStyles.tr}>
                    <td style={{ ...panelStyles.td, fontSize: 11, color: 'var(--text-dim)' }}>{fmtTime(a.timestamp)}</td>
                    <td style={panelStyles.td}>{a.actor}</td>
                    <td style={{ ...panelStyles.td, fontWeight: 700, fontSize: 12 }}>{a.action.replace(/_/g, ' ')}</td>
                    <td style={{ ...panelStyles.td, fontSize: 12, color: 'var(--text-secondary)' }}>{a.detail}</td>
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

const formCol = { display: 'flex', flexDirection: 'column', gap: 10 }
const itemRow = { display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 0', borderBottom: '1px solid var(--border-dim)', gap: 10 }
