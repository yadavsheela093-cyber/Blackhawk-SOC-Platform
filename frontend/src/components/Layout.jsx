import React, { useState, useEffect, useRef, useCallback } from 'react'
import { apiGet, apiPost, apiDelete } from '../api.js'
import { fmtTime } from './Badges.jsx'

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard',        icon: '⬡' },
  { id: 'network',   label: 'Network Activity', icon: '≡' },
  { id: 'alerts',    label: 'Alerts',           icon: '◈' },
  { id: 'incidents', label: 'Incidents',        icon: '⚠' },
  { id: 'threatmap', label: 'Threat Map',       icon: '◎' },
  { id: 'heatmap',   label: 'Heatmap',          icon: '▦' },
  { id: 'response',  label: 'Response Center',  icon: '⊘' },
  { id: 'replay',    label: 'Replay Lab',       icon: '▶' },
  { id: 'report',    label: 'Reports',          icon: '◻' },
  { id: 'audit',     label: 'Audit Log',        icon: '⊞' },
  { id: 'settings',  label: 'Settings',         icon: '⚙' },
]

const SEV_COLORS = { CRITICAL: '#ff3d5a', HIGH: '#ffb300', MEDIUM: '#00c8ff', LOW: '#00e676', INFO: '#7a8fa8' }
const TYPE_ICONS  = { INCIDENT: '⚠', RESPONSE: '⊘', STATUS_CHANGE: '↺', ALERT: '◈' }

export default function Layout({ children, page, setPage, user, onLogout, backendOk }) {
  const [theme, setTheme] = useState(() => localStorage.getItem('bh_theme') || 'dark')
  const [notifs, setNotifs] = useState([])
  const [notifOpen, setNotifOpen] = useState(false)
  const notifRef = useRef(null)

  // Apply theme to <html>
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    localStorage.setItem('bh_theme', theme)
  }, [theme])

  const loadNotifs = useCallback(async () => {
    try {
      const data = await apiGet('/notifications')
      setNotifs(data)
    } catch { /* silent */ }
  }, [])

  useEffect(() => {
    loadNotifs()
    const id = setInterval(loadNotifs, 3000)
    return () => clearInterval(id)
  }, [loadNotifs])

  // Close notif panel when clicking outside
  useEffect(() => {
    const handler = (e) => {
      if (notifRef.current && !notifRef.current.contains(e.target)) {
        setNotifOpen(false)
      }
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  const toggleTheme = () => setTheme(t => t === 'dark' ? 'light' : 'dark')

  const unread = notifs.filter(n => !n.read).length

  const markAllRead = async () => {
    try {
      await apiPost('/notifications/mark-read', {})
      setNotifs(prev => prev.map(n => ({ ...n, read: true })))
    } catch { /* silent */ }
  }

  const clearAll = async () => {
    try {
      await apiDelete('/notifications')
      setNotifs([])
      setNotifOpen(false)
    } catch { /* silent */ }
  }

  const isDark = theme === 'dark'

  return (
    <div style={styles.root}>
      {/* Sidebar */}
      <aside style={styles.sidebar(isDark)}>
        <div style={styles.brand}>
          <div style={styles.brandIcon}>⬡</div>
          <div>
            <div style={styles.brandName}>BLACKHAWK</div>
            <div style={styles.brandSub}>SOC PLATFORM</div>
          </div>
        </div>

        <nav style={styles.nav}>
          {NAV_ITEMS.map(item => (
            <button
              key={item.id}
              onClick={() => setPage(item.id)}
              style={{
                ...styles.navItem(isDark),
                ...(page === item.id ? styles.navActive(isDark) : {}),
              }}
            >
              <span style={styles.navIcon}>{item.icon}</span>
              <span>{item.label}</span>
              {page === item.id && <span style={styles.navPip} />}
            </button>
          ))}
        </nav>

        <div style={styles.sideBottom}>
          <div style={styles.statusRow}>
            <span style={{
              ...styles.statusDot,
              background: backendOk === null ? '#7a8fa8' : backendOk ? '#00e676' : '#ff3d5a',
              boxShadow: backendOk ? '0 0 6px #00e67699' : 'none',
            }} />
            <span style={styles.statusLabel(isDark)}>
              {backendOk === null ? 'Checking...' : backendOk ? 'Connected' : 'Reconnecting...'}
            </span>
          </div>
          <div style={styles.userRow}>
            <span style={styles.userAvatar}>{(user || 'U')[0].toUpperCase()}</span>
            <span style={styles.userName(isDark)}>{user}</span>
            <button onClick={onLogout} style={styles.logoutBtn(isDark)} title="Logout">⏻</button>
          </div>
        </div>
      </aside>

      {/* Main */}
      <main style={styles.main}>
        {/* Top bar */}
        <div style={styles.topBar(isDark)}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {backendOk === false && (
              <div style={styles.disconnectedBanner}>
                ⚠ Backend offline — retrying...
              </div>
            )}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            {/* Theme toggle */}
            <button
              onClick={toggleTheme}
              title={`Switch to ${isDark ? 'light' : 'dark'} mode`}
              style={styles.iconBtn(isDark)}
            >
              {isDark ? '☀' : '🌙'}
            </button>

            {/* Notification bell */}
            <div ref={notifRef} style={{ position: 'relative' }}>
              <button
                onClick={() => { setNotifOpen(o => !o); if (!notifOpen && unread > 0) markAllRead() }}
                style={styles.iconBtn(isDark)}
                title="Notifications"
              >
                🔔
                {unread > 0 && (
                  <span className="notif-pulse" style={styles.notifBadge}>
                    {unread > 9 ? '9+' : unread}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div style={styles.notifPanel(isDark)}>
                  <div style={styles.notifHeader(isDark)}>
                    <span style={{ fontWeight: 700, fontSize: 13 }}>Notifications</span>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <button onClick={markAllRead} style={styles.notifAction(isDark)}>Mark all read</button>
                      <button onClick={clearAll} style={styles.notifAction(isDark)}>Clear</button>
                    </div>
                  </div>
                  <div style={styles.notifList}>
                    {notifs.length === 0 && (
                      <div style={{ color: 'var(--text-dim)', fontSize: 12, padding: '20px', textAlign: 'center' }}>
                        No notifications
                      </div>
                    )}
                    {notifs.map(n => (
                      <div
                        key={n.id}
                        onClick={() => n.incident_id && setPage('incidents')}
                        style={{
                          ...styles.notifItem(isDark),
                          opacity: n.read ? 0.65 : 1,
                          cursor: n.incident_id ? 'pointer' : 'default',
                          borderLeft: `3px solid ${SEV_COLORS[n.severity] || '#7a8fa8'}`,
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                          <span style={{ fontSize: 11, fontWeight: 700, color: SEV_COLORS[n.severity] }}>
                            {TYPE_ICONS[n.type] || '•'} {n.title}
                          </span>
                          {!n.read && <span style={{ width: 6, height: 6, borderRadius: '50%', background: 'var(--accent)', flexShrink: 0 }} />}
                        </div>
                        <div style={{ fontSize: 11, color: 'var(--text-secondary)', marginTop: 2, lineHeight: 1.4 }}>
                          {n.detail?.slice(0, 80)}{(n.detail?.length || 0) > 80 ? '…' : ''}
                        </div>
                        <div style={{ fontSize: 10, color: 'var(--text-dim)', marginTop: 3 }}>
                          {fmtTime(n.timestamp)}
                          {n.ip && ` · ${n.ip}`}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        <div style={styles.content}>{children}</div>
      </main>
    </div>
  )
}

const styles = {
  root: { display: 'flex', height: '100vh', overflow: 'hidden' },

  sidebar: (isDark) => ({
    width: 210,
    flexShrink: 0,
    background: isDark ? '#060a0f' : '#1a202c',
    borderRight: `1px solid ${isDark ? '#111e30' : '#2d3748'}`,
    display: 'flex',
    flexDirection: 'column',
    overflow: 'hidden',
  }),

  brand: {
    padding: '22px 18px 18px',
    display: 'flex',
    alignItems: 'center',
    gap: 10,
    borderBottom: '1px solid rgba(255,255,255,0.06)',
  },
  brandIcon: { fontSize: 22, color: '#00c8ff' },
  brandName: { fontSize: 14, fontWeight: 800, color: '#e8edf5', letterSpacing: '0.08em' },
  brandSub: { fontSize: 9, color: '#4a5d72', letterSpacing: '0.15em', marginTop: 1 },

  nav: { flex: 1, padding: '10px 8px', overflowY: 'auto', overflowX: 'hidden' },

  navItem: (isDark) => ({
    display: 'flex',
    alignItems: 'center',
    gap: 9,
    width: '100%',
    padding: '9px 10px',
    background: 'none',
    border: 'none',
    borderRadius: 7,
    color: '#7a8fa8',
    fontSize: 12,
    fontWeight: 500,
    cursor: 'pointer',
    textAlign: 'left',
    position: 'relative',
    transition: 'background 0.15s, color 0.15s',
  }),

  navActive: (isDark) => ({
    background: 'rgba(0,200,255,0.1)',
    color: '#00c8ff',
    fontWeight: 600,
  }),

  navIcon: { fontSize: 14, width: 18, textAlign: 'center', flexShrink: 0 },
  navPip: {
    position: 'absolute', right: 10, width: 5, height: 5,
    borderRadius: '50%', background: '#00c8ff', boxShadow: '0 0 6px #00c8ff',
  },

  sideBottom: {
    padding: '12px 14px 16px',
    borderTop: '1px solid rgba(255,255,255,0.06)',
  },

  statusRow: { display: 'flex', alignItems: 'center', gap: 7, marginBottom: 10 },
  statusDot: { width: 7, height: 7, borderRadius: '50%', flexShrink: 0 },
  statusLabel: (isDark) => ({ fontSize: 11, color: '#4a5d72' }),

  userRow: { display: 'flex', alignItems: 'center', gap: 8 },
  userAvatar: {
    width: 26, height: 26, borderRadius: '50%',
    background: 'rgba(0,200,255,0.15)', color: '#00c8ff',
    display: 'flex', alignItems: 'center', justifyContent: 'center',
    fontSize: 11, fontWeight: 700, flexShrink: 0,
  },
  userName: (isDark) => ({ fontSize: 12, color: '#7a8fa8', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }),
  logoutBtn: (isDark) => ({
    background: 'none', border: 'none', color: '#4a5d72',
    fontSize: 14, cursor: 'pointer', padding: '2px 4px',
  }),

  main: { flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' },

  topBar: (isDark) => ({
    height: 44,
    background: 'var(--bg-panel)',
    borderBottom: '1px solid var(--border-dim)',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    padding: '0 20px',
    flexShrink: 0,
  }),

  disconnectedBanner: {
    background: '#ff3d5a15', border: '1px solid #ff3d5a44',
    color: '#ff3d5a', borderRadius: 6, padding: '4px 12px', fontSize: 12,
  },

  content: { flex: 1, overflowY: 'auto', padding: '28px 32px 40px' },

  iconBtn: (isDark) => ({
    background: 'transparent',
    border: '1px solid var(--border)',
    borderRadius: 7,
    padding: '5px 9px',
    fontSize: 14,
    color: 'var(--text-secondary)',
    cursor: 'pointer',
    position: 'relative',
    transition: 'border-color 0.15s',
  }),

  notifBadge: {
    position: 'absolute', top: -6, right: -6,
    background: '#ff3d5a', color: '#fff',
    borderRadius: '50%', minWidth: 16, height: 16,
    display: 'flex', alignItems: 'center', justifyContent: 'center',
    fontSize: 9, fontWeight: 800, lineHeight: 1,
    padding: '0 3px',
  },

  notifPanel: (isDark) => ({
    position: 'absolute', top: 36, right: 0, zIndex: 9999,
    width: 360,
    background: 'var(--bg-card)',
    border: '1px solid var(--border)',
    borderRadius: 12,
    boxShadow: '0 8px 32px rgba(0,0,0,0.4)',
    overflow: 'hidden',
  }),

  notifHeader: (isDark) => ({
    display: 'flex', justifyContent: 'space-between', alignItems: 'center',
    padding: '12px 16px', borderBottom: '1px solid var(--border-dim)',
    color: 'var(--text-primary)',
  }),

  notifAction: (isDark) => ({
    background: 'none', border: 'none', color: 'var(--accent)',
    fontSize: 11, cursor: 'pointer', padding: '2px 4px',
  }),

  notifList: { maxHeight: 380, overflowY: 'auto' },

  notifItem: (isDark) => ({
    padding: '10px 14px',
    borderBottom: '1px solid var(--border-dim)',
    transition: 'background 0.1s',
  }),
}
