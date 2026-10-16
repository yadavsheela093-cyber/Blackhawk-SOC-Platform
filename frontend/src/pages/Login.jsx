import React, { useState } from 'react'
import { apiLogin } from '../api.js'

export default function Login({ onLogin, backendOk }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      const data = await apiLogin(username, password)
      onLogin(data)
    } catch (err) {
      setError('Invalid credentials. Try admin/admin123')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div style={styles.root}>
      {/* Animated grid background */}
      <div style={styles.grid} />

      <div style={styles.card}>
        <div style={styles.icon}>⬡</div>
        <div style={styles.title}>BLACKHAWK</div>
        <div style={styles.subtitle}>Security Operations Center</div>

        {backendOk === false && (
          <div style={styles.warnBanner}>
            ⚠ Backend unreachable — is the server running?
          </div>
        )}

        <form onSubmit={handleSubmit} style={styles.form}>
          <div style={styles.field}>
            <label style={styles.label}>Username</label>
            <input
              style={styles.input}
              value={username}
              onChange={e => setUsername(e.target.value)}
              placeholder="admin"
              autoComplete="username"
              required
            />
          </div>
          <div style={styles.field}>
            <label style={styles.label}>Password</label>
            <input
              style={styles.input}
              type="password"
              value={password}
              onChange={e => setPassword(e.target.value)}
              placeholder="••••••••"
              autoComplete="current-password"
              required
            />
          </div>

          {error && <div style={styles.error}>{error}</div>}

          <button
            type="submit"
            style={{ ...styles.btn, opacity: loading ? 0.7 : 1 }}
            disabled={loading}
          >
            {loading ? 'Authenticating...' : 'Sign In'}
          </button>
        </form>

        <div style={styles.hint}>
          <span style={{ color: 'var(--text-dim)' }}>Credentials: </span>
          admin / admin123 · analyst / analyst123
        </div>
      </div>
    </div>
  )
}

const styles = {
  root: {
    minHeight: '100vh',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    background: 'var(--bg-base)',
    position: 'relative',
    overflow: 'hidden',
  },
  grid: {
    position: 'absolute',
    inset: 0,
    backgroundImage: `
      linear-gradient(rgba(0,200,255,0.03) 1px, transparent 1px),
      linear-gradient(90deg, rgba(0,200,255,0.03) 1px, transparent 1px)
    `,
    backgroundSize: '40px 40px',
    pointerEvents: 'none',
  },
  card: {
    background: 'var(--bg-panel)',
    border: '1px solid var(--border)',
    borderRadius: 16,
    padding: '48px 40px',
    width: 400,
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'center',
    boxShadow: '0 0 60px rgba(0,200,255,0.06)',
    position: 'relative',
  },
  icon: {
    fontSize: 48,
    color: 'var(--accent)',
    filter: 'drop-shadow(0 0 16px var(--accent-glow))',
    marginBottom: 12,
    lineHeight: 1,
  },
  title: {
    fontSize: 24,
    fontWeight: 800,
    letterSpacing: '0.15em',
    color: 'var(--text-primary)',
    marginBottom: 4,
  },
  subtitle: {
    fontSize: 12,
    color: 'var(--text-secondary)',
    letterSpacing: '0.08em',
    marginBottom: 32,
    textTransform: 'uppercase',
  },
  warnBanner: {
    background: '#ff3d5a15',
    border: '1px solid #ff3d5a44',
    borderRadius: 8,
    padding: '10px 16px',
    color: '#ff3d5a',
    fontSize: 13,
    width: '100%',
    marginBottom: 20,
    textAlign: 'center',
  },
  form: {
    width: '100%',
    display: 'flex',
    flexDirection: 'column',
    gap: 16,
  },
  field: {
    display: 'flex',
    flexDirection: 'column',
    gap: 6,
  },
  label: {
    fontSize: 12,
    fontWeight: 600,
    color: 'var(--text-secondary)',
    letterSpacing: '0.05em',
    textTransform: 'uppercase',
  },
  input: {
    background: 'var(--bg-card)',
    border: '1px solid var(--border)',
    borderRadius: 8,
    padding: '10px 14px',
    color: 'var(--text-primary)',
    fontSize: 14,
    outline: 'none',
    transition: 'border-color 0.15s',
  },
  error: {
    background: '#ff3d5a15',
    border: '1px solid #ff3d5a44',
    borderRadius: 8,
    padding: '10px 14px',
    color: '#ff3d5a',
    fontSize: 13,
  },
  btn: {
    background: 'var(--accent)',
    color: '#000',
    border: 'none',
    borderRadius: 8,
    padding: '12px',
    fontSize: 14,
    fontWeight: 700,
    letterSpacing: '0.05em',
    cursor: 'pointer',
    transition: 'opacity 0.15s',
    marginTop: 4,
  },
  hint: {
    marginTop: 24,
    fontSize: 12,
    color: 'var(--text-secondary)',
    textAlign: 'center',
  },
}
