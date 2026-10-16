const BASE = 'http://127.0.0.1:8000'

function token() {
  return localStorage.getItem('bh_token') || ''
}

function authHeaders() {
  return {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${token()}`,
  }
}

export async function apiLogin(username, password) {
  const r = await fetch(`${BASE}/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  if (!r.ok) throw new Error('Invalid credentials')
  return r.json()
}

export async function apiHealth() {
  const r = await fetch(`${BASE}/health`, { headers: authHeaders() })
  return r.json()
}

export async function apiGet(path) {
  const r = await fetch(`${BASE}${path}`, { headers: authHeaders() })
  if (r.status === 401) {
    localStorage.removeItem('bh_token')
    window.location.reload()
    throw new Error('Session expired')
  }
  if (!r.ok) {
    const body = await r.json().catch(() => ({}))
    throw new Error(body.detail || `HTTP ${r.status}`)
  }
  return r.json()
}

export async function apiPost(path, body = {}) {
  const r = await fetch(`${BASE}${path}`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(body),
  })
  if (!r.ok) {
    const errBody = await r.json().catch(() => ({}))
    throw new Error(errBody.detail || `HTTP ${r.status}`)
  }
  return r.json()
}

export async function apiDownload(path, filename) {
  const r = await fetch(`${BASE}${path}`, { headers: authHeaders() })
  if (!r.ok) throw new Error(`HTTP ${r.status}`)
  const blob = await r.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

export const BASE_URL = BASE

export async function apiDelete(path) {
  const r = await fetch(`${BASE}${path}`, {
    method: 'DELETE',
    headers: authHeaders(),
  })
  if (!r.ok) {
    const body = await r.json().catch(() => ({}))
    throw new Error(body.detail || `HTTP ${r.status}`)
  }
  return r.json()
}
