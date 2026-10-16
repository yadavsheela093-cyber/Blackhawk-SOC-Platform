import React, { useState, useEffect, useCallback } from 'react'
import { apiHealth } from './api.js'
import Login from './pages/Login.jsx'
import Layout from './components/Layout.jsx'
import Dashboard from './pages/Dashboard.jsx'
import NetworkActivity from './pages/NetworkActivity.jsx'
import Alerts from './pages/Alerts.jsx'
import Incidents from './pages/Incidents.jsx'
import IncidentDetail from './pages/IncidentDetail.jsx'
import ResponseCenter from './pages/ResponseCenter.jsx'
import ReplayLab from './pages/ReplayLab.jsx'
import Reports from './pages/Reports.jsx'
import AuditLog from './pages/AuditLog.jsx'
import Settings from './pages/Settings.jsx'
import ThreatMap from './pages/ThreatMap.jsx'
import Heatmap from './pages/Heatmap.jsx'

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('bh_token'))
  const [user, setUser] = useState(localStorage.getItem('bh_user'))
  const [page, setPage] = useState('dashboard')
  const [selectedIncidentId, setSelectedIncidentId] = useState(null)
  const [backendOk, setBackendOk] = useState(null)

  const checkBackend = useCallback(async () => {
    try {
      await apiHealth()
      setBackendOk(true)
    } catch {
      setBackendOk(false)
    }
  }, [])

  useEffect(() => {
    checkBackend()
    const id = setInterval(checkBackend, 5000)
    return () => clearInterval(id)
  }, [checkBackend])

  const handleLogin = (data) => {
    localStorage.setItem('bh_token', data.token)
    localStorage.setItem('bh_user', data.username)
    setToken(data.token)
    setUser(data.username)
  }

  const handleLogout = () => {
    localStorage.removeItem('bh_token')
    localStorage.removeItem('bh_user')
    setToken(null)
    setUser(null)
    setPage('dashboard')
    setSelectedIncidentId(null)
  }

  const goToIncident = (id) => {
    setSelectedIncidentId(id)
    setPage('incidents')
  }

  const setPageAndClearIncident = (p) => {
    setSelectedIncidentId(null)
    setPage(p)
  }

  if (!token) {
    return <Login onLogin={handleLogin} backendOk={backendOk} />
  }

  let body
  if (page === 'incidents' && selectedIncidentId) {
    body = <IncidentDetail incidentId={selectedIncidentId} onBack={() => setSelectedIncidentId(null)} />
  } else {
    const pages = {
      dashboard: <Dashboard goToIncident={goToIncident} />,
      network:   <NetworkActivity goToIncident={goToIncident} />,
      alerts:    <Alerts goToIncident={goToIncident} />,
      incidents: <Incidents onOpenIncident={goToIncident} />,
      response:  <ResponseCenter />,
      replay:    <ReplayLab initialIncidentId={selectedIncidentId} />,
      report:    <Reports onOpenIncident={goToIncident} />,
      audit:     <AuditLog />,
      settings:  <Settings user={user} />,
      threatmap: <ThreatMap />,
      heatmap:   <Heatmap />,
    }
    body = pages[page] || <Dashboard goToIncident={goToIncident} />
  }

  return (
    <Layout
      page={page}
      setPage={setPageAndClearIncident}
      user={user}
      onLogout={handleLogout}
      backendOk={backendOk}
    >
      {body}
    </Layout>
  )
}
