import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import Layout from './components/layout/Layout'
import DashboardPage from './pages/DashboardPage'
import VulnsPage from './pages/VulnsPage'
import VexPage from './pages/VexPage'
import VexDetailPage from './pages/VexDetailPage'
import TenantsPage from './pages/TenantsPage'
import ConfigPage from './pages/ConfigPage'

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Layout />}>
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route path="dashboard" element={<DashboardPage />} />
          <Route path="vulns" element={<VulnsPage />} />
          <Route path="vex" element={<VexPage />} />
          <Route path="vex/:id" element={<VexDetailPage />} />
          <Route path="tenants" element={<TenantsPage />} />
          <Route path="config" element={<ConfigPage />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
