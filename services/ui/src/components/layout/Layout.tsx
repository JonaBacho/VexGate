import { Outlet, NavLink } from 'react-router-dom'
import { Shield, AlertTriangle, FileCheck2, Building2, Settings, Activity } from 'lucide-react'
import { cn } from '@/lib/utils'

const nav = [
  { to: '/dashboard', icon: Activity, label: 'Dashboard' },
  { to: '/vulns', icon: AlertTriangle, label: 'Vulnerabilities' },
  { to: '/vex', icon: FileCheck2, label: 'VEX Verdicts' },
  { to: '/tenants', icon: Building2, label: 'Tenants' },
  { to: '/config', icon: Settings, label: 'Configuration' },
]

export default function Layout() {
  return (
    <div className="flex h-screen overflow-hidden bg-background">
      {/* Sidebar */}
      <aside className="w-60 flex-shrink-0 border-r border-border flex flex-col">
        <div className="flex items-center gap-2 px-5 py-4 border-b border-border">
          <Shield className="h-6 w-6 text-primary" />
          <span className="font-bold text-lg tracking-tight">VexGate</span>
          <span className="text-xs text-muted-foreground ml-auto">v0.1</span>
        </div>
        <nav className="flex-1 px-3 py-4 space-y-1">
          {nav.map(({ to, icon: Icon, label }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                cn(
                  'flex items-center gap-3 px-3 py-2 rounded-md text-sm font-medium transition-colors',
                  isActive
                    ? 'bg-primary/10 text-primary'
                    : 'text-muted-foreground hover:bg-muted hover:text-foreground',
                )
              }
            >
              <Icon className="h-4 w-4" />
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="px-5 py-3 border-t border-border text-xs text-muted-foreground">
          AI-powered VEX automation
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-y-auto">
        <Outlet />
      </main>
    </div>
  )
}
