import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import {
  PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
} from 'recharts'
import { Shield, AlertTriangle, CheckCircle, Clock, Zap } from 'lucide-react'

const STATUS_COLORS: Record<string, string> = {
  affected: '#ef4444',
  not_affected: '#22c55e',
  under_investigation: '#f59e0b',
  fixed: '#3b82f6',
}

export default function DashboardPage() {
  const { data: stmts } = useQuery({
    queryKey: ['vex', 'all'],
    queryFn: () => api.vex.list({ limit: 500, only_valid: false }),
  })

  const { data: vulns } = useQuery({
    queryKey: ['vulns', 'all'],
    queryFn: () => api.vulns.list({ limit: 500 }),
  })

  const statusCounts = (stmts?.items ?? []).reduce(
    (acc, s) => {
      acc[s.status] = (acc[s.status] ?? 0) + 1
      return acc
    },
    {} as Record<string, number>,
  )

  const pieData = Object.entries(statusCounts).map(([name, value]) => ({ name, value }))

  const severityCounts = (vulns?.items ?? []).reduce(
    (acc, v) => {
      acc[v.severity] = (acc[v.severity] ?? 0) + 1
      return acc
    },
    {} as Record<string, number>,
  )
  const barData = Object.entries(severityCounts).map(([name, value]) => ({ name, value }))

  const totalVulns = vulns?.total ?? 0
  const totalStatements = stmts?.total ?? 0
  const notAffected = statusCounts.not_affected ?? 0
  const kevCount = (vulns?.items ?? []).filter((v) => v.cisa_kev).length

  return (
    <div className="p-6 space-y-6">
      <h1 className="text-2xl font-bold">Dashboard</h1>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <KpiCard
          icon={AlertTriangle}
          label="Total CVEs"
          value={totalVulns}
          color="text-orange-400"
        />
        <KpiCard
          icon={Shield}
          label="VEX Verdicts"
          value={totalStatements}
          color="text-blue-400"
        />
        <KpiCard
          icon={CheckCircle}
          label="Not Affected"
          value={notAffected}
          color="text-green-400"
        />
        <KpiCard
          icon={Zap}
          label="CISA KEV"
          value={kevCount}
          color="text-red-400"
        />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="rounded-lg border border-border p-4">
          <h2 className="text-sm font-semibold mb-3 text-muted-foreground uppercase tracking-wide">
            VEX Status Distribution
          </h2>
          {pieData.length > 0 ? (
            <ResponsiveContainer width="100%" height={260}>
              <PieChart>
                <Pie
                  data={pieData}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={100}
                  paddingAngle={3}
                  dataKey="value"
                  label={({ name, percent }) =>
                    `${name.replace('_', ' ')} ${(percent * 100).toFixed(0)}%`
                  }
                  labelLine={false}
                >
                  {pieData.map((entry) => (
                    <Cell
                      key={entry.name}
                      fill={STATUS_COLORS[entry.name] ?? '#6b7280'}
                    />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ background: '#1e2a3a', border: '1px solid #334155' }}
                />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <EmptyState label="No verdicts yet" />
          )}
        </div>

        <div className="rounded-lg border border-border p-4">
          <h2 className="text-sm font-semibold mb-3 text-muted-foreground uppercase tracking-wide">
            CVEs by Severity
          </h2>
          {barData.length > 0 ? (
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={barData} margin={{ left: -20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis dataKey="name" tick={{ fontSize: 12 }} stroke="#64748b" />
                <YAxis tick={{ fontSize: 12 }} stroke="#64748b" />
                <Tooltip
                  contentStyle={{ background: '#1e2a3a', border: '1px solid #334155' }}
                />
                <Bar dataKey="value" fill="#3b82f6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <EmptyState label="No vulnerabilities yet" />
          )}
        </div>
      </div>

      {/* Recent activity */}
      <div className="rounded-lg border border-border p-4">
        <h2 className="text-sm font-semibold mb-3 text-muted-foreground uppercase tracking-wide">
          Recent Verdicts
        </h2>
        <RecentVerdicts statements={stmts?.items.slice(0, 8) ?? []} />
      </div>
    </div>
  )
}

function KpiCard({
  icon: Icon,
  label,
  value,
  color,
}: {
  icon: React.ElementType
  label: string
  value: number
  color: string
}) {
  return (
    <div className="rounded-lg border border-border p-4 flex items-center gap-3">
      <Icon className={`h-8 w-8 ${color}`} />
      <div>
        <div className="text-2xl font-bold">{value.toLocaleString()}</div>
        <div className="text-xs text-muted-foreground">{label}</div>
      </div>
    </div>
  )
}

function EmptyState({ label }: { label: string }) {
  return (
    <div className="h-[260px] flex items-center justify-center text-muted-foreground text-sm">
      {label}
    </div>
  )
}

function RecentVerdicts({ statements }: { statements: ReturnType<typeof api.vex.list> extends Promise<infer T> ? T['items'] : never[] }) {
  if (statements.length === 0) {
    return <EmptyState label="No verdicts yet — trigger a triage job to get started" />
  }
  return (
    <div className="divide-y divide-border">
      {statements.map((s) => (
        <div key={s.id} className="flex items-center gap-3 py-2 text-sm">
          <span className="font-mono text-xs text-muted-foreground w-32 truncate">
            {s.cve}
          </span>
          <span className="text-muted-foreground">agent:{s.agent_id}</span>
          <span className={`ml-auto px-2 py-0.5 rounded text-xs font-medium ${
            s.status === 'not_affected' ? 'text-green-400' :
            s.status === 'affected' ? 'text-red-400' :
            s.status === 'fixed' ? 'text-blue-400' : 'text-amber-400'
          }`}>
            {s.status.replace('_', ' ')}
          </span>
          <span className="text-xs text-muted-foreground">
            {(s.confidence_score * 100).toFixed(0)}% conf
          </span>
        </div>
      ))}
    </div>
  )
}
