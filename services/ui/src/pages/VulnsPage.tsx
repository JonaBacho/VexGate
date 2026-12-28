import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { SeverityBadge } from '@/components/ui/StatusBadge'
import { formatDate } from '@/lib/utils'
import { Search, Zap, RefreshCw } from 'lucide-react'

const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'None', 'Untriaged']

export default function VulnsPage() {
  const [cveFilter, setCveFilter] = useState('')
  const [severity, setSeverity] = useState('')
  const [kevOnly, setKevOnly] = useState(false)
  const [page, setPage] = useState(0)
  const limit = 50

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['vulns', cveFilter, severity, kevOnly, page],
    queryFn: () =>
      api.vulns.list({
        cve: cveFilter || undefined,
        severity: severity || undefined,
        cisa_kev: kevOnly || undefined,
        limit,
        offset: page * limit,
      }),
  })

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">Vulnerabilities</h1>
        <button
          onClick={() => refetch()}
          className="flex items-center gap-2 px-3 py-1.5 rounded-md text-sm bg-muted hover:bg-muted/80"
        >
          <RefreshCw className="h-4 w-4" /> Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="flex gap-3 flex-wrap">
        <div className="relative">
          <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <input
            type="text"
            placeholder="Search CVE…"
            value={cveFilter}
            onChange={(e) => { setCveFilter(e.target.value); setPage(0) }}
            className="pl-9 pr-3 py-2 rounded-md border border-border bg-muted text-sm w-52 focus:outline-none focus:ring-1 focus:ring-primary"
          />
        </div>
        <select
          value={severity}
          onChange={(e) => { setSeverity(e.target.value); setPage(0) }}
          className="px-3 py-2 rounded-md border border-border bg-muted text-sm focus:outline-none focus:ring-1 focus:ring-primary"
        >
          <option value="">All Severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <input
            type="checkbox"
            checked={kevOnly}
            onChange={(e) => { setKevOnly(e.target.checked); setPage(0) }}
            className="rounded"
          />
          <Zap className="h-4 w-4 text-red-400" /> CISA KEV only
        </label>
        <span className="ml-auto text-sm text-muted-foreground self-center">
          {data?.total ?? 0} total
        </span>
      </div>

      {/* Table */}
      <div className="rounded-lg border border-border overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-muted/50">
            <tr>
              {['CVE', 'Package', 'Version', 'Severity', 'Agent', 'EPSS', 'KEV', 'First Seen'].map((h) => (
                <th key={h} className="px-4 py-2.5 text-left text-xs font-medium text-muted-foreground uppercase tracking-wide">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {isLoading ? (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-muted-foreground">Loading…</td>
              </tr>
            ) : (data?.items ?? []).length === 0 ? (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-muted-foreground">
                  No vulnerabilities found. Configure a Wazuh instance and trigger a sync.
                </td>
              </tr>
            ) : (
              (data?.items ?? []).map((v) => (
                <tr key={v.id} className="hover:bg-muted/30 transition-colors">
                  <td className="px-4 py-2.5 font-mono text-xs text-primary">{v.cve}</td>
                  <td className="px-4 py-2.5">{v.package_name}</td>
                  <td className="px-4 py-2.5 font-mono text-xs text-muted-foreground">{v.package_version}</td>
                  <td className="px-4 py-2.5"><SeverityBadge severity={v.severity} /></td>
                  <td className="px-4 py-2.5 text-xs text-muted-foreground">{v.agent_name}</td>
                  <td className="px-4 py-2.5 text-xs">
                    {v.epss_score != null ? (
                      <span className={v.epss_score > 0.5 ? 'text-red-400' : v.epss_score > 0.1 ? 'text-amber-400' : 'text-muted-foreground'}>
                        {(v.epss_score * 100).toFixed(1)}%
                      </span>
                    ) : '—'}
                  </td>
                  <td className="px-4 py-2.5">
                    {v.cisa_kev && <Zap className="h-4 w-4 text-red-400" />}
                  </td>
                  <td className="px-4 py-2.5 text-xs text-muted-foreground">{formatDate(v.first_seen)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {(data?.total ?? 0) > limit && (
        <div className="flex justify-center gap-2">
          <button
            onClick={() => setPage((p) => Math.max(0, p - 1))}
            disabled={page === 0}
            className="px-3 py-1 rounded text-sm border border-border disabled:opacity-40"
          >
            Previous
          </button>
          <span className="px-3 py-1 text-sm text-muted-foreground">
            Page {page + 1} / {Math.ceil((data?.total ?? 0) / limit)}
          </span>
          <button
            onClick={() => setPage((p) => p + 1)}
            disabled={(page + 1) * limit >= (data?.total ?? 0)}
            className="px-3 py-1 rounded text-sm border border-border disabled:opacity-40"
          >
            Next
          </button>
        </div>
      )}
    </div>
  )
}
