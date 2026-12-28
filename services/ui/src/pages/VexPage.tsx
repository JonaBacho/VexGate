import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { api, type VexStatus } from '@/lib/api'
import { StatusBadge } from '@/components/ui/StatusBadge'
import { formatDate } from '@/lib/utils'
import { Download, CheckCircle, XCircle, ExternalLink } from 'lucide-react'

const STATUSES: VexStatus[] = ['affected', 'not_affected', 'under_investigation', 'fixed']

export default function VexPage() {
  const qc = useQueryClient()
  const [statusFilter, setStatusFilter] = useState<VexStatus | ''>('')
  const [cveFilter, setCveFilter] = useState('')
  const [page, setPage] = useState(0)
  const limit = 50

  const { data, isLoading } = useQuery({
    queryKey: ['vex', statusFilter, cveFilter, page],
    queryFn: () =>
      api.vex.list({
        status: statusFilter || undefined,
        cve: cveFilter || undefined,
        only_valid: false,
        limit,
        offset: page * limit,
      }),
  })

  const approveMutation = useMutation({
    mutationFn: (id: string) => api.vex.approve(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['vex'] }),
  })

  const invalidateMutation = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      api.vex.invalidate(id, reason),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['vex'] }),
  })

  return (
    <div className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold">VEX Verdicts</h1>
        <a
          href={api.vex.exportOpenVex()}
          download="vexgate-export.vex.json"
          className="flex items-center gap-2 px-3 py-1.5 rounded-md text-sm bg-primary/10 text-primary hover:bg-primary/20 border border-primary/30"
        >
          <Download className="h-4 w-4" /> Export OpenVEX
        </a>
      </div>

      {/* Filters */}
      <div className="flex gap-3 flex-wrap">
        <input
          type="text"
          placeholder="Filter by CVE…"
          value={cveFilter}
          onChange={(e) => { setCveFilter(e.target.value); setPage(0) }}
          className="px-3 py-2 rounded-md border border-border bg-muted text-sm w-48 focus:outline-none focus:ring-1 focus:ring-primary"
        />
        <select
          value={statusFilter}
          onChange={(e) => { setStatusFilter(e.target.value as VexStatus | ''); setPage(0) }}
          className="px-3 py-2 rounded-md border border-border bg-muted text-sm"
        >
          <option value="">All Statuses</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>{s.replace('_', ' ')}</option>
          ))}
        </select>
        <span className="ml-auto text-sm text-muted-foreground self-center">
          {data?.total ?? 0} total
        </span>
      </div>

      {/* Table */}
      <div className="rounded-lg border border-border overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-muted/50">
            <tr>
              {['CVE', 'Agent', 'Status', 'Confidence', 'Evidences', 'LLM', 'Created', 'Actions'].map((h) => (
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
                  No verdicts yet. Vulnerabilities must be synced and triaged first.
                </td>
              </tr>
            ) : (
              (data?.items ?? []).map((s) => (
                <tr key={s.id} className={`hover:bg-muted/30 transition-colors ${s.invalidated_at ? 'opacity-50' : ''}`}>
                  <td className="px-4 py-2.5 font-mono text-xs text-primary">{s.cve}</td>
                  <td className="px-4 py-2.5 text-xs text-muted-foreground">{s.agent_id}</td>
                  <td className="px-4 py-2.5"><StatusBadge status={s.status} /></td>
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-1.5">
                      <div className="w-16 h-1.5 rounded-full bg-border overflow-hidden">
                        <div
                          className="h-full rounded-full bg-primary"
                          style={{ width: `${s.confidence_score * 100}%` }}
                        />
                      </div>
                      <span className="text-xs text-muted-foreground">
                        {(s.confidence_score * 100).toFixed(0)}%
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-2.5 text-xs text-muted-foreground">
                    {s.iac_evidences.length} file{s.iac_evidences.length !== 1 ? 's' : ''}
                  </td>
                  <td className="px-4 py-2.5 text-xs text-muted-foreground">
                    {s.llm_invoked ? s.llm_provider ?? 'Yes' : '—'}
                  </td>
                  <td className="px-4 py-2.5 text-xs text-muted-foreground">{formatDate(s.created_at)}</td>
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      <Link
                        to={`/vex/${s.id}`}
                        className="p-1 rounded hover:bg-muted text-muted-foreground"
                        title="View details"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </Link>
                      {!s.reviewed_at && !s.invalidated_at && (
                        <>
                          <button
                            onClick={() => approveMutation.mutate(s.id)}
                            className="p-1 rounded hover:bg-green-500/10 text-green-400"
                            title="Approve verdict"
                          >
                            <CheckCircle className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => {
                              const reason = window.prompt('Reason for invalidation:')
                              if (reason) invalidateMutation.mutate({ id: s.id, reason })
                            }}
                            className="p-1 rounded hover:bg-red-500/10 text-red-400"
                            title="Invalidate verdict"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
