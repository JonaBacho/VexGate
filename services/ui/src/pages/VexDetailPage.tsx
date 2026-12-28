import { useParams, useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { StatusBadge } from '@/components/ui/StatusBadge'
import { formatDate } from '@/lib/utils'
import { ArrowLeft, CheckCircle, XCircle, ExternalLink, FileCode } from 'lucide-react'

export default function VexDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const qc = useQueryClient()

  const { data: stmt, isLoading } = useQuery({
    queryKey: ['vex', id],
    queryFn: () => api.vex.get(id!),
    enabled: !!id,
  })

  const approveMutation = useMutation({
    mutationFn: () => api.vex.approve(id!),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['vex', id] }),
  })

  const invalidateMutation = useMutation({
    mutationFn: (reason: string) => api.vex.invalidate(id!, reason),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['vex', id] }),
  })

  if (isLoading) {
    return <div className="p-6 text-muted-foreground">Loading…</div>
  }

  if (!stmt) {
    return <div className="p-6 text-muted-foreground">Statement not found.</div>
  }

  return (
    <div className="p-6 space-y-6 max-w-4xl">
      <div className="flex items-center gap-3">
        <button
          onClick={() => navigate(-1)}
          className="p-1.5 rounded-md hover:bg-muted text-muted-foreground"
        >
          <ArrowLeft className="h-5 w-5" />
        </button>
        <h1 className="text-2xl font-bold font-mono">{stmt.cve}</h1>
        <StatusBadge status={stmt.status} />
        {stmt.invalidated_at && (
          <span className="text-xs text-red-400 border border-red-400/30 px-2 py-0.5 rounded">
            Invalidated
          </span>
        )}
      </div>

      {/* Meta grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <MetaCard label="Agent" value={stmt.agent_id} />
        <MetaCard label="Tenant" value={stmt.tenant_id} />
        <MetaCard label="Confidence" value={`${(stmt.confidence_score * 100).toFixed(0)}%`} />
        <MetaCard label="Pipeline" value={`${stmt.pipeline_duration_ms}ms`} />
        <MetaCard label="Justification" value={stmt.justification?.replace(/_/g, ' ') ?? '—'} />
        <MetaCard label="LLM" value={stmt.llm_invoked ? (stmt.llm_provider ?? 'Yes') : 'No (deterministic)'} />
        <MetaCard label="Created" value={formatDate(stmt.created_at)} />
        <MetaCard
          label="Reviewed"
          value={stmt.reviewed_by ? `${stmt.reviewed_by} at ${formatDate(stmt.reviewed_at!)}` : 'Pending'}
        />
      </div>

      {/* Impact statement */}
      {stmt.impact_statement && (
        <Section title="Impact Statement">
          <p className="text-sm text-muted-foreground leading-relaxed">{stmt.impact_statement}</p>
        </Section>
      )}

      {/* Action statement */}
      {stmt.action_statement && (
        <Section title="Recommended Action">
          <p className="text-sm text-muted-foreground leading-relaxed">{stmt.action_statement}</p>
        </Section>
      )}

      {/* IaC Evidences */}
      <Section title={`IaC Evidences (${stmt.iac_evidences.length})`}>
        {stmt.iac_evidences.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No IaC evidence found — this is why the status may be under_investigation.
          </p>
        ) : (
          <div className="space-y-3">
            {stmt.iac_evidences.map((e, i) => (
              <div key={i} className="rounded-md border border-border p-4 space-y-2">
                <div className="flex items-center gap-2">
                  <FileCode className="h-4 w-4 text-primary" />
                  <span className="font-mono text-xs text-primary">{e.file_path}</span>
                  <span className="text-xs text-muted-foreground">
                    L{e.line_start}–{e.line_end}
                  </span>
                  <span className="ml-auto text-xs px-2 py-0.5 rounded bg-muted text-muted-foreground">
                    {e.control_type}
                  </span>
                </div>
                <div className="font-mono text-xs rounded-sm bg-muted/50 p-3 text-muted-foreground overflow-x-auto whitespace-pre">
                  {e.excerpt}
                </div>
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <span>commit: <span className="font-mono">{e.commit_sha.slice(0, 8)}</span></span>
                  <a
                    href={`${e.repo_url}/blob/${e.commit_sha}/${e.file_path}#L${e.line_start}`}
                    target="_blank"
                    rel="noreferrer"
                    className="flex items-center gap-1 hover:text-primary"
                  >
                    View in repo <ExternalLink className="h-3 w-3" />
                  </a>
                </div>
              </div>
            ))}
          </div>
        )}
      </Section>

      {/* Actions */}
      {!stmt.invalidated_at && (
        <div className="flex gap-3">
          {!stmt.reviewed_at && (
            <button
              onClick={() => approveMutation.mutate()}
              disabled={approveMutation.isPending}
              className="flex items-center gap-2 px-4 py-2 rounded-md bg-green-500/10 text-green-400 border border-green-500/30 hover:bg-green-500/20 text-sm"
            >
              <CheckCircle className="h-4 w-4" />
              Approve Verdict
            </button>
          )}
          <button
            onClick={() => {
              const reason = window.prompt('Reason for invalidation:')
              if (reason) invalidateMutation.mutate(reason)
            }}
            disabled={invalidateMutation.isPending}
            className="flex items-center gap-2 px-4 py-2 rounded-md bg-red-500/10 text-red-400 border border-red-500/30 hover:bg-red-500/20 text-sm"
          >
            <XCircle className="h-4 w-4" />
            Invalidate
          </button>
        </div>
      )}

      {stmt.invalidated_at && (
        <div className="rounded-md border border-red-500/30 bg-red-500/5 p-4 text-sm">
          <span className="font-medium text-red-400">Invalidated</span>
          <span className="text-muted-foreground"> at {formatDate(stmt.invalidated_at)}</span>
          {stmt.invalidated_reason && (
            <p className="mt-1 text-muted-foreground">{stmt.invalidated_reason}</p>
          )}
        </div>
      )}
    </div>
  )
}

function MetaCard({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-md border border-border p-3">
      <div className="text-xs text-muted-foreground mb-1">{label}</div>
      <div className="text-sm font-medium truncate">{value}</div>
    </div>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-lg border border-border p-4 space-y-3">
      <h2 className="text-sm font-semibold text-muted-foreground uppercase tracking-wide">{title}</h2>
      {children}
    </div>
  )
}
