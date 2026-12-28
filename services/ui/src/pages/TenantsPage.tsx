import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Building2, Database, GitBranch } from 'lucide-react'

export default function TenantsPage() {
  const { data, isLoading } = useQuery({
    queryKey: ['tenants'],
    queryFn: api.tenants.list,
  })

  return (
    <div className="p-6 space-y-4">
      <h1 className="text-2xl font-bold">Tenants</h1>
      {isLoading ? (
        <div className="text-muted-foreground">Loading…</div>
      ) : (data?.items ?? []).length === 0 ? (
        <div className="text-muted-foreground">No tenants configured. Add tenants to config.yaml.</div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {(data?.items ?? []).map((t) => (
            <div key={t.id} className="rounded-lg border border-border p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Building2 className="h-5 w-5 text-primary" />
                <span className="font-semibold">{t.name}</span>
                {!t.enabled && (
                  <span className="ml-auto text-xs px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                    Disabled
                  </span>
                )}
              </div>
              {t.description && (
                <p className="text-sm text-muted-foreground">{t.description}</p>
              )}
              <div className="flex gap-4 text-sm text-muted-foreground">
                <span className="flex items-center gap-1">
                  <Database className="h-3.5 w-3.5" /> {t.wazuh_instances} Wazuh
                </span>
                <span className="flex items-center gap-1">
                  <GitBranch className="h-3.5 w-3.5" /> {t.git_repos} repos
                </span>
              </div>
              {Object.keys(t.tags).length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {Object.entries(t.tags).map(([k, v]) => (
                    <span key={k} className="text-xs px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                      {k}: {v}
                    </span>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
