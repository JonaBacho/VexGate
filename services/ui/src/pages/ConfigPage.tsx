import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Settings, Cpu, Sliders } from 'lucide-react'

export default function ConfigPage() {
  const { data, isLoading } = useQuery({
    queryKey: ['config'],
    queryFn: api.config.get,
  })

  return (
    <div className="p-6 space-y-6 max-w-3xl">
      <h1 className="text-2xl font-bold">Configuration</h1>

      {isLoading ? (
        <div className="text-muted-foreground">Loading…</div>
      ) : (
        <>
          {/* Org info */}
          <Section icon={Settings} title="Organization">
            <Row label="ID" value={String(data?.organization_id ?? '—')} />
            <Row label="Name" value={String(data?.organization_name ?? '—')} />
            <Row label="Tenants" value={String(data?.tenants ?? 0)} />
          </Section>

          {/* LLM */}
          <Section icon={Cpu} title="LLM Providers">
            {((data?.llm_providers as Array<{ id: string; provider: string; model: string }>) ?? []).map((p) => (
              <Row key={p.id} label={p.id} value={`${p.provider} / ${p.model}`} />
            ))}
            <Row label="Default" value={String(data?.default_llm_provider ?? '—')} />
          </Section>

          {/* Correlation */}
          <Section icon={Sliders} title="Correlation Settings">
            {data?.correlation
              ? Object.entries(data.correlation as Record<string, unknown>).map(([k, v]) => (
                  <Row key={k} label={k.replace(/_/g, ' ')} value={String(v)} />
                ))
              : null}
          </Section>
        </>
      )}

      <p className="text-xs text-muted-foreground">
        Configuration is loaded from <code className="font-mono bg-muted px-1 rounded">config.yaml</code>.
        Edit the file and restart the API to apply changes.
      </p>
    </div>
  )
}

function Section({
  icon: Icon,
  title,
  children,
}: {
  icon: React.ElementType
  title: string
  children: React.ReactNode
}) {
  return (
    <div className="rounded-lg border border-border p-4 space-y-2">
      <div className="flex items-center gap-2 mb-3">
        <Icon className="h-4 w-4 text-primary" />
        <h2 className="font-semibold text-sm">{title}</h2>
      </div>
      {children}
    </div>
  )
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between py-1.5 border-b border-border/50 last:border-0">
      <span className="text-sm text-muted-foreground capitalize">{label}</span>
      <span className="text-sm font-medium">{value}</span>
    </div>
  )
}
