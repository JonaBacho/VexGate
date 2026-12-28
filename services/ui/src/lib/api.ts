const BASE = '/api/v1'

async function req<T>(path: string, options?: RequestInit): Promise<T> {
  const token = localStorage.getItem('vexgate_token')
  const res = await fetch(`${BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options?.headers,
    },
    ...options,
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(err.detail ?? 'API error')
  }
  return res.json() as Promise<T>
}

// ── Types ────────────────────────────────────────────────────────────────────

export type VexStatus = 'affected' | 'not_affected' | 'under_investigation' | 'fixed'

export interface VexStatement {
  id: string
  tenant_id: string
  cve: string
  agent_id: string
  status: VexStatus
  justification: string | null
  confidence_score: number
  impact_statement: string | null
  action_statement: string | null
  iac_evidences: IaCEvidence[]
  created_at: string
  updated_at: string
  invalidated_at: string | null
  invalidated_reason: string | null
  reviewed_by: string | null
  reviewed_at: string | null
  llm_invoked: boolean
  llm_provider: string | null
  pipeline_duration_ms: number
}

export interface IaCEvidence {
  repo_id: string
  repo_url: string
  file_path: string
  line_start: number
  line_end: number
  commit_sha: string
  excerpt: string
  control_type: string
}

export interface Vuln {
  id: number
  cve: string
  tenant_id: string
  agent_id: string
  agent_name: string
  package_name: string
  package_version: string
  severity: string
  cvss_score: number | null
  epss_score: number | null
  cisa_kev: boolean
  first_seen: string
  last_seen: string
}

export interface PagedResponse<T> {
  items: T[]
  total: number
  offset: number
  limit: number
}

export interface Tenant {
  id: string
  name: string
  description: string
  enabled: boolean
  wazuh_instances: number
  git_repos: number
  tags: Record<string, string>
}

// ── API calls ────────────────────────────────────────────────────────────────

export const api = {
  health: () => req<{ status: string }>('/health'),

  tenants: {
    list: () => req<{ items: Tenant[] }>('/tenants'),
    get: (id: string) => req<Tenant>(`/tenants/${id}`),
  },

  vulns: {
    list: (params?: {
      tenant_id?: string
      agent_id?: string
      cve?: string
      severity?: string
      cisa_kev?: boolean
      limit?: number
      offset?: number
    }) => {
      const qs = new URLSearchParams()
      if (params) {
        Object.entries(params).forEach(([k, v]) => {
          if (v !== undefined && v !== null) qs.set(k, String(v))
        })
      }
      return req<PagedResponse<Vuln>>(`/vulns?${qs}`)
    },
    get: (id: number) => req<Vuln>(`/vulns/${id}`),
    triggerSync: (tenantId: string, wazuhId: string) =>
      req('/vulns/sync', {
        method: 'POST',
        body: JSON.stringify({ tenant_id: tenantId, wazuh_instance_id: wazuhId }),
      }),
  },

  vex: {
    list: (params?: {
      tenant_id?: string
      cve?: string
      agent_id?: string
      status?: VexStatus
      only_valid?: boolean
      limit?: number
      offset?: number
    }) => {
      const qs = new URLSearchParams()
      if (params) {
        Object.entries(params).forEach(([k, v]) => {
          if (v !== undefined && v !== null) qs.set(k, String(v))
        })
      }
      return req<PagedResponse<VexStatement>>(`/vex?${qs}`)
    },
    get: (id: string) => req<VexStatement>(`/vex/${id}`),
    approve: (id: string) =>
      req<VexStatement>(`/vex/${id}/approve`, { method: 'PATCH' }),
    invalidate: (id: string, reason: string) =>
      req<VexStatement>(`/vex/${id}/invalidate?reason=${encodeURIComponent(reason)}`, {
        method: 'PATCH',
      }),
    triggerTriage: (tenantId: string, cve: string, agentId: string) =>
      req('/vex/triage', {
        method: 'POST',
        body: JSON.stringify({ tenant_id: tenantId, cve, agent_id: agentId }),
      }),
    exportOpenVex: (tenantId?: string) => {
      const qs = tenantId ? `?tenant_id=${tenantId}` : ''
      return `${BASE}/vex/export/openvex${qs}`
    },
  },

  config: {
    get: () => req<Record<string, unknown>>('/config'),
  },
}
