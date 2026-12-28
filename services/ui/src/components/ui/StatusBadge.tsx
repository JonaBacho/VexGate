import { cn } from '@/lib/utils'
import type { VexStatus } from '@/lib/api'

const styles: Record<VexStatus, string> = {
  affected: 'bg-red-500/15 text-red-400 border-red-500/30',
  not_affected: 'bg-green-500/15 text-green-400 border-green-500/30',
  under_investigation: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  fixed: 'bg-blue-500/15 text-blue-400 border-blue-500/30',
}

const labels: Record<VexStatus, string> = {
  affected: 'Affected',
  not_affected: 'Not Affected',
  under_investigation: 'Under Investigation',
  fixed: 'Fixed',
}

export function StatusBadge({ status }: { status: VexStatus }) {
  return (
    <span
      className={cn(
        'inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border',
        styles[status],
      )}
    >
      {labels[status]}
    </span>
  )
}

const severityStyles: Record<string, string> = {
  Critical: 'bg-red-500/15 text-red-400 border-red-500/30',
  High: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  Medium: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  Low: 'bg-blue-500/15 text-blue-400 border-blue-500/30',
  None: 'bg-muted text-muted-foreground border-border',
  Untriaged: 'bg-muted text-muted-foreground border-border',
}

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span
      className={cn(
        'inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border',
        severityStyles[severity] ?? severityStyles['Untriaged'],
      )}
    >
      {severity}
    </span>
  )
}
