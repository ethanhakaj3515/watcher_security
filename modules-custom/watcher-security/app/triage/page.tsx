'use client'

import { useState } from 'react'
import { useToast } from '@/hooks/use-toast'
import { cn } from '@/lib/utils'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Badge } from '@/components/ui/badge'
import { Textarea } from '@/components/ui/textarea'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter,
} from '@/components/ui/dialog'
import {
  AlertTriangle, Plus, Trash2, Loader2, ChevronDown, Shield, Sparkles, Printer,
  Clock, CheckCircle2, AlertCircle, Info,
} from 'lucide-react'
import {
  useWatcherIncidents,
  useCreateWatcherIncident,
  useUpdateWatcherIncident,
  useDeleteWatcherIncident,
  useWatcherAiTriage,
  useUpdateWatcherSteps,
  useWatcherAiDebrief,
  useWatcherSettings,
} from '@/modules/watcher-security/hooks/use-watcher-security'
import { ATTACK_TYPE_LABELS, ATTACK_CATEGORIES, calculateSeverity, BUILT_IN_PLAYBOOKS } from '@/modules/watcher-security/lib/playbooks'
import type {
  AttackType, IncidentStatus, SeverityLevel, CreateIncidentRequest, WatcherIncident,
  StepCompletions, StatusHistoryEntry, AiDebriefResult, AiDebriefRecommendation,
} from '@/modules/watcher-security/types'

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  low: 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200',
  medium: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200',
  high: 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200',
  critical: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200',
}

const STATUS_COLORS: Record<IncidentStatus, string> = {
  open: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200',
  contained: 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200',
  eradicated: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200',
  recovered: 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200',
  closed: 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200',
}

const STATUS_PROGRESSION: IncidentStatus[] = ['open', 'contained', 'eradicated', 'recovered', 'closed']
const PHASE_KEYS = ['detection_steps', 'containment_steps', 'eradication_steps', 'recovery_steps'] as const
const PHASE_LABELS: Record<typeof PHASE_KEYS[number], string> = {
  detection_steps: 'Detection',
  containment_steps: 'Containment',
  eradication_steps: 'Eradication',
  recovery_steps: 'Recovery',
}

type TriageForm = {
  title: string
  attack_type: AttackType
  systems_text: string
  data_sensitivity: string
  notes: string
}

type FieldErrors = Partial<Record<keyof TriageForm, string>>

function validateTriage(form: TriageForm): FieldErrors {
  const errors: FieldErrors = {}
  if (!form.title.trim()) errors.title = 'Title is required'
  else if (form.title.length > 200) errors.title = 'Must be 200 characters or fewer'
  if (!form.attack_type) errors.attack_type = 'Attack type is required'
  if (!form.systems_text.trim()) errors.systems_text = 'At least one affected system is required'
  const sens = Number(form.data_sensitivity)
  if (!form.data_sensitivity || isNaN(sens) || sens < 1 || sens > 5) {
    errors.data_sensitivity = 'Data sensitivity must be between 1 and 5'
  }
  if (form.notes.length > 5000) errors.notes = 'Notes must be 5000 characters or fewer'
  return errors
}

const EMPTY_FORM: TriageForm = {
  title: '',
  attack_type: 'phishing' as AttackType,
  systems_text: '',
  data_sensitivity: '3',
  notes: '',
}

function SeverityPreview({ form }: { form: TriageForm }) {
  const sens = Number(form.data_sensitivity)
  const systems = form.systems_text.split(',').filter((s: string) => s.trim()).length
  if (!form.attack_type || isNaN(sens) || sens < 1 || sens > 5) return null
  const { score, level } = calculateSeverity(sens, form.attack_type, systems)
  return (
    <div className="p-3 rounded-lg bg-muted/50 border">
      <p className="text-xs text-muted-foreground mb-1">Calculated Severity</p>
      <div className="flex items-center gap-2">
        <Badge className={SEVERITY_COLORS[level]}>{level.toUpperCase()}</Badge>
        <span className="text-sm text-muted-foreground">Score: {score}/13</span>
      </div>
    </div>
  )
}

const DEFAULT_SLA: Record<SeverityLevel, number> = { critical: 4, high: 8, medium: 24, low: 72 }

const RESIDUAL_RISK_STYLE: Record<string, string> = {
  low: 'border-green-300 bg-green-50 text-green-800 dark:bg-green-950/40 dark:text-green-300 dark:border-green-800',
  medium: 'border-yellow-300 bg-yellow-50 text-yellow-800 dark:bg-yellow-950/40 dark:text-yellow-300 dark:border-yellow-800',
  high: 'border-orange-300 bg-orange-50 text-orange-800 dark:bg-orange-950/40 dark:text-orange-300 dark:border-orange-800',
  critical: 'border-red-300 bg-red-50 text-red-800 dark:bg-red-950/40 dark:text-red-300 dark:border-red-800',
}

const REC_PRIORITY_STYLE: Record<string, string> = {
  critical: 'bg-red-100 text-red-800 border-red-300 dark:bg-red-950/50 dark:text-red-300 dark:border-red-800',
  high: 'bg-orange-100 text-orange-800 border-orange-300 dark:bg-orange-950/50 dark:text-orange-300 dark:border-orange-800',
  medium: 'bg-yellow-100 text-yellow-800 border-yellow-300 dark:bg-yellow-950/50 dark:text-yellow-300 dark:border-yellow-800',
}

function SlaBadge({ incident, slaTargets }: {
  incident: WatcherIncident
  slaTargets?: Record<SeverityLevel, number>
}) {
  if (incident.status === 'closed') return null
  const target = slaTargets?.[incident.severity_level] ?? DEFAULT_SLA[incident.severity_level]
  const hoursElapsed = (Date.now() - new Date(incident.created_at).getTime()) / 3_600_000
  const pct = (hoursElapsed / target) * 100
  if (pct < 60) return null

  const isBreached = pct >= 100
  const hoursOver = Math.round(hoursElapsed - target)
  const hoursLeft = Math.ceil(target - hoursElapsed)

  return (
    <Badge
      variant="outline"
      className={cn(
        'text-xs shrink-0',
        isBreached
          ? 'border-red-300 bg-red-50 text-red-700 dark:bg-red-950/50 dark:text-red-300 dark:border-red-800'
          : 'border-orange-300 bg-orange-50 text-orange-700 dark:bg-orange-950/50 dark:text-orange-300 dark:border-orange-800',
      )}
    >
      <Clock className="w-3 h-3 mr-1" />
      {isBreached ? `SLA +${hoursOver}h` : `${hoursLeft}h left`}
    </Badge>
  )
}

function DebriefView({ debrief, incident }: { debrief: AiDebriefResult; incident: WatcherIncident }) {
  const history = (incident.status_history ?? []) as StatusHistoryEntry[]
  const openEntry = history.find((e) => e.status === 'open')
  const closedEntry = history.find((e) => e.status === 'closed')
  const mttr = (() => {
    if (!openEntry || !closedEntry) return null
    const hrs = (new Date(closedEntry.at).getTime() - new Date(openEntry.at).getTime()) / 3_600_000
    return hrs < 1 ? `${Math.round(hrs * 60)}m` : `${hrs.toFixed(1)}h`
  })()

  const stepStats = (() => {
    const c = incident.step_completions ?? {}
    const keys = Object.keys(c)
    if (!keys.length) return null
    const done = keys.filter((k) => c[k]).length
    return { done, total: keys.length, pct: Math.round((done / keys.length) * 100) }
  })()

  const PHASE_KEYS_LOCAL = ['detection_steps', 'containment_steps', 'eradication_steps', 'recovery_steps'] as const
  const PHASE_LABELS_LOCAL: Record<string, string> = {
    detection_steps: 'Detection', containment_steps: 'Containment',
    eradication_steps: 'Eradication', recovery_steps: 'Recovery',
  }
  const phaseBreakdown = PHASE_KEYS_LOCAL.map((ph) => {
    const c = incident.step_completions ?? {}
    const keys = Object.keys(c).filter((k) => k.startsWith(ph))
    if (!keys.length) return null
    const done = keys.filter((k) => c[k]).length
    return { label: PHASE_LABELS_LOCAL[ph], done, total: keys.length }
  }).filter(Boolean) as { label: string; done: number; total: number }[]

  return (
    <div className="space-y-5 text-sm">

      {/* ── Metrics row ────────────────────────────────────────────────── */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
        {mttr && (
          <div className="rounded-lg border bg-muted/30 p-3 text-center">
            <p className="text-xs text-muted-foreground mb-0.5">MTTR</p>
            <p className="text-xl font-bold">{mttr}</p>
          </div>
        )}
        {stepStats && (
          <div className="rounded-lg border bg-muted/30 p-3 text-center">
            <p className="text-xs text-muted-foreground mb-0.5">Steps Done</p>
            <p className="text-xl font-bold">{stepStats.pct}%</p>
            <p className="text-xs text-muted-foreground">{stepStats.done}/{stepStats.total}</p>
          </div>
        )}
        <div className="rounded-lg border bg-muted/30 p-3 text-center">
          <p className="text-xs text-muted-foreground mb-0.5">Severity</p>
          <p className={cn('text-sm font-bold uppercase mt-1 rounded px-1.5 py-0.5 inline-block', SEVERITY_COLORS[incident.severity_level])}>
            {incident.severity_level}
          </p>
        </div>
        {debrief.residual_risk && (
          <div className={cn('rounded-lg border p-3 text-center', RESIDUAL_RISK_STYLE[debrief.residual_risk] ?? '')}>
            <p className="text-xs opacity-70 mb-0.5">Residual Risk</p>
            <p className="text-sm font-bold uppercase mt-1">{debrief.residual_risk}</p>
          </div>
        )}
      </div>

      {/* ── Phase breakdown (if any steps tracked) ─────────────────────── */}
      {phaseBreakdown.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {phaseBreakdown.map((p) => (
            <div key={p.label} className="flex items-center gap-1.5 text-xs text-muted-foreground">
              {p.done === p.total
                ? <CheckCircle2 className="w-3.5 h-3.5 text-green-500 shrink-0" />
                : <AlertCircle className="w-3.5 h-3.5 text-orange-400 shrink-0" />}
              <span>{p.label}: {p.done}/{p.total}</span>
            </div>
          ))}
        </div>
      )}

      {/* ── Executive Summary ──────────────────────────────────────────── */}
      <div className="rounded-lg border-l-4 border-l-indigo-500 bg-indigo-50/40 dark:bg-indigo-950/20 pl-4 pr-3 py-3">
        <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide mb-1.5">Executive Summary</p>
        <p className="leading-relaxed">{debrief.executive_summary}</p>
      </div>

      {/* ── Attack Analysis ────────────────────────────────────────────── */}
      {(debrief.attack_analysis || debrief.root_cause) && (
        <div>
          <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide mb-1.5">Attack Analysis</p>
          <p className="leading-relaxed">{debrief.attack_analysis ?? debrief.root_cause}</p>
        </div>
      )}

      {/* ── Impact Assessment ──────────────────────────────────────────── */}
      {debrief.impact_assessment && (
        <div>
          <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide mb-1.5">Impact Assessment</p>
          <p className="leading-relaxed">{debrief.impact_assessment}</p>
        </div>
      )}

      {/* ── Response Effectiveness ─────────────────────────────────────── */}
      {(debrief.response_effectiveness || debrief.timeline_summary) && (
        <div>
          <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide mb-1.5">Response Effectiveness</p>
          <p className="leading-relaxed">{debrief.response_effectiveness ?? debrief.timeline_summary}</p>
        </div>
      )}

      {/* ── Lessons Learned ────────────────────────────────────────────── */}
      <div>
        <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide mb-2">Lessons Learned</p>
        <ol className="space-y-2">
          {debrief.lessons_learned.map((l, i) => (
            <li key={i} className="flex gap-2.5">
              <span className="shrink-0 w-5 h-5 rounded-full bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-300 text-xs font-bold flex items-center justify-center mt-0.5">
                {i + 1}
              </span>
              <span className="leading-relaxed">{l}</span>
            </li>
          ))}
        </ol>
      </div>

      {/* ── Recommendations ────────────────────────────────────────────── */}
      <div>
        <p className="text-xs font-semibold text-muted-foreground uppercase tracking-wide mb-2">Recommendations</p>
        <div className="space-y-2">
          {debrief.recommendations.map((rec, i) => {
            if (typeof rec === 'string') {
              return (
                <div key={i} className="rounded-lg border bg-muted/20 p-3 flex gap-3 items-start">
                  <Info className="w-3.5 h-3.5 text-blue-500 shrink-0 mt-0.5" />
                  <p className="leading-relaxed">{rec}</p>
                </div>
              )
            }
            const r = rec as AiDebriefRecommendation
            return (
              <div key={i} className="rounded-lg border bg-muted/20 p-3 flex gap-3 items-start">
                <span className={cn(
                  'shrink-0 px-1.5 py-0.5 rounded border text-xs font-bold uppercase mt-0.5',
                  REC_PRIORITY_STYLE[r.priority] ?? REC_PRIORITY_STYLE.medium,
                )}>
                  {r.priority}
                </span>
                <div className="flex-1 min-w-0">
                  <p className="font-medium leading-snug">{r.action}</p>
                  {r.rationale && <p className="text-xs text-muted-foreground mt-0.5 leading-relaxed">{r.rationale}</p>}
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}

function printIncidentReport(incident: WatcherIncident, debrief?: AiDebriefResult | null) {
  const playbook = BUILT_IN_PLAYBOOKS.find((p) => p.attack_type === incident.attack_type)
  const steps = playbook
    ? PHASE_KEYS.flatMap((phase) => (playbook[phase] as string[]).map((step, i) => ({
        phase: PHASE_LABELS[phase],
        step,
        completed: incident.step_completions?.[`${phase}_${i}`] ?? false,
      })))
    : []

  const history = (incident.status_history ?? []) as StatusHistoryEntry[]

  const html = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Incident Report — ${incident.title}</title>
  <style>
    body { font-family: system-ui, sans-serif; padding: 40px; max-width: 800px; margin: 0 auto; color: #111; font-size: 13px; }
    h1 { font-size: 22px; margin-bottom: 4px; }
    h2 { font-size: 14px; font-weight: 600; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; margin-top: 20px; text-transform: uppercase; letter-spacing: 0.05em; color: #6b7280; }
    .meta { display: flex; gap: 16px; flex-wrap: wrap; margin: 8px 0 20px; font-size: 12px; color: #6b7280; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 9999px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
    .critical { background: #fee2e2; color: #991b1b; }
    .high { background: #ffedd5; color: #9a3412; }
    .medium { background: #fef9c3; color: #854d0e; }
    .low { background: #dbeafe; color: #1e40af; }
    .step { display: flex; align-items: flex-start; gap: 8px; padding: 4px 0; }
    .check { width: 14px; height: 14px; border: 1px solid #d1d5db; border-radius: 2px; display: inline-flex; align-items: center; justify-content: center; font-size: 10px; flex-shrink: 0; margin-top: 1px; }
    .done { background: #22c55e; color: white; border-color: #22c55e; }
    table { width: 100%; border-collapse: collapse; }
    td, th { text-align: left; padding: 4px 8px; border-bottom: 1px solid #f3f4f6; font-size: 12px; }
    @media print { body { padding: 20px; } }
  </style>
</head>
<body>
  <h1>${incident.title}</h1>
  <div class="meta">
    <span>ID: ${incident.id.slice(0, 8)}</span>
    <span>Attack: ${ATTACK_TYPE_LABELS[incident.attack_type as AttackType] ?? incident.attack_type}</span>
    <span>Severity: <span class="badge ${incident.severity_level}">${incident.severity_level} (${incident.severity_score}/13)</span></span>
    <span>Status: ${incident.status}</span>
    <span>Created: ${new Date(incident.created_at).toLocaleString()}</span>
  </div>

  <h2>Overview</h2>
  <table>
    <tr><td>Systems Affected</td><td>${(incident.systems_hit ?? []).join(', ') || '—'}</td></tr>
    <tr><td>Data Sensitivity</td><td>${incident.data_sensitivity}/5</td></tr>
    <tr><td>Attack Weight</td><td>${incident.attack_type_weight}/5</td></tr>
    <tr><td>Notes</td><td>${incident.notes || '—'}</td></tr>
  </table>

  ${history.length > 0 ? `
  <h2>Status Timeline</h2>
  <table>
    ${history.map((e: StatusHistoryEntry) => `<tr><td>${new Date(e.at).toLocaleString()}</td><td>${e.status}</td></tr>`).join('')}
  </table>` : ''}

  ${steps.length > 0 ? `
  <h2>Playbook Progress</h2>
  ${PHASE_KEYS.map((phase) => {
    const phaseSteps = steps.filter((s) => s.phase === PHASE_LABELS[phase])
    if (phaseSteps.length === 0) return ''
    return `<p style="margin:12px 0 4px;font-weight:600;">${PHASE_LABELS[phase]}</p>
    ${phaseSteps.map((s) => `<div class="step"><span class="check ${s.completed ? 'done' : ''}">${s.completed ? '✓' : ''}</span><span>${s.step}</span></div>`).join('')}`
  }).join('')}` : ''}

  ${debrief ? `
  <h2>AI Post-Incident Debrief</h2>
  <p><strong>Executive Summary:</strong> ${debrief.executive_summary}</p>
  <p><strong>Root Cause:</strong> ${debrief.root_cause}</p>
  <p><strong>Timeline:</strong> ${debrief.timeline_summary}</p>
  <p><strong>Lessons Learned:</strong></p>
  <ul>${debrief.lessons_learned.map((l: string) => `<li>${l}</li>`).join('')}</ul>
  <p><strong>Recommendations:</strong></p>
  <ul>${debrief.recommendations.map((r: string) => `<li>${r}</li>`).join('')}</ul>` : ''}

  <p style="margin-top:40px;font-size:11px;color:#9ca3af;">Generated by Watcher Security · ${new Date().toLocaleString()}</p>
</body>
</html>`

  const w = window.open('', '_blank')
  if (!w) return
  w.document.write(html)
  w.document.close()
  w.focus()
  setTimeout(() => w.print(), 300)
}

function IncidentRow({
  incident,
  onStatusChange,
  onDelete,
  slaTargets,
}: {
  incident: WatcherIncident
  onStatusChange: (id: string, status: IncidentStatus) => void
  onDelete: (id: string) => void
  slaTargets?: Record<SeverityLevel, number>
}) {
  const [expanded, setExpanded] = useState(false)
  const [activePhase, setActivePhase] = useState<typeof PHASE_KEYS[number]>('detection_steps')
  const [debriefOpen, setDebriefOpen] = useState(false)
  const updateSteps = useUpdateWatcherSteps()
  const generateDebrief = useWatcherAiDebrief()
  const { toast } = useToast()

  const currentIdx = STATUS_PROGRESSION.indexOf(incident.status)
  const nextStatus = currentIdx < STATUS_PROGRESSION.length - 1 ? STATUS_PROGRESSION[currentIdx + 1] : null
  const history = (incident.status_history ?? []) as StatusHistoryEntry[]
  const playbook = BUILT_IN_PLAYBOOKS.find((p) => p.attack_type === incident.attack_type)
  const stepCompletions: StepCompletions = incident.step_completions ?? {}
  const phaseSteps: string[] = playbook ? (playbook[activePhase] as string[]) : []
  const completedCount = playbook
    ? PHASE_KEYS.reduce((acc, ph) => {
        const steps = playbook[ph] as string[]
        return acc + steps.filter((_: string, i: number) => stepCompletions[`${ph}_${i}`]).length
      }, 0)
    : 0
  const totalSteps = playbook
    ? PHASE_KEYS.reduce((acc, ph) => acc + (playbook[ph] as string[]).length, 0)
    : 0

  const debrief: AiDebriefResult | null = (() => {
    if (!incident.debrief_text) return null
    try { return JSON.parse(incident.debrief_text) } catch { return null }
  })()

  const toggleStep = (phase: typeof PHASE_KEYS[number], idx: number) => {
    const key = `${phase}_${idx}`
    const updated = { ...stepCompletions, [key]: !stepCompletions[key] }
    updateSteps.mutate({ id: incident.id, step_completions: updated }, {
      onError: (err) => toast({ variant: 'destructive', title: 'Failed to update step', description: err.message }),
    })
  }

  const handleDebrief = () => {
    generateDebrief.mutate(incident.id, {
      onSuccess: () => {
        setDebriefOpen(true)
        toast({ title: 'Debrief generated' })
      },
      onError: (err) => toast({ variant: 'destructive', title: 'Debrief failed', description: err.message }),
    })
  }

  return (
    <>
      <Card className="overflow-hidden">
        <CardHeader className="pb-2 cursor-pointer" onClick={() => setExpanded(!expanded)}>
          <div className="flex items-start justify-between gap-2">
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <CardTitle className="text-sm font-medium">{incident.title}</CardTitle>
                <Badge className={`text-xs ${SEVERITY_COLORS[incident.severity_level]}`}>
                  {incident.severity_level}
                </Badge>
                <Badge className={`text-xs ${STATUS_COLORS[incident.status]}`}>
                  {incident.status}
                </Badge>
                <SlaBadge incident={incident} slaTargets={slaTargets} />
                {playbook && (
                  <span className="text-xs text-muted-foreground">{completedCount}/{totalSteps} steps</span>
                )}
              </div>
              <p className="text-xs text-muted-foreground mt-0.5">
                {ATTACK_TYPE_LABELS[incident.attack_type as AttackType] ?? incident.attack_type}
                {' · '}
                {new Date(incident.created_at).toLocaleDateString()}
                {incident.systems_hit.length > 0 && ` · ${incident.systems_hit.length} system${incident.systems_hit.length > 1 ? 's' : ''}`}
              </p>
            </div>
            <ChevronDown className={cn('w-4 h-4 text-muted-foreground shrink-0 transition-transform', expanded && 'rotate-180')} />
          </div>
        </CardHeader>

        {expanded && (
          <CardContent className="space-y-4 pt-0">
            {incident.systems_hit.length > 0 && (
              <div>
                <p className="text-xs font-medium text-muted-foreground mb-1">Affected Systems</p>
                <div className="flex flex-wrap gap-1">
                  {incident.systems_hit.map((s: string, i: number) => (
                    <Badge key={i} variant="outline" className="text-xs">{s}</Badge>
                  ))}
                </div>
              </div>
            )}

            <div className="flex gap-4 text-xs text-muted-foreground">
              <span>Sensitivity: <strong className="text-foreground">{incident.data_sensitivity}/5</strong></span>
              <span>Weight: <strong className="text-foreground">{incident.attack_type_weight}/5</strong></span>
              <span>Score: <strong className="text-foreground">{incident.severity_score}/13</strong></span>
            </div>

            {incident.notes && (
              <div>
                <p className="text-xs font-medium text-muted-foreground mb-1">Notes</p>
                <p className="text-sm whitespace-pre-wrap">{incident.notes}</p>
              </div>
            )}

            {/* Playbook step checklist */}
            {playbook && (
              <div className="space-y-2">
                <div className="flex gap-1 flex-wrap">
                  {PHASE_KEYS.map((ph) => {
                    const done = (playbook[ph] as string[]).filter((_: string, i: number) => stepCompletions[`${ph}_${i}`]).length
                    const total = (playbook[ph] as string[]).length
                    return (
                      <Button
                        key={ph}
                        variant={activePhase === ph ? 'default' : 'outline'}
                        size="sm"
                        className="text-xs"
                        onClick={() => setActivePhase(ph)}
                      >
                        {PHASE_LABELS[ph]} {done}/{total}
                      </Button>
                    )
                  })}
                </div>
                <div className="space-y-2 pl-1">
                  {phaseSteps.map((step: string, i: number) => (
                    <div key={i} className="flex items-start gap-2">
                      <Checkbox
                        id={`${incident.id}-${activePhase}-${i}`}
                        checked={!!stepCompletions[`${activePhase}_${i}`]}
                        onCheckedChange={() => toggleStep(activePhase, i)}
                        disabled={updateSteps.isPending}
                        className="mt-0.5"
                      />
                      <label
                        htmlFor={`${incident.id}-${activePhase}-${i}`}
                        className={cn('text-xs cursor-pointer leading-relaxed', stepCompletions[`${activePhase}_${i}`] && 'line-through text-muted-foreground')}
                      >
                        {step}
                      </label>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Status timeline */}
            {history.length > 0 && (
              <div>
                <p className="text-xs font-medium text-muted-foreground mb-1.5 flex items-center gap-1">
                  <Clock className="w-3 h-3" /> Timeline
                </p>
                <div className="space-y-1">
                  {history.map((e: StatusHistoryEntry, i: number) => (
                    <div key={i} className="flex items-center gap-2 text-xs">
                      <div className="w-1.5 h-1.5 rounded-full bg-primary shrink-0" />
                      <span className="text-muted-foreground">{new Date(e.at).toLocaleString()}</span>
                      <span className="capitalize font-medium">{e.status}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Debrief preview */}
            {debrief && (
              <div className="rounded-lg bg-muted/50 border p-3 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-xs font-medium text-muted-foreground flex items-center gap-1">
                    <Sparkles className="w-3 h-3" /> AI Debrief
                  </p>
                  {debrief.residual_risk && (
                    <span className={cn('text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border', RESIDUAL_RISK_STYLE[debrief.residual_risk] ?? '')}>
                      {debrief.residual_risk} risk
                    </span>
                  )}
                </div>
                <p className="text-xs leading-relaxed text-muted-foreground line-clamp-2">{debrief.executive_summary}</p>
                <Button variant="link" size="sm" className="h-auto p-0 text-xs" onClick={() => setDebriefOpen(true)}>
                  View full debrief →
                </Button>
              </div>
            )}

            {/* Action row */}
            <div className="flex items-center gap-2 flex-wrap">
              {nextStatus && (
                <Button size="sm" onClick={() => onStatusChange(incident.id, nextStatus)} className="text-xs">
                  Advance to: {nextStatus}
                </Button>
              )}
              <Button
                variant="outline"
                size="sm"
                className="text-xs"
                onClick={() => printIncidentReport(incident, debrief)}
              >
                <Printer className="w-3.5 h-3.5 mr-1" />
                Export PDF
              </Button>
              <div className="flex flex-col gap-0.5">
                <Button
                  variant="outline"
                  size="sm"
                  className="text-xs"
                  onClick={handleDebrief}
                  disabled={generateDebrief.isPending}
                >
                  {generateDebrief.isPending
                    ? <><Loader2 className="w-3.5 h-3.5 animate-spin mr-1" />Generating...</>
                    : <><Sparkles className="w-3.5 h-3.5 mr-1" />{debrief ? 'Regenerate Debrief' : 'AI Debrief'}</>}
                </Button>
                {incident.status !== 'closed' && (
                  <p className="text-[10px] text-muted-foreground pl-0.5">Best after incident is closed</p>
                )}
              </div>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => onDelete(incident.id)}
                className="text-red-600 hover:text-red-700 hover:bg-red-50 text-xs ml-auto"
              >
                <Trash2 className="w-3.5 h-3.5 mr-1" />
                Delete
              </Button>
            </div>

            {/* Status progress dots */}
            <div className="flex items-center gap-1 overflow-x-auto pb-1">
              {STATUS_PROGRESSION.map((status, i) => (
                <div key={status} className="flex items-center gap-1 shrink-0">
                  <div className={cn(
                    'h-2 w-2 rounded-full',
                    STATUS_PROGRESSION.indexOf(incident.status) >= i ? 'bg-primary' : 'bg-muted-foreground/30',
                  )} />
                  <span className={cn(
                    'text-xs capitalize',
                    incident.status === status ? 'font-medium text-foreground' : 'text-muted-foreground',
                  )}>
                    {status}
                  </span>
                  {i < STATUS_PROGRESSION.length - 1 && (
                    <div className={cn(
                      'h-px w-4',
                      STATUS_PROGRESSION.indexOf(incident.status) > i ? 'bg-primary' : 'bg-muted-foreground/30',
                    )} />
                  )}
                </div>
              ))}
            </div>
          </CardContent>
        )}
      </Card>

      {/* Debrief dialog */}
      <Dialog open={debriefOpen} onOpenChange={setDebriefOpen}>
        <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-indigo-500" />
              Post-Incident Debrief — {incident.title}
            </DialogTitle>
          </DialogHeader>
          {debrief && <DebriefView debrief={debrief} incident={incident} />}
          <DialogFooter>
            <Button variant="outline" size="sm" onClick={() => printIncidentReport(incident, debrief)}>
              <Printer className="w-3.5 h-3.5 mr-1.5" />
              Export PDF
            </Button>
            <Button onClick={() => setDebriefOpen(false)}>Close</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

export default function TriagePage() {
  const { toast } = useToast()
  const { data: incidents = [], isLoading } = useWatcherIncidents()
  const { data: settings } = useWatcherSettings()
  const createIncident = useCreateWatcherIncident()
  const updateIncident = useUpdateWatcherIncident()
  const deleteIncident = useDeleteWatcherIncident()
  const aiTriage = useWatcherAiTriage()

  const [dialogOpen, setDialogOpen] = useState(false)
  const [form, setForm] = useState<TriageForm>(EMPTY_FORM)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [statusFilter, setStatusFilter] = useState<string>('all')
  const [aiInput, setAiInput] = useState('')
  const [aiPanelOpen, setAiPanelOpen] = useState(false)

  const resolvedSla: Record<SeverityLevel, number> = {
    critical: settings?.slaTargets?.critical ?? DEFAULT_SLA.critical,
    high: settings?.slaTargets?.high ?? DEFAULT_SLA.high,
    medium: settings?.slaTargets?.medium ?? DEFAULT_SLA.medium,
    low: settings?.slaTargets?.low ?? DEFAULT_SLA.low,
  }

  const knownSystems = settings?.knownSystems ?? []

  const openDialog = () => {
    setForm(EMPTY_FORM)
    setErrors({})
    setAiInput('')
    setAiPanelOpen(settings?.autoTriage ?? false)
    setDialogOpen(true)
  }

  const updateField = (field: keyof TriageForm, value: string) => {
    setForm((prev) => ({ ...prev, [field]: value }))
    if (errors[field]) setErrors((prev) => { const next = { ...prev }; delete next[field]; return next })
  }

  const handleAiAnalyze = () => {
    aiTriage.mutate(aiInput, {
      onSuccess: (result) => {
        setForm({
          title: result.title,
          attack_type: result.attack_type,
          systems_text: result.systems_hit.join(', '),
          data_sensitivity: String(result.data_sensitivity),
          notes: result.notes,
        })
        setAiPanelOpen(false)
        toast({ title: 'AI analysis complete', description: 'Form pre-filled — review before submitting.' })
      },
      onError: (err) => {
        toast({ variant: 'destructive', title: 'AI triage failed', description: err.message })
      },
    })
  }

  const handleCreate = () => {
    const fieldErrors = validateTriage(form)
    setErrors(fieldErrors)
    if (Object.keys(fieldErrors).length > 0) return

    const systems_hit = form.systems_text.split(',').map((s: string) => s.trim()).filter(Boolean)
    const body: CreateIncidentRequest = {
      title: form.title.trim(),
      attack_type: form.attack_type,
      systems_hit,
      data_sensitivity: Number(form.data_sensitivity),
      notes: form.notes.trim() || undefined,
    }

    createIncident.mutate(body, {
      onSuccess: (incident) => {
        setDialogOpen(false)
        toast({
          title: 'Incident logged',
          description: `Severity: ${incident.severity_level.toUpperCase()} (${incident.severity_score}/13)`,
        })
      },
      onError: (err) => {
        toast({ variant: 'destructive', title: 'Failed to log incident', description: err.message })
      },
    })
  }

  const handleStatusChange = (id: string, status: IncidentStatus) => {
    updateIncident.mutate({ id, status }, {
      onError: (err) => toast({ variant: 'destructive', title: 'Failed to update status', description: err.message }),
    })
  }

  const handleDelete = (id: string) => {
    deleteIncident.mutate(id, {
      onError: (err) => toast({ variant: 'destructive', title: 'Failed to delete incident', description: err.message }),
    })
  }

  const filtered = statusFilter === 'all'
    ? incidents
    : incidents.filter((i: WatcherIncident) => i.status === statusFilter)

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-4xl font-medium">Triage</h1>
          <p className="text-muted-foreground mt-1">Log, track, and manage security incidents</p>
        </div>
        <Button onClick={openDialog}>
          <Plus className="w-4 h-4 mr-2" />
          New Incident
        </Button>
      </div>

      <div className="flex flex-wrap gap-2">
        {(['all', ...STATUS_PROGRESSION] as const).map((status) => {
          const count = status === 'all' ? incidents.length : incidents.filter((i: WatcherIncident) => i.status === status).length
          return (
            <Button
              key={status}
              variant={statusFilter === status ? 'default' : 'outline'}
              size="sm"
              onClick={() => setStatusFilter(status)}
              className="capitalize"
            >
              {status} ({count})
            </Button>
          )
        })}
      </div>

      {isLoading ? (
        <div className="flex items-center justify-center py-12">
          <Loader2 className="w-6 h-6 animate-spin text-muted-foreground" />
        </div>
      ) : filtered.length === 0 ? (
        <div className="text-center py-12 text-muted-foreground">
          <AlertTriangle className="w-12 h-12 mx-auto mb-3 opacity-30" />
          <p className="font-medium">
            {statusFilter === 'all' ? 'No incidents logged yet' : `No ${statusFilter} incidents`}
          </p>
          {statusFilter === 'all' && (
            <p className="text-sm mt-1">Click &quot;New Incident&quot; to log your first security incident.</p>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((incident: WatcherIncident) => (
            <IncidentRow
              key={incident.id}
              incident={incident}
              onStatusChange={handleStatusChange}
              onDelete={handleDelete}
              slaTargets={resolvedSla}
            />
          ))}
        </div>
      )}

      <Dialog open={dialogOpen} onOpenChange={(open) => { if (!createIncident.isPending && !aiTriage.isPending) setDialogOpen(open) }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <AlertTriangle className="w-5 h-5 text-orange-500" />
              Log New Incident
            </DialogTitle>
          </DialogHeader>

          <div className="space-y-4 py-2">
            {/* AI Assist panel */}
            <div className="rounded-lg border border-dashed border-indigo-300 bg-indigo-50/50 dark:bg-indigo-950/20 dark:border-indigo-800">
              <button
                type="button"
                className="w-full flex items-center gap-2 p-3 text-sm text-indigo-700 dark:text-indigo-300 font-medium"
                onClick={() => setAiPanelOpen(!aiPanelOpen)}
              >
                <Sparkles className="w-4 h-4" />
                AI Assist — paste raw alert or log to auto-fill form
                <ChevronDown className={cn('w-4 h-4 ml-auto transition-transform', aiPanelOpen && 'rotate-180')} />
              </button>
              {aiPanelOpen && (
                <div className="px-3 pb-3 space-y-2">
                  <Textarea
                    value={aiInput}
                    onChange={(e) => setAiInput(e.target.value)}
                    placeholder="Paste Splunk alert, email headers, log snippet, or any raw security alert..."
                    rows={5}
                    className="text-xs resize-none font-mono"
                    disabled={aiTriage.isPending}
                  />
                  <Button
                    size="sm"
                    className="text-xs"
                    onClick={handleAiAnalyze}
                    disabled={aiTriage.isPending || aiInput.trim().length < 10}
                  >
                    {aiTriage.isPending
                      ? <><Loader2 className="w-3.5 h-3.5 animate-spin mr-1.5" />Analyzing...</>
                      : <><Sparkles className="w-3.5 h-3.5 mr-1.5" />Analyze & Fill Form</>}
                  </Button>
                </div>
              )}
            </div>

            <div className="space-y-2">
              <Label htmlFor="incident-title">Incident Title *</Label>
              <Input
                id="incident-title"
                value={form.title}
                onChange={(e) => updateField('title', e.target.value)}
                placeholder="e.g., Phishing email targeting finance team"
                maxLength={200}
                disabled={createIncident.isPending}
                className={cn(errors.title && 'border-red-500 focus-visible:ring-red-500')}
              />
              {errors.title && <p className="text-xs text-red-500">{errors.title}</p>}
            </div>

            <div className="space-y-2">
              <Label htmlFor="incident-attack-type">Attack Type *</Label>
              <Select
                value={form.attack_type}
                onValueChange={(v) => updateField('attack_type', v as AttackType)}
                disabled={createIncident.isPending}
              >
                <SelectTrigger id="incident-attack-type" className={cn(errors.attack_type && 'border-red-500 ring-red-500')}>
                  <SelectValue placeholder="Select attack type" />
                </SelectTrigger>
                <SelectContent>
                  {(Object.entries(ATTACK_CATEGORIES) as [string, AttackType[]][]).map(([cat, types]) => (
                    <div key={cat}>
                      <div className="px-2 py-1 text-xs font-semibold text-muted-foreground uppercase tracking-wide">{cat}</div>
                      {types.map((t: AttackType) => (
                        <SelectItem key={t} value={t}>{ATTACK_TYPE_LABELS[t]}</SelectItem>
                      ))}
                    </div>
                  ))}
                </SelectContent>
              </Select>
              {errors.attack_type && <p className="text-xs text-red-500">{errors.attack_type}</p>}
            </div>

            <div className="space-y-2">
              <Label htmlFor="incident-systems">
                Affected Systems *
                <span className="text-muted-foreground font-normal ml-1 text-xs">(comma-separated)</span>
              </Label>
              <Input
                id="incident-systems"
                value={form.systems_text}
                onChange={(e) => updateField('systems_text', e.target.value)}
                placeholder="web-server-01, db-server, workstation-jane"
                disabled={createIncident.isPending}
                className={cn(errors.systems_text && 'border-red-500 focus-visible:ring-red-500')}
              />
              {knownSystems.length > 0 && (
                <div className="flex flex-wrap gap-1 pt-0.5">
                  {knownSystems.slice(0, 20).map((sys) => (
                    <button
                      key={sys}
                      type="button"
                      disabled={createIncident.isPending}
                      onClick={() => {
                        const current = form.systems_text.trim()
                        const next = current ? `${current}, ${sys}` : sys
                        updateField('systems_text', next)
                      }}
                      className="rounded border border-dashed border-muted-foreground/30 px-2 py-0.5 text-xs text-muted-foreground hover:border-foreground/50 hover:text-foreground transition-colors disabled:opacity-50"
                    >
                      + {sys}
                    </button>
                  ))}
                </div>
              )}
              {errors.systems_text && <p className="text-xs text-red-500">{errors.systems_text}</p>}
            </div>

            <div className="space-y-2">
              <Label htmlFor="incident-sensitivity">
                Data Sensitivity *
                <span className="text-muted-foreground font-normal ml-1 text-xs">(1 = public, 5 = highly confidential)</span>
              </Label>
              <Select
                value={form.data_sensitivity}
                onValueChange={(v) => updateField('data_sensitivity', v)}
                disabled={createIncident.isPending}
              >
                <SelectTrigger id="incident-sensitivity" className={cn(errors.data_sensitivity && 'border-red-500 ring-red-500')}>
                  <SelectValue placeholder="Rate data sensitivity" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="1">1 — Public / Low sensitivity</SelectItem>
                  <SelectItem value="2">2 — Internal use only</SelectItem>
                  <SelectItem value="3">3 — Confidential</SelectItem>
                  <SelectItem value="4">4 — Sensitive / PII</SelectItem>
                  <SelectItem value="5">5 — Highly confidential / Critical</SelectItem>
                </SelectContent>
              </Select>
              {errors.data_sensitivity && <p className="text-xs text-red-500">{errors.data_sensitivity}</p>}
            </div>

            <SeverityPreview form={form} />

            <div className="space-y-2">
              <Label htmlFor="incident-notes">Notes</Label>
              <Textarea
                id="incident-notes"
                value={form.notes}
                onChange={(e) => updateField('notes', e.target.value)}
                placeholder="Initial observations, affected users, timestamps..."
                rows={3}
                maxLength={5000}
                disabled={createIncident.isPending}
                className={cn('resize-none', errors.notes && 'border-red-500 focus-visible:ring-red-500')}
              />
              {errors.notes && <p className="text-xs text-red-500">{errors.notes}</p>}
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)} disabled={createIncident.isPending}>
              Cancel
            </Button>
            <Button onClick={handleCreate} disabled={createIncident.isPending}>
              {createIncident.isPending
                ? <><Loader2 className="w-4 h-4 animate-spin mr-2" />Logging...</>
                : <><Shield className="w-4 h-4 mr-2" />Log Incident</>}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
