'use client'

import { useState } from 'react'
import { useToast } from '@/hooks/use-toast'
import { cn } from '@/lib/utils'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Badge } from '@/components/ui/badge'
import { Textarea } from '@/components/ui/textarea'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter,
} from '@/components/ui/dialog'
import { VisuallyHidden } from '@radix-ui/react-visually-hidden'
import {
  BookOpen, Plus, Trash2, ChevronDown, ChevronRight, Shield,
  Lock, Loader2, Eye, Sparkles,
} from 'lucide-react'
import { useWatcherPlaybooks, useCreateWatcherPlaybook, useDeleteWatcherPlaybook, useWatcherAiPlaybook, useWatcherSettings } from '@/modules/watcher-security/hooks/use-watcher-security'
import { BUILT_IN_PLAYBOOKS, ATTACK_TYPE_LABELS, ATTACK_CATEGORIES } from '@/modules/watcher-security/lib/playbooks'
import type { AttackType, CreatePlaybookRequest, WatcherPlaybook } from '@/modules/watcher-security/types'

type FieldErrors = Partial<Record<'name' | 'attack_type' | 'detection_steps' | 'containment_steps' | 'eradication_steps' | 'recovery_steps', string>>

function validatePlaybook(form: CreatePlaybookRequest): FieldErrors {
  const errors: FieldErrors = {}
  if (!form.name.trim()) errors.name = 'Playbook name is required'
  else if (form.name.length > 200) errors.name = 'Must be 200 characters or fewer'
  if (!form.attack_type) errors.attack_type = 'Attack type is required'
  if (form.detection_steps.length === 0 || form.detection_steps.every((s) => !s.trim())) {
    errors.detection_steps = 'At least one detection step is required'
  }
  if (form.containment_steps.length === 0 || form.containment_steps.every((s) => !s.trim())) {
    errors.containment_steps = 'At least one containment step is required'
  }
  if (form.eradication_steps.length === 0 || form.eradication_steps.every((s) => !s.trim())) {
    errors.eradication_steps = 'At least one eradication step is required'
  }
  if (form.recovery_steps.length === 0 || form.recovery_steps.every((s) => !s.trim())) {
    errors.recovery_steps = 'At least one recovery step is required'
  }
  return errors
}

const EMPTY_FORM: CreatePlaybookRequest = {
  name: '',
  attack_type: 'phishing' as AttackType,
  detection_steps: [''],
  containment_steps: [''],
  eradication_steps: [''],
  recovery_steps: [''],
}

type NistPhase = 'detection_steps' | 'containment_steps' | 'eradication_steps' | 'recovery_steps'
const PHASES: { key: NistPhase; label: string; color: string }[] = [
  { key: 'detection_steps', label: 'Detection', color: 'text-blue-600' },
  { key: 'containment_steps', label: 'Containment', color: 'text-orange-600' },
  { key: 'eradication_steps', label: 'Eradication', color: 'text-red-600' },
  { key: 'recovery_steps', label: 'Recovery', color: 'text-green-600' },
]

function PlaybookStepField({
  label, color, steps, onChange, error, disabled,
}: {
  label: string; color: string; steps: string[]
  onChange: (steps: string[]) => void; error?: string; disabled?: boolean
}) {
  return (
    <div className="space-y-2">
      <Label className={color}>{label} Steps *</Label>
      {steps.map((step, i) => (
        <div key={i} className="flex gap-2">
          <Textarea
            value={step}
            onChange={(e) => {
              const next = [...steps]
              next[i] = e.target.value
              onChange(next)
            }}
            placeholder={`${label} step ${i + 1}...`}
            rows={2}
            maxLength={1000}
            disabled={disabled}
            className="flex-1 resize-none text-sm"
          />
          {steps.length > 1 && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => onChange(steps.filter((_, idx) => idx !== i))}
              disabled={disabled}
              className="self-start"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </Button>
          )}
        </div>
      ))}
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => onChange([...steps, ''])}
        disabled={disabled}
        className="text-xs"
      >
        <Plus className="w-3 h-3 mr-1" /> Add Step
      </Button>
      {error && <p className="text-xs text-red-500">{error}</p>}
    </div>
  )
}

function BuiltInPlaybookCard({ playbook }: { playbook: typeof BUILT_IN_PLAYBOOKS[0] }) {
  const [expanded, setExpanded] = useState(false)
  const [viewPhase, setViewPhase] = useState<NistPhase>('detection_steps')

  return (
    <Card>
      <CardHeader
        className="pb-2 cursor-pointer"
        onClick={() => setExpanded(!expanded)}
      >
        <div className="flex items-start justify-between gap-2">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2">
              <Lock className="w-3.5 h-3.5 text-muted-foreground shrink-0" />
              <CardTitle className="text-sm font-medium">{playbook.name}</CardTitle>
            </div>
            <p className="text-xs text-muted-foreground mt-0.5">{playbook.category}</p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Badge variant="outline" className="text-xs">{ATTACK_TYPE_LABELS[playbook.attack_type]}</Badge>
            {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
          </div>
        </div>
      </CardHeader>
      {expanded && (
        <CardContent className="space-y-3 pt-0">
          <div className="flex gap-2 flex-wrap">
            {PHASES.map((phase) => (
              <Button
                key={phase.key}
                variant={viewPhase === phase.key ? 'default' : 'outline'}
                size="sm"
                className="text-xs"
                onClick={() => setViewPhase(phase.key)}
              >
                {phase.label}
              </Button>
            ))}
          </div>
          <ul className="space-y-1.5">
            {playbook[viewPhase].map((step, i) => (
              <li key={i} className="flex gap-2 text-sm">
                <span className="text-muted-foreground shrink-0 font-mono text-xs mt-0.5">{i + 1}.</span>
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </CardContent>
      )}
    </Card>
  )
}

function CustomPlaybookCard({
  playbook,
  onDelete,
}: {
  playbook: WatcherPlaybook
  onDelete: (id: string) => void
}) {
  const [expanded, setExpanded] = useState(false)
  const [viewPhase, setViewPhase] = useState<NistPhase>('detection_steps')

  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="flex items-start justify-between gap-2">
          <div
            className="flex-1 min-w-0 cursor-pointer"
            onClick={() => setExpanded(!expanded)}
          >
            <div className="flex items-center gap-2">
              <Eye className="w-3.5 h-3.5 text-blue-500 shrink-0" />
              <CardTitle className="text-sm font-medium">{playbook.name}</CardTitle>
            </div>
            <p className="text-xs text-muted-foreground mt-0.5">{ATTACK_TYPE_LABELS[playbook.attack_type as AttackType] ?? playbook.attack_type}</p>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <Badge variant="secondary" className="text-xs">Custom</Badge>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => onDelete(playbook.id)}
              className="text-red-600 hover:text-red-700 hover:bg-red-50 h-7 w-7 p-0"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setExpanded(!expanded)}
              className="h-7 w-7 p-0"
            >
              {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
            </Button>
          </div>
        </div>
      </CardHeader>
      {expanded && (
        <CardContent className="space-y-3 pt-0">
          <div className="flex gap-2 flex-wrap">
            {PHASES.map((phase) => (
              <Button
                key={phase.key}
                variant={viewPhase === phase.key ? 'default' : 'outline'}
                size="sm"
                className="text-xs"
                onClick={() => setViewPhase(phase.key)}
              >
                {phase.label}
              </Button>
            ))}
          </div>
          <ul className="space-y-1.5">
            {(playbook[viewPhase] ?? []).map((step, i) => (
              <li key={i} className="flex gap-2 text-sm">
                <span className="text-muted-foreground shrink-0 font-mono text-xs mt-0.5">{i + 1}.</span>
                <span>{step}</span>
              </li>
            ))}
          </ul>
        </CardContent>
      )}
    </Card>
  )
}

export default function PlaybooksPage() {
  const { toast } = useToast()
  const { data: customPlaybooks = [], isLoading } = useWatcherPlaybooks()
  const { data: settings } = useWatcherSettings()
  const createPlaybook = useCreateWatcherPlaybook()
  const deletePlaybook = useDeleteWatcherPlaybook()
  const aiPlaybook = useWatcherAiPlaybook()

  const [dialogOpen, setDialogOpen] = useState(false)
  const [form, setForm] = useState<CreatePlaybookRequest>(EMPTY_FORM)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [activeCategory, setActiveCategory] = useState<string>('all')
  const [aiDescription, setAiDescription] = useState('')
  const [aiPanelOpen, setAiPanelOpen] = useState(false)

  const openDialog = () => {
    setForm({
      ...EMPTY_FORM,
      attack_type: settings?.defaultPlaybookAttackType ?? EMPTY_FORM.attack_type,
    })
    setErrors({})
    setAiDescription('')
    setAiPanelOpen(settings?.playbookAiPanelOpen ?? false)
    setDialogOpen(true)
  }

  const handleAiGenerate = () => {
    aiPlaybook.mutate({ description: aiDescription, attack_type: form.attack_type }, {
      onSuccess: (result) => {
        setForm((prev) => ({
          ...prev,
          name: result.name,
          detection_steps: result.detection_steps.length > 0 ? result.detection_steps : [''],
          containment_steps: result.containment_steps.length > 0 ? result.containment_steps : [''],
          eradication_steps: result.eradication_steps.length > 0 ? result.eradication_steps : [''],
          recovery_steps: result.recovery_steps.length > 0 ? result.recovery_steps : [''],
        }))
        setAiPanelOpen(false)
        toast({ title: 'Playbook generated', description: 'Steps pre-filled — review before saving.' })
      },
      onError: (err) => toast({ variant: 'destructive', title: 'AI generation failed', description: err.message }),
    })
  }

  const updateFormField = <K extends keyof CreatePlaybookRequest>(key: K, value: CreatePlaybookRequest[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }))
    if (errors[key as keyof FieldErrors]) {
      setErrors((prev) => { const next = { ...prev }; delete next[key as keyof FieldErrors]; return next })
    }
  }

  const handleCreate = () => {
    const cleaned = {
      ...form,
      detection_steps: form.detection_steps.filter((s) => s.trim()),
      containment_steps: form.containment_steps.filter((s) => s.trim()),
      eradication_steps: form.eradication_steps.filter((s) => s.trim()),
      recovery_steps: form.recovery_steps.filter((s) => s.trim()),
    }
    const fieldErrors = validatePlaybook(cleaned)
    setErrors(fieldErrors)
    if (Object.keys(fieldErrors).length > 0) return

    createPlaybook.mutate(cleaned, {
      onSuccess: () => {
        setDialogOpen(false)
        toast({ title: 'Playbook created', description: `"${cleaned.name}" has been saved.` })
      },
      onError: (err) => {
        toast({ variant: 'destructive', title: 'Failed to create playbook', description: err.message })
      },
    })
  }

  const handleDelete = (id: string) => {
    deletePlaybook.mutate(id, {
      onError: (err) => toast({ variant: 'destructive', title: 'Failed to delete playbook', description: err.message }),
    })
  }

  const filteredBuiltIn = activeCategory === 'all'
    ? BUILT_IN_PLAYBOOKS
    : BUILT_IN_PLAYBOOKS.filter((p) => {
      const category = Object.entries(ATTACK_CATEGORIES).find(([, types]) => types.includes(p.attack_type))
      return category?.[0] === activeCategory
    })

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-4xl font-medium">Playbook Library</h1>
          <p className="text-muted-foreground mt-1">NIST-aligned incident response playbooks</p>
        </div>
        <Button onClick={openDialog}>
          <Plus className="w-4 h-4 mr-2" />
          Custom Playbook
        </Button>
      </div>

      {/* Category filter */}
      <div className="flex flex-wrap gap-2">
        <Button
          variant={activeCategory === 'all' ? 'default' : 'outline'}
          size="sm"
          onClick={() => setActiveCategory('all')}
        >
          All ({BUILT_IN_PLAYBOOKS.length})
        </Button>
        {Object.entries(ATTACK_CATEGORIES).map(([cat, types]) => (
          <Button
            key={cat}
            variant={activeCategory === cat ? 'default' : 'outline'}
            size="sm"
            onClick={() => setActiveCategory(cat)}
          >
            {cat} ({types.length})
          </Button>
        ))}
      </div>

      {/* Custom playbooks */}
      {customPlaybooks.length > 0 && (
        <div className="space-y-3">
          <h2 className="text-lg font-medium flex items-center gap-2">
            <BookOpen className="w-5 h-5 text-blue-500" />
            Your Custom Playbooks
          </h2>
          {isLoading ? (
            <div className="flex items-center justify-center py-4">
              <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
            </div>
          ) : (
            <div className="space-y-2">
              {customPlaybooks.map((p) => (
                <CustomPlaybookCard key={p.id} playbook={p} onDelete={handleDelete} />
              ))}
            </div>
          )}
        </div>
      )}

      {/* Built-in playbooks */}
      <div className="space-y-3">
        <h2 className="text-lg font-medium flex items-center gap-2">
          <Shield className="w-5 h-5 text-muted-foreground" />
          Built-in Playbooks
          <Badge variant="outline" className="text-xs font-normal">Read-only</Badge>
        </h2>
        <div className="space-y-2">
          {filteredBuiltIn.map((p) => (
            <BuiltInPlaybookCard key={p.id} playbook={p} />
          ))}
        </div>
      </div>

      {/* Create dialog */}
      <Dialog open={dialogOpen} onOpenChange={(open) => { if (!createPlaybook.isPending && !aiPlaybook.isPending) setDialogOpen(open) }}>
        <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>Create Custom Playbook</DialogTitle>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="space-y-2">
              <Label htmlFor="pb-name">Playbook Name *</Label>
              <Input
                id="pb-name"
                value={form.name}
                onChange={(e) => updateFormField('name', e.target.value)}
                placeholder="My Custom Phishing Playbook"
                maxLength={200}
                disabled={createPlaybook.isPending}
                className={cn(errors.name && 'border-red-500 focus-visible:ring-red-500')}
              />
              {errors.name && <p className="text-xs text-red-500">{errors.name}</p>}
            </div>

            <div className="space-y-2">
              <Label htmlFor="pb-attack-type">Attack Type *</Label>
              <Select
                value={form.attack_type}
                onValueChange={(v) => updateFormField('attack_type', v as AttackType)}
                disabled={createPlaybook.isPending}
              >
                <SelectTrigger id="pb-attack-type" className={cn(errors.attack_type && 'border-red-500 ring-red-500')}>
                  <SelectValue placeholder="Select attack type" />
                </SelectTrigger>
                <SelectContent>
                  {Object.entries(ATTACK_CATEGORIES).map(([cat, types]) => (
                    <div key={cat}>
                      <div className="px-2 py-1 text-xs font-semibold text-muted-foreground uppercase tracking-wide">{cat}</div>
                      {types.map((t) => (
                        <SelectItem key={t} value={t}>{ATTACK_TYPE_LABELS[t]}</SelectItem>
                      ))}
                    </div>
                  ))}
                </SelectContent>
              </Select>
              {errors.attack_type && <p className="text-xs text-red-500">{errors.attack_type}</p>}
            </div>

            {/* AI Generate panel */}
            <div className="rounded-lg border border-dashed border-indigo-300 bg-indigo-50/50 dark:bg-indigo-950/20 dark:border-indigo-800">
              <button
                type="button"
                className="w-full flex items-center gap-2 p-3 text-sm text-indigo-700 dark:text-indigo-300 font-medium"
                onClick={() => setAiPanelOpen(!aiPanelOpen)}
              >
                <Sparkles className="w-4 h-4" />
                AI Generate — describe the threat to auto-create steps
                <ChevronDown className={cn('w-4 h-4 ml-auto transition-transform', aiPanelOpen && 'rotate-180')} />
              </button>
              {aiPanelOpen && (
                <div className="px-3 pb-3 space-y-2">
                  <Textarea
                    value={aiDescription}
                    onChange={(e) => setAiDescription(e.target.value)}
                    placeholder="e.g., Ransomware targeting healthcare provider via RDP brute-force, encrypting patient records..."
                    rows={3}
                    className="text-xs resize-none"
                    disabled={aiPlaybook.isPending}
                  />
                  <Button
                    size="sm"
                    className="text-xs"
                    onClick={handleAiGenerate}
                    disabled={aiPlaybook.isPending || aiDescription.trim().length < 10}
                  >
                    {aiPlaybook.isPending
                      ? <><Loader2 className="w-3.5 h-3.5 animate-spin mr-1.5" />Generating...</>
                      : <><Sparkles className="w-3.5 h-3.5 mr-1.5" />Generate Steps</>}
                  </Button>
                </div>
              )}
            </div>

            {PHASES.map((phase) => (
              <PlaybookStepField
                key={phase.key}
                label={phase.label}
                color={phase.color}
                steps={form[phase.key]}
                onChange={(steps) => updateFormField(phase.key, steps)}
                error={errors[phase.key]}
                disabled={createPlaybook.isPending}
              />
            ))}
          </div>

          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setDialogOpen(false)}
              disabled={createPlaybook.isPending}
            >
              Cancel
            </Button>
            <Button onClick={handleCreate} disabled={createPlaybook.isPending}>
              {createPlaybook.isPending ? (
                <><Loader2 className="w-4 h-4 animate-spin mr-2" />Creating...</>
              ) : (
                'Create Playbook'
              )}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
