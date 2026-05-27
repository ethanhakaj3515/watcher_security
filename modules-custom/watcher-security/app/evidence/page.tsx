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
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter,
} from '@/components/ui/dialog'
import { FileSearch, Plus, Trash2, Loader2, Upload, FileText, Hash, Terminal, Wifi } from 'lucide-react'
import {
  useWatcherEvidence,
  useCreateWatcherEvidence,
  useDeleteWatcherEvidence,
  useUploadWatcherFile,
  useWatcherIncidents,
  useWatcherSettings,
} from '@/modules/watcher-security/hooks/use-watcher-security'
import type { EvidenceType, CreateEvidenceRequest, WatcherEvidence } from '@/modules/watcher-security/types'

const EVIDENCE_TYPE_LABELS: Record<EvidenceType, string> = {
  terminal_output: 'Terminal Output',
  ip_address: 'IP Address / Network',
  file_hash: 'File Hash',
  file_upload: 'File Upload',
  other: 'Other',
}

const EVIDENCE_ICONS: Record<EvidenceType, React.ComponentType<{ className?: string }>> = {
  terminal_output: Terminal,
  ip_address: Wifi,
  file_hash: Hash,
  file_upload: FileText,
  other: FileSearch,
}

type EvidenceFormState = {
  incident_id: string
  evidence_type: EvidenceType
  content: string
  notes: string
}

type FieldErrors = Partial<Record<'evidence_type' | 'content' | 'incident_id', string>>

function validateEvidence(form: EvidenceFormState, fileSelected: boolean, requireLink?: boolean): FieldErrors {
  const errors: FieldErrors = {}
  if (!form.evidence_type) errors.evidence_type = 'Evidence type is required'
  if (form.evidence_type !== 'file_upload' && !form.content.trim()) {
    errors.content = 'Content is required for this evidence type'
  }
  if (form.evidence_type === 'file_upload' && !fileSelected) {
    errors.content = 'Please select a file to upload'
  }
  if (requireLink && form.incident_id === 'none') {
    errors.incident_id = 'Evidence must be linked to an incident'
  }
  return errors
}

const ALLOWED_TYPES = ['image/jpeg', 'image/png', 'image/gif', 'image/webp', 'application/pdf', 'text/plain', 'text/csv', 'application/octet-stream']
const MAX_SIZE = 25 * 1024 * 1024

const EMPTY_FORM: EvidenceFormState = {
  incident_id: 'none',
  evidence_type: 'terminal_output',
  content: '',
  notes: '',
}

function EvidenceCard({
  entry,
  incidentTitle,
  onDelete,
}: {
  entry: WatcherEvidence
  incidentTitle?: string
  onDelete: (id: string) => void
}) {
  const Icon = EVIDENCE_ICONS[entry.evidence_type] ?? FileSearch

  return (
    <Card>
      <CardContent className="pt-4">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-start gap-3 flex-1 min-w-0">
            <Icon className="w-4 h-4 text-muted-foreground mt-0.5 shrink-0" />
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <Badge variant="outline" className="text-xs">{EVIDENCE_TYPE_LABELS[entry.evidence_type]}</Badge>
                {incidentTitle && (
                  <Badge variant="secondary" className="text-xs truncate max-w-[150px]">
                    {incidentTitle}
                  </Badge>
                )}
                <span className="text-xs text-muted-foreground">
                  {new Date(entry.created_at).toLocaleDateString()}
                </span>
              </div>

              {entry.file_name && (
                <div className="mt-2">
                  <a
                    href={`/api/storage/serve/${entry.file_bucket}/${entry.file_name}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-sm text-blue-600 hover:underline flex items-center gap-1"
                  >
                    <FileText className="w-3 h-3" />
                    {entry.file_name}
                  </a>
                </div>
              )}

              {entry.content && (
                <pre className="mt-2 text-xs bg-muted/50 p-2 rounded-md overflow-x-auto whitespace-pre-wrap break-all max-h-40 overflow-y-auto">
                  {entry.content}
                </pre>
              )}

              {entry.notes && (
                <p className="mt-1.5 text-xs text-muted-foreground">{entry.notes}</p>
              )}
            </div>
          </div>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => onDelete(entry.id)}
            className="text-red-600 hover:text-red-700 hover:bg-red-50 h-7 w-7 p-0 shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </Button>
        </div>
      </CardContent>
    </Card>
  )
}

export default function EvidencePage() {
  const { toast } = useToast()
  const { data: evidence = [], isLoading } = useWatcherEvidence()
  const { data: incidents = [] } = useWatcherIncidents()
  const { data: settings } = useWatcherSettings()
  const createEvidence = useCreateWatcherEvidence()
  const deleteEvidence = useDeleteWatcherEvidence()
  const uploadFile = useUploadWatcherFile()

  const [dialogOpen, setDialogOpen] = useState(false)
  const [form, setForm] = useState<EvidenceFormState>(EMPTY_FORM)
  const [errors, setErrors] = useState<FieldErrors>({})
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [filterIncident, setFilterIncident] = useState<string>('all')
  const [filterType, setFilterType] = useState<string>('all')

  const incidentMap = Object.fromEntries(incidents.map((i) => [i.id, i.title]))
  const requireLink = settings?.requireIncidentLink ?? false
  const warnThreshold = settings?.contentWarningThreshold ?? 5000

  const openDialog = () => {
    setForm({
      ...EMPTY_FORM,
      evidence_type: settings?.defaultEvidenceType ?? EMPTY_FORM.evidence_type,
    })
    setErrors({})
    setSelectedFile(null)
    setDialogOpen(true)
  }

  const updateField = (field: keyof EvidenceFormState, value: string) => {
    setForm((prev) => ({ ...prev, [field]: value }))
    if (errors[field as keyof FieldErrors]) {
      setErrors((prev) => { const next = { ...prev }; delete next[field as keyof FieldErrors]; return next })
    }
  }

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return

    if (!ALLOWED_TYPES.includes(file.type) && !file.name.match(/\.(log|txt|csv|pdf|png|jpg|jpeg|gif|webp)$/i)) {
      toast({ variant: 'destructive', title: 'Invalid file type', description: 'Allowed: images, PDF, TXT, CSV, LOG files' })
      return
    }
    if (file.size > MAX_SIZE) {
      toast({ variant: 'destructive', title: 'File too large', description: 'Maximum file size is 25MB' })
      return
    }
    setSelectedFile(file)
    if (errors.content) setErrors((prev) => { const next = { ...prev }; delete next.content; return next })
  }

  const handleCreate = async () => {
    const fieldErrors = validateEvidence(form, !!selectedFile, requireLink)
    setErrors(fieldErrors)
    if (Object.keys(fieldErrors).length > 0) return

    let fileName: string | undefined
    let fileBucket: string | undefined

    if (form.evidence_type === 'file_upload' && selectedFile) {
      try {
        const result = await uploadFile.mutateAsync(selectedFile)
        fileName = result.name
        fileBucket = 'watcher-security'
      } catch (err) {
        toast({ variant: 'destructive', title: 'Upload failed', description: err instanceof Error ? err.message : 'Unknown error' })
        return
      }
    }

    const body: CreateEvidenceRequest = {
      incident_id: form.incident_id !== 'none' ? form.incident_id : undefined,
      evidence_type: form.evidence_type,
      content: form.evidence_type !== 'file_upload' ? form.content.trim() : undefined,
      file_name: fileName,
      file_bucket: fileBucket,
      notes: form.notes.trim() || undefined,
    }

    createEvidence.mutate(body, {
      onSuccess: () => {
        setDialogOpen(false)
        toast({ title: 'Evidence logged', description: 'Entry added to the evidence log.' })
      },
      onError: (err) => {
        toast({ variant: 'destructive', title: 'Failed to log evidence', description: err.message })
      },
    })
  }

  const handleDelete = (id: string) => {
    deleteEvidence.mutate(id, {
      onError: (err) => toast({ variant: 'destructive', title: 'Failed to delete evidence', description: err.message }),
    })
  }

  const filtered = evidence.filter((e) => {
    if (filterIncident !== 'all') {
      if (filterIncident === 'standalone' && e.incident_id !== null) return false
      if (filterIncident !== 'standalone' && e.incident_id !== filterIncident) return false
    }
    if (filterType !== 'all' && e.evidence_type !== filterType) return false
    return true
  })

  const isPending = createEvidence.isPending || uploadFile.isPending

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-4xl font-medium">Evidence Log</h1>
          <p className="text-muted-foreground mt-1">Centralize forensic evidence for incident investigations</p>
        </div>
        <Button onClick={openDialog}>
          <Plus className="w-4 h-4 mr-2" />
          Add Evidence
        </Button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-3">
        <Select value={filterIncident} onValueChange={setFilterIncident}>
          <SelectTrigger className="w-48">
            <SelectValue placeholder="Filter by incident" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Evidence</SelectItem>
            <SelectItem value="standalone">Standalone (no incident)</SelectItem>
            {incidents.map((i) => (
              <SelectItem key={i.id} value={i.id} className="truncate">{i.title}</SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select value={filterType} onValueChange={setFilterType}>
          <SelectTrigger className="w-44">
            <SelectValue placeholder="Filter by type" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All Types</SelectItem>
            {(Object.keys(EVIDENCE_TYPE_LABELS) as EvidenceType[]).map((t) => (
              <SelectItem key={t} value={t}>{EVIDENCE_TYPE_LABELS[t]}</SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {/* Evidence list */}
      {isLoading ? (
        <div className="flex items-center justify-center py-12">
          <Loader2 className="w-6 h-6 animate-spin text-muted-foreground" />
        </div>
      ) : filtered.length === 0 ? (
        <div className="text-center py-12 text-muted-foreground">
          <FileSearch className="w-12 h-12 mx-auto mb-3 opacity-30" />
          <p className="font-medium">No evidence entries</p>
          <p className="text-sm mt-1">Click &quot;Add Evidence&quot; to log your first forensic entry.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((entry) => (
            <EvidenceCard
              key={entry.id}
              entry={entry}
              incidentTitle={entry.incident_id ? incidentMap[entry.incident_id] : undefined}
              onDelete={handleDelete}
            />
          ))}
        </div>
      )}

      {/* Add evidence dialog */}
      <Dialog open={dialogOpen} onOpenChange={(open) => { if (!isPending) setDialogOpen(open) }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <FileSearch className="w-5 h-5 text-blue-500" />
              Log Evidence
            </DialogTitle>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <div className="space-y-2">
              <Label htmlFor="ev-type">Evidence Type *</Label>
              <Select
                value={form.evidence_type}
                onValueChange={(v) => updateField('evidence_type', v as EvidenceType)}
                disabled={isPending}
              >
                <SelectTrigger id="ev-type" className={cn(errors.evidence_type && 'border-red-500 ring-red-500')}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(Object.entries(EVIDENCE_TYPE_LABELS) as [EvidenceType, string][]).map(([k, v]) => (
                    <SelectItem key={k} value={k}>{v}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {errors.evidence_type && <p className="text-xs text-red-500">{errors.evidence_type}</p>}
            </div>

            <div className="space-y-2">
              <Label htmlFor="ev-incident">
                Link to Incident
                {requireLink && <span className="text-red-500 ml-1">*</span>}
              </Label>
              <Select
                value={form.incident_id}
                onValueChange={(v) => updateField('incident_id', v)}
                disabled={isPending}
              >
                <SelectTrigger id="ev-incident" className={cn(errors.incident_id && 'border-red-500 ring-red-500')}>
                  <SelectValue placeholder="None (standalone)" />
                </SelectTrigger>
                <SelectContent>
                  {!requireLink && <SelectItem value="none">None (standalone)</SelectItem>}
                  {incidents.map((i) => (
                    <SelectItem key={i.id} value={i.id} className="truncate">{i.title}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {errors.incident_id && <p className="text-xs text-red-500">{errors.incident_id}</p>}
            </div>

            {form.evidence_type === 'file_upload' ? (
              <div className="space-y-2">
                <Label htmlFor="ev-file">File *</Label>
                <div className="flex items-center gap-2">
                  <label htmlFor="ev-file" className={cn(
                    'flex items-center gap-2 px-3 py-2 border rounded-md cursor-pointer text-sm transition-colors',
                    'hover:bg-accent border-dashed',
                    errors.content && 'border-red-500',
                  )}>
                    <Upload className="w-4 h-4" />
                    {selectedFile ? selectedFile.name : 'Choose file (max 25MB)'}
                    <input
                      id="ev-file"
                      type="file"
                      className="sr-only"
                      accept=".png,.jpg,.jpeg,.gif,.webp,.pdf,.txt,.csv,.log"
                      onChange={handleFileSelect}
                      disabled={isPending}
                    />
                  </label>
                </div>
                {errors.content && <p className="text-xs text-red-500">{errors.content}</p>}
              </div>
            ) : (
              <div className="space-y-2">
                <Label htmlFor="ev-content">
                  {form.evidence_type === 'terminal_output' ? 'Terminal Output *' :
                   form.evidence_type === 'ip_address' ? 'IP Addresses / Network Info *' :
                   form.evidence_type === 'file_hash' ? 'File Hashes *' : 'Content *'}
                </Label>
                <Textarea
                  id="ev-content"
                  value={form.content}
                  onChange={(e) => updateField('content', e.target.value)}
                  placeholder={
                    form.evidence_type === 'terminal_output' ? 'Paste terminal output here...' :
                    form.evidence_type === 'ip_address' ? '192.168.1.1\n10.0.0.1\n...' :
                    form.evidence_type === 'file_hash' ? 'sha256: abc123...\nmd5: ...' : 'Enter content...'
                  }
                  rows={5}
                  maxLength={10000}
                  disabled={isPending}
                  className={cn('font-mono text-xs resize-none', errors.content && 'border-red-500 focus-visible:ring-red-500')}
                />
                <div className="flex items-center justify-between">
                  {errors.content
                    ? <p className="text-xs text-red-500">{errors.content}</p>
                    : <span />}
                  {warnThreshold > 0 && (
                    <span className={cn(
                      'text-xs tabular-nums',
                      form.content.length >= warnThreshold
                        ? 'text-red-600 font-medium'
                        : form.content.length >= warnThreshold * 0.8
                          ? 'text-orange-500'
                          : 'text-muted-foreground',
                    )}>
                      {form.content.length.toLocaleString()} / {warnThreshold.toLocaleString()}
                    </span>
                  )}
                </div>
              </div>
            )}

            <div className="space-y-2">
              <Label htmlFor="ev-notes">Notes</Label>
              <Input
                id="ev-notes"
                value={form.notes}
                onChange={(e) => updateField('notes', e.target.value)}
                placeholder="Brief description of this evidence..."
                maxLength={2000}
                disabled={isPending}
              />
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)} disabled={isPending}>
              Cancel
            </Button>
            <Button onClick={handleCreate} disabled={isPending}>
              {isPending ? (
                <><Loader2 className="w-4 h-4 animate-spin mr-2" />
                  {uploadFile.isPending ? 'Uploading...' : 'Saving...'}
                </>
              ) : 'Add Evidence'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
