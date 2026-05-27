import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import type {
  WatcherIncident,
  WatcherPlaybook,
  WatcherEvidence,
  WatcherSettings,
  WatcherNistScore,
  WatcherAnalytics,
  WatcherApiKeysMasked,
  TestConnectionResult,
  CreateIncidentRequest,
  UpdateIncidentRequest,
  CreatePlaybookRequest,
  CreateEvidenceRequest,
  CreateNistScoreRequest,
  IncidentStatus,
  StepCompletions,
  AiTriageResult,
  AiPlaybookResult,
  AiDebriefResult,
  AttackType,
} from '../types'

const INCIDENTS_KEY = ['watcher-incidents']
const PLAYBOOKS_KEY = ['watcher-playbooks']
const EVIDENCE_KEY = ['watcher-evidence']
const SETTINGS_KEY = ['watcher-security-settings']
const NIST_SCORES_KEY = ['watcher-nist-scores']
const ANALYTICS_KEY = ['watcher-analytics']

// ─── Incidents ────────────────────────────────────────────────────────────────

export function useWatcherIncidents(filters?: { status?: IncidentStatus; attack_type?: string }) {
  const params = new URLSearchParams()
  if (filters?.status) params.set('status', filters.status)
  if (filters?.attack_type) params.set('attack_type', filters.attack_type)
  const qs = params.toString()

  return useQuery({
    queryKey: [...INCIDENTS_KEY, filters],
    queryFn: async (): Promise<WatcherIncident[]> => {
      const res = await fetch(`/api/modules/watcher-security/incidents${qs ? '?' + qs : ''}`)
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to fetch incidents')
      }
      const data = await res.json()
      return data.incidents || []
    },
  })
}

export function useCreateWatcherIncident() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (body: CreateIncidentRequest): Promise<WatcherIncident> => {
      const res = await fetch('/api/modules/watcher-security/incidents', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        const details = err.details?.map((d: { message: string }) => d.message).join(', ')
        throw new Error(details || err.error || 'Failed to create incident')
      }
      const data = await res.json()
      return data.incident
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: INCIDENTS_KEY })
    },
  })
}

export function useUpdateWatcherIncident() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async ({ id, ...body }: UpdateIncidentRequest & { id: string }): Promise<WatcherIncident> => {
      const res = await fetch(`/api/modules/watcher-security/incidents/${id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        const details = err.details?.map((d: { message: string }) => d.message).join(', ')
        throw new Error(details || err.error || 'Failed to update incident')
      }
      const data = await res.json()
      return data.incident
    },
    onMutate: async ({ id, ...updates }) => {
      await queryClient.cancelQueries({ queryKey: INCIDENTS_KEY })
      const previousAll = queryClient.getQueriesData<WatcherIncident[]>({ queryKey: INCIDENTS_KEY })

      queryClient.setQueriesData<WatcherIncident[]>({ queryKey: INCIDENTS_KEY }, (old = []) =>
        old.map((inc) => (inc.id === id ? { ...inc, ...updates } : inc))
      )

      return { previousAll }
    },
    onError: (_err, _vars, context) => {
      if (context?.previousAll) {
        for (const [key, value] of context.previousAll) {
          queryClient.setQueryData(key, value)
        }
      }
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: INCIDENTS_KEY })
    },
  })
}

export function useDeleteWatcherIncident() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (id: string): Promise<void> => {
      const res = await fetch(`/api/modules/watcher-security/incidents/${id}`, { method: 'DELETE' })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to delete incident')
      }
    },
    onMutate: async (deletedId) => {
      await queryClient.cancelQueries({ queryKey: INCIDENTS_KEY })
      const previousAll = queryClient.getQueriesData<WatcherIncident[]>({ queryKey: INCIDENTS_KEY })

      queryClient.setQueriesData<WatcherIncident[]>({ queryKey: INCIDENTS_KEY }, (old = []) =>
        old.filter((inc) => inc.id !== deletedId)
      )

      return { previousAll }
    },
    onError: (_err, _id, context) => {
      if (context?.previousAll) {
        for (const [key, value] of context.previousAll) {
          queryClient.setQueryData(key, value)
        }
      }
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: INCIDENTS_KEY })
    },
  })
}

// ─── Playbooks ────────────────────────────────────────────────────────────────

export function useWatcherPlaybooks() {
  return useQuery({
    queryKey: PLAYBOOKS_KEY,
    queryFn: async (): Promise<WatcherPlaybook[]> => {
      const res = await fetch('/api/modules/watcher-security/playbooks')
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to fetch playbooks')
      }
      const data = await res.json()
      return data.playbooks || []
    },
  })
}

export function useCreateWatcherPlaybook() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (body: CreatePlaybookRequest): Promise<WatcherPlaybook> => {
      const res = await fetch('/api/modules/watcher-security/playbooks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        const details = err.details?.map((d: { message: string }) => d.message).join(', ')
        throw new Error(details || err.error || 'Failed to create playbook')
      }
      const data = await res.json()
      return data.playbook
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: PLAYBOOKS_KEY })
    },
  })
}

export function useDeleteWatcherPlaybook() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (id: string): Promise<void> => {
      const res = await fetch(`/api/modules/watcher-security/playbooks/${id}`, { method: 'DELETE' })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to delete playbook')
      }
    },
    onMutate: async (deletedId) => {
      await queryClient.cancelQueries({ queryKey: PLAYBOOKS_KEY })
      const previous = queryClient.getQueryData<WatcherPlaybook[]>(PLAYBOOKS_KEY)
      queryClient.setQueryData<WatcherPlaybook[]>(PLAYBOOKS_KEY, (old = []) =>
        old.filter((p) => p.id !== deletedId)
      )
      return { previous }
    },
    onError: (_err, _id, context) => {
      if (context?.previous) queryClient.setQueryData(PLAYBOOKS_KEY, context.previous)
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: PLAYBOOKS_KEY })
    },
  })
}

// ─── Evidence ─────────────────────────────────────────────────────────────────

export function useWatcherEvidence(filters?: { incident_id?: string }) {
  const params = new URLSearchParams()
  if (filters?.incident_id) params.set('incident_id', filters.incident_id)
  const qs = params.toString()

  return useQuery({
    queryKey: [...EVIDENCE_KEY, filters],
    queryFn: async (): Promise<WatcherEvidence[]> => {
      const res = await fetch(`/api/modules/watcher-security/evidence${qs ? '?' + qs : ''}`)
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to fetch evidence')
      }
      const data = await res.json()
      return data.evidence || []
    },
  })
}

export function useCreateWatcherEvidence() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (body: CreateEvidenceRequest): Promise<WatcherEvidence> => {
      const res = await fetch('/api/modules/watcher-security/evidence', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        const details = err.details?.map((d: { message: string }) => d.message).join(', ')
        throw new Error(details || err.error || 'Failed to create evidence entry')
      }
      const data = await res.json()
      return data.evidence
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: EVIDENCE_KEY })
    },
  })
}

export function useDeleteWatcherEvidence() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (id: string): Promise<void> => {
      const res = await fetch(`/api/modules/watcher-security/evidence/${id}`, { method: 'DELETE' })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to delete evidence entry')
      }
    },
    onMutate: async (deletedId) => {
      await queryClient.cancelQueries({ queryKey: EVIDENCE_KEY })
      const previousAll = queryClient.getQueriesData<WatcherEvidence[]>({ queryKey: EVIDENCE_KEY })
      queryClient.setQueriesData<WatcherEvidence[]>({ queryKey: EVIDENCE_KEY }, (old = []) =>
        old.filter((e) => e.id !== deletedId)
      )
      return { previousAll }
    },
    onError: (_err, _id, context) => {
      if (context?.previousAll) {
        for (const [key, value] of context.previousAll) {
          queryClient.setQueryData(key, value)
        }
      }
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: EVIDENCE_KEY })
    },
  })
}

export function useUploadWatcherFile() {
  return useMutation({
    mutationFn: async (file: File): Promise<{ path: string; name: string }> => {
      const formData = new FormData()
      formData.append('file', file)
      formData.append('bucket', 'watcher-security')
      const res = await fetch('/api/storage/upload', { method: 'POST', body: formData })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Upload failed')
      }
      return res.json()
    },
  })
}

// ─── Settings ─────────────────────────────────────────────────────────────────

export function useWatcherSettings() {
  return useQuery({
    queryKey: SETTINGS_KEY,
    queryFn: async (): Promise<Partial<WatcherSettings>> => {
      const res = await fetch('/api/modules/watcher-security/settings')
      if (!res.ok) return {}
      return res.json()
    },
  })
}

export function useUpdateWatcherSettings() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (settings: Partial<WatcherSettings>): Promise<void> => {
      const res = await fetch('/api/modules/watcher-security/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(settings),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to save settings')
      }
    },
    onMutate: async (newSettings) => {
      await queryClient.cancelQueries({ queryKey: SETTINGS_KEY })
      const previous = queryClient.getQueryData<Partial<WatcherSettings>>(SETTINGS_KEY)
      queryClient.setQueryData<Partial<WatcherSettings>>(SETTINGS_KEY, (old = {}) => ({ ...old, ...newSettings }))
      return { previous }
    },
    onError: (_err, _vars, context) => {
      if (context?.previous) queryClient.setQueryData(SETTINGS_KEY, context.previous)
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: SETTINGS_KEY })
    },
  })
}

// ─── API Keys ─────────────────────────────────────────────────────────────────

const API_KEYS_KEY = ['watcher-api-keys']

export function useWatcherApiKeys() {
  return useQuery({
    queryKey: API_KEYS_KEY,
    queryFn: async (): Promise<WatcherApiKeysMasked> => {
      const res = await fetch('/api/modules/watcher-security/settings/api-keys')
      if (!res.ok) return { openai_api_key_set: false, openai_api_key_masked: null, gemini_api_key_set: false, gemini_api_key_masked: null }
      return res.json()
    },
  })
}

export function useUpdateWatcherApiKeys() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (body: { openai_api_key?: string; clear_openai_key?: boolean; gemini_api_key?: string; clear_gemini_key?: boolean }): Promise<void> => {
      const res = await fetch('/api/modules/watcher-security/settings/api-keys', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to save API key')
      }
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: API_KEYS_KEY })
    },
  })
}

export function useTestWatcherConnection() {
  return useMutation({
    mutationFn: async (): Promise<TestConnectionResult> => {
      const res = await fetch('/api/modules/watcher-security/ai/test-connection', { method: 'POST' })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Connection test failed')
      }
      return res.json()
    },
  })
}

// ─── Step Completions ─────────────────────────────────────────────────────────

export function useUpdateWatcherSteps() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async ({ id, step_completions }: { id: string; step_completions: StepCompletions }): Promise<WatcherIncident> => {
      const res = await fetch(`/api/modules/watcher-security/incidents/${id}/steps`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ step_completions }),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to update steps')
      }
      const data = await res.json()
      return data.incident
    },
    onMutate: async ({ id, step_completions }) => {
      await queryClient.cancelQueries({ queryKey: INCIDENTS_KEY })
      const previousAll = queryClient.getQueriesData<WatcherIncident[]>({ queryKey: INCIDENTS_KEY })
      queryClient.setQueriesData<WatcherIncident[]>({ queryKey: INCIDENTS_KEY }, (old = []) =>
        old.map((inc) => (inc.id === id ? { ...inc, step_completions } : inc))
      )
      return { previousAll }
    },
    onError: (_err, _vars, context) => {
      if (context?.previousAll) {
        for (const [key, value] of context.previousAll) queryClient.setQueryData(key, value)
      }
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: INCIDENTS_KEY })
    },
  })
}

// ─── NIST Scores ──────────────────────────────────────────────────────────────

export function useWatcherNistScores() {
  return useQuery({
    queryKey: NIST_SCORES_KEY,
    queryFn: async (): Promise<WatcherNistScore[]> => {
      const res = await fetch('/api/modules/watcher-security/nist-scores')
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to fetch NIST scores')
      }
      const data = await res.json()
      return data.scores || []
    },
  })
}

export function useCreateWatcherNistScore() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (body: CreateNistScoreRequest): Promise<WatcherNistScore> => {
      const res = await fetch('/api/modules/watcher-security/nist-scores', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to save NIST score')
      }
      const data = await res.json()
      return data.score
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: NIST_SCORES_KEY })
    },
  })
}

// ─── Analytics ────────────────────────────────────────────────────────────────

export function useWatcherAnalytics(months?: 3 | 6 | 12) {
  return useQuery({
    queryKey: [...ANALYTICS_KEY, months ?? 6],
    queryFn: async (): Promise<WatcherAnalytics> => {
      const qs = months ? `?months=${months}` : ''
      const res = await fetch(`/api/modules/watcher-security/analytics${qs}`)
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'Failed to fetch analytics')
      }
      return res.json()
    },
    staleTime: 60_000,
  })
}

// ─── AI ───────────────────────────────────────────────────────────────────────

export function useWatcherAiTriage() {
  return useMutation({
    mutationFn: async (raw_input: string): Promise<AiTriageResult> => {
      const res = await fetch('/api/modules/watcher-security/ai/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw_input }),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'AI triage failed')
      }
      const data = await res.json()
      return data.result
    },
  })
}

export function useWatcherAiPlaybook() {
  return useMutation({
    mutationFn: async ({ description, attack_type }: { description: string; attack_type: AttackType }): Promise<AiPlaybookResult> => {
      const res = await fetch('/api/modules/watcher-security/ai/playbook', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ description, attack_type }),
      })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'AI playbook generation failed')
      }
      const data = await res.json()
      return data.result
    },
  })
}

export function useWatcherAiDebrief() {
  const queryClient = useQueryClient()

  return useMutation({
    mutationFn: async (id: string): Promise<{ debrief: AiDebriefResult; incident: WatcherIncident }> => {
      const res = await fetch(`/api/modules/watcher-security/ai/debrief/${id}`, { method: 'POST' })
      if (!res.ok) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || 'AI debrief generation failed')
      }
      return res.json()
    },
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: INCIDENTS_KEY })
    },
  })
}
