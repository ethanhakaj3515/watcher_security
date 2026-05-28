export type AttackType =
  | 'phishing'
  | 'bec'
  | 'malware'
  | 'ransomware'
  | 'resource_exhaustion'
  | 'dos'
  | 'ddos'
  | 'mitm'
  | 'brute_force'
  | 'rogue_ap'
  | 'sql_injection'
  | 'api_breach'
  | 'insider_threat'

export type SeverityLevel = 'low' | 'medium' | 'high' | 'critical'

export type IncidentStatus = 'open' | 'contained' | 'eradicated' | 'recovered' | 'closed'

export type EvidenceType = 'terminal_output' | 'ip_address' | 'file_hash' | 'file_upload' | 'other'

export type StatusHistoryEntry = { status: IncidentStatus; at: string }
export type StepCompletions = Record<string, boolean>

export interface WatcherIncident {
  id: string
  user_id: string
  title: string
  attack_type: AttackType
  systems_hit: string[]
  data_sensitivity: number
  attack_type_weight: number
  severity_score: number
  severity_level: SeverityLevel
  status: IncidentStatus
  recommended_playbook_id: string | null
  notes: string | null
  debrief_text: string | null
  step_completions: StepCompletions
  status_history: StatusHistoryEntry[]
  created_at: string
  updated_at: string
}

export interface WatcherPlaybook {
  id: string
  user_id: string
  name: string
  attack_type: AttackType
  detection_steps: string[]
  containment_steps: string[]
  eradication_steps: string[]
  recovery_steps: string[]
  created_at: string
  updated_at: string
}

export interface WatcherEvidence {
  id: string
  user_id: string
  incident_id: string | null
  evidence_type: EvidenceType
  content: string | null
  file_name: string | null
  file_bucket: string | null
  notes: string | null
  created_at: string
  updated_at: string
}

export interface WatcherSettings {
  onboardingCompleted: boolean
  organizationName: string
  nistTier: 1 | 2 | 3 | 4
  primaryContactName: string
  primaryContactEmail: string
  aiModel?: string
  defaultPlaybookAttackType?: AttackType
  autoLinkPlaybook?: boolean
  playbookAiPanelOpen?: boolean
  defaultEvidenceType?: EvidenceType
  requireIncidentLink?: boolean
  contentWarningThreshold?: number
  slaTargets?: { critical?: number; high?: number; medium?: number; low?: number }
  knownSystems?: string[]
  autoTriage?: boolean
  analyticsRollingMonths?: 3 | 6 | 12
  nistReminderFrequency?: 'never' | 'monthly' | 'quarterly'
  mttrTargets?: { critical?: number; high?: number; medium?: number; low?: number }
  analyticsHiddenSections?: string[]
}

export interface WatcherApiKeysMasked {
  openai_api_key_set: boolean
  openai_api_key_masked: string | null
  gemini_api_key_set: boolean
  gemini_api_key_masked: string | null
}

export interface TestConnectionResult {
  success: boolean
  message: string
  model_count?: number
}

export interface CreateIncidentRequest {
  title: string
  attack_type: AttackType
  systems_hit: string[]
  data_sensitivity: number
  notes?: string
}

export interface UpdateIncidentRequest {
  status?: IncidentStatus
  notes?: string
  title?: string
}

export interface CreatePlaybookRequest {
  name: string
  attack_type: AttackType
  detection_steps: string[]
  containment_steps: string[]
  eradication_steps: string[]
  recovery_steps: string[]
}

export interface CreateEvidenceRequest {
  incident_id?: string
  evidence_type: EvidenceType
  content?: string
  file_name?: string
  file_bucket?: string
  notes?: string
}

export interface ApiErrorResponse {
  error: string
  details?: unknown
}

export interface WatcherNistScore {
  id: string
  user_id: string
  identify_score: number | null
  protect_score: number | null
  detect_score: number | null
  respond_score: number | null
  recover_score: number | null
  notes: string | null
  created_at: string
}

export interface CreateNistScoreRequest {
  identify_score?: number
  protect_score?: number
  detect_score?: number
  respond_score?: number
  recover_score?: number
  notes?: string
}

export interface WatcherAnalytics {
  total_incidents: number
  open_incidents: number
  critical_incidents: number
  attack_type_counts: Record<string, number>
  severity_counts: Record<string, number>
  status_counts: Record<string, number>
  monthly_counts: { month: string; count: number }[]
  mean_time_to_contain_hours: number | null
}

export interface AiTriageResult {
  title: string
  attack_type: AttackType
  systems_hit: string[]
  data_sensitivity: number
  notes: string
}

export interface AiPlaybookResult {
  name: string
  detection_steps: string[]
  containment_steps: string[]
  eradication_steps: string[]
  recovery_steps: string[]
}

export interface AiDebriefRecommendation {
  priority: 'critical' | 'high' | 'medium'
  action: string
  rationale: string
}

export interface AiDebriefResult {
  executive_summary: string
  attack_analysis: string
  impact_assessment: string
  response_effectiveness: string
  lessons_learned: string[]
  recommendations: (AiDebriefRecommendation | string)[]
  residual_risk: 'low' | 'medium' | 'high' | 'critical'
  // legacy fields — kept for backward compat with old stored debriefs
  root_cause?: string
  timeline_summary?: string
}
