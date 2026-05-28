import { z } from 'zod'
import '@/lib/openapi/registry'

const uuidSchema = z.string().uuid('Invalid ID format')

const ATTACK_TYPES = [
  'phishing', 'bec', 'malware', 'ransomware', 'resource_exhaustion',
  'dos', 'ddos', 'mitm', 'brute_force', 'rogue_ap',
  'sql_injection', 'api_breach', 'insider_threat',
] as const

const INCIDENT_STATUSES = ['open', 'contained', 'eradicated', 'recovered', 'closed'] as const
const SEVERITY_LEVELS = ['low', 'medium', 'high', 'critical'] as const
const EVIDENCE_TYPES = ['terminal_output', 'ip_address', 'file_hash', 'file_upload', 'other'] as const

// ─── Incident Schemas ────────────────────────────────────────────────────────

export const createIncidentSchema = z.object({
  title: z.string().min(1, 'Title is required').max(200, 'Title must be 200 characters or fewer'),
  attack_type: z.enum(ATTACK_TYPES, { errorMap: () => ({ message: 'Invalid attack type' }) }),
  systems_hit: z.array(
    z.string().min(1, 'System name cannot be empty').max(100, 'System name must be 100 characters or fewer')
  ).min(1, 'At least one system must be specified').max(50, 'Cannot exceed 50 systems'),
  data_sensitivity: z.number().int().min(1, 'Data sensitivity must be between 1 and 5').max(5, 'Data sensitivity must be between 1 and 5'),
  notes: z.string().max(5000, 'Notes must be 5000 characters or fewer').optional(),
}).openapi('WatcherCreateIncidentBody')

export const updateIncidentSchema = z.object({
  status: z.enum(INCIDENT_STATUSES, { errorMap: () => ({ message: 'Invalid status value' }) }).optional(),
  notes: z.string().max(5000, 'Notes must be 5000 characters or fewer').optional(),
  title: z.string().min(1, 'Title is required').max(200, 'Title must be 200 characters or fewer').optional(),
}).openapi('WatcherUpdateIncidentBody')

export const listIncidentsQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).optional(),
  offset: z.coerce.number().int().min(0).optional(),
  status: z.enum(INCIDENT_STATUSES).optional(),
  attack_type: z.enum(ATTACK_TYPES).optional(),
  severity_level: z.enum(SEVERITY_LEVELS).optional(),
})

export const WatcherIncidentSchema = z.object({
  id: z.string().uuid(),
  user_id: z.string(),
  title: z.string(),
  attack_type: z.enum(ATTACK_TYPES),
  systems_hit: z.array(z.string()),
  data_sensitivity: z.number().int(),
  attack_type_weight: z.number().int(),
  severity_score: z.number().int(),
  severity_level: z.enum(SEVERITY_LEVELS),
  status: z.enum(INCIDENT_STATUSES),
  recommended_playbook_id: z.string().uuid().nullable(),
  notes: z.string().nullable(),
  debrief_text: z.string().nullable(),
  step_completions: z.record(z.string(), z.boolean()),
  status_history: z.array(z.object({ status: z.enum(INCIDENT_STATUSES), at: z.string() })),
  created_at: z.string(),
  updated_at: z.string(),
}).openapi('WatcherIncident')

export const IncidentListResponseSchema = z.object({
  incidents: z.array(WatcherIncidentSchema),
  count: z.number().int().nonnegative(),
}).openapi('WatcherIncidentListResponse')

export const IncidentSingleResponseSchema = z.object({
  incident: WatcherIncidentSchema,
}).openapi('WatcherIncidentSingleResponse')

export const IncidentDeleteResponseSchema = z.object({
  success: z.literal(true),
}).openapi('WatcherIncidentDeleteResponse')

// ─── Playbook Schemas ─────────────────────────────────────────────────────────

export const createPlaybookSchema = z.object({
  name: z.string().min(1, 'Playbook name is required').max(200, 'Name must be 200 characters or fewer'),
  attack_type: z.enum(ATTACK_TYPES, { errorMap: () => ({ message: 'Invalid attack type' }) }),
  detection_steps: z.array(z.string().min(1, 'Step cannot be empty').max(1000, 'Step must be 1000 characters or fewer')).min(1, 'At least one detection step is required'),
  containment_steps: z.array(z.string().min(1, 'Step cannot be empty').max(1000, 'Step must be 1000 characters or fewer')).min(1, 'At least one containment step is required'),
  eradication_steps: z.array(z.string().min(1, 'Step cannot be empty').max(1000, 'Step must be 1000 characters or fewer')).min(1, 'At least one eradication step is required'),
  recovery_steps: z.array(z.string().min(1, 'Step cannot be empty').max(1000, 'Step must be 1000 characters or fewer')).min(1, 'At least one recovery step is required'),
}).openapi('WatcherCreatePlaybookBody')

export const updatePlaybookSchema = z.object({
  name: z.string().min(1, 'Playbook name is required').max(200, 'Name must be 200 characters or fewer').optional(),
  detection_steps: z.array(z.string().min(1).max(1000)).optional(),
  containment_steps: z.array(z.string().min(1).max(1000)).optional(),
  eradication_steps: z.array(z.string().min(1).max(1000)).optional(),
  recovery_steps: z.array(z.string().min(1).max(1000)).optional(),
}).openapi('WatcherUpdatePlaybookBody')

export const WatcherPlaybookSchema = z.object({
  id: z.string().uuid(),
  user_id: z.string(),
  name: z.string(),
  attack_type: z.enum(ATTACK_TYPES),
  detection_steps: z.array(z.string()),
  containment_steps: z.array(z.string()),
  eradication_steps: z.array(z.string()),
  recovery_steps: z.array(z.string()),
  created_at: z.string(),
  updated_at: z.string(),
}).openapi('WatcherPlaybook')

export const PlaybookListResponseSchema = z.object({
  playbooks: z.array(WatcherPlaybookSchema),
  count: z.number().int().nonnegative(),
}).openapi('WatcherPlaybookListResponse')

export const PlaybookSingleResponseSchema = z.object({
  playbook: WatcherPlaybookSchema,
}).openapi('WatcherPlaybookSingleResponse')

export const PlaybookDeleteResponseSchema = z.object({
  success: z.literal(true),
}).openapi('WatcherPlaybookDeleteResponse')

// ─── Evidence Schemas ─────────────────────────────────────────────────────────

export const createEvidenceSchema = z.object({
  incident_id: uuidSchema.optional(),
  evidence_type: z.enum(EVIDENCE_TYPES, { errorMap: () => ({ message: 'Invalid evidence type' }) }),
  content: z.string().max(10000, 'Content must be 10000 characters or fewer').optional(),
  file_name: z.string().max(255, 'File name must be 255 characters or fewer').optional(),
  file_bucket: z.string().max(64, 'Bucket name must be 64 characters or fewer').optional(),
  notes: z.string().max(2000, 'Notes must be 2000 characters or fewer').optional(),
}).openapi('WatcherCreateEvidenceBody')

export const listEvidenceQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).optional(),
  offset: z.coerce.number().int().min(0).optional(),
  incident_id: z.string().uuid().optional(),
  evidence_type: z.enum(EVIDENCE_TYPES).optional(),
})

export const deleteEvidenceQuerySchema = z.object({
  id: uuidSchema,
})

export const WatcherEvidenceSchema = z.object({
  id: z.string().uuid(),
  user_id: z.string(),
  incident_id: z.string().uuid().nullable(),
  evidence_type: z.enum(EVIDENCE_TYPES),
  content: z.string().nullable(),
  file_name: z.string().nullable(),
  file_bucket: z.string().nullable(),
  notes: z.string().nullable(),
  created_at: z.string(),
  updated_at: z.string(),
}).openapi('WatcherEvidence')

export const EvidenceListResponseSchema = z.object({
  evidence: z.array(WatcherEvidenceSchema),
  count: z.number().int().nonnegative(),
}).openapi('WatcherEvidenceListResponse')

export const EvidenceSingleResponseSchema = z.object({
  evidence: WatcherEvidenceSchema,
}).openapi('WatcherEvidenceSingleResponse')

export const EvidenceDeleteResponseSchema = z.object({
  success: z.literal(true),
}).openapi('WatcherEvidenceDeleteResponse')

// ─── Settings Schema ──────────────────────────────────────────────────────────

export const WatcherSettingsSchema = z.object({
  onboardingCompleted: z.boolean().optional(),
  organizationName: z.string().min(1, 'Organization name is required').max(200, 'Organization name must be 200 characters or fewer').optional(),
  nistTier: z.union([z.literal(1), z.literal(2), z.literal(3), z.literal(4)], { errorMap: () => ({ message: 'NIST Tier must be 1, 2, 3, or 4' }) }).optional(),
  primaryContactName: z.string().max(200, 'Contact name must be 200 characters or fewer').optional(),
  primaryContactEmail: z.string().email('Must be a valid email address').max(254, 'Email must be 254 characters or fewer').optional(),
  aiModel: z.string().min(1, 'Model name cannot be empty').max(100, 'Model name must be 100 characters or fewer').optional(),
  // Playbook Library settings
  defaultPlaybookAttackType: z.enum(ATTACK_TYPES, { errorMap: () => ({ message: 'Invalid attack type' }) }).optional(),
  autoLinkPlaybook: z.boolean().optional(),
  playbookAiPanelOpen: z.boolean().optional(),
  // Evidence Log settings
  defaultEvidenceType: z.enum(EVIDENCE_TYPES, { errorMap: () => ({ message: 'Invalid evidence type' }) }).optional(),
  requireIncidentLink: z.boolean().optional(),
  contentWarningThreshold: z.number().int().min(0, 'Must be 0 or greater').max(10000, 'Must be 10000 or fewer').optional(),
  // Triage settings
  slaTargets: z.object({
    critical: z.number().int().min(1, 'Must be at least 1 hour').max(720, 'Must be 720 hours or fewer').optional(),
    high: z.number().int().min(1, 'Must be at least 1 hour').max(720, 'Must be 720 hours or fewer').optional(),
    medium: z.number().int().min(1, 'Must be at least 1 hour').max(720, 'Must be 720 hours or fewer').optional(),
    low: z.number().int().min(1, 'Must be at least 1 hour').max(720, 'Must be 720 hours or fewer').optional(),
  }).optional(),
  knownSystems: z.array(
    z.string().min(1, 'System name cannot be empty').max(100, 'System name must be 100 characters or fewer')
  ).max(100, 'Cannot exceed 100 known systems').optional(),
  autoTriage: z.boolean().optional(),
  // Analytics settings
  analyticsRollingMonths: z.union([z.literal(3), z.literal(6), z.literal(12)]).optional(),
  nistReminderFrequency: z.enum(['never', 'monthly', 'quarterly'], { errorMap: () => ({ message: 'Reminder frequency must be never, monthly, or quarterly' }) }).optional(),
  mttrTargets: z.object({
    critical: z.number().int().min(1, 'Must be at least 1 hour').max(8760, 'Must be 8760 hours or fewer').optional(),
    high: z.number().int().min(1, 'Must be at least 1 hour').max(8760, 'Must be 8760 hours or fewer').optional(),
    medium: z.number().int().min(1, 'Must be at least 1 hour').max(8760, 'Must be 8760 hours or fewer').optional(),
    low: z.number().int().min(1, 'Must be at least 1 hour').max(8760, 'Must be 8760 hours or fewer').optional(),
  }).optional(),
  analyticsHiddenSections: z.array(z.string().min(1).max(50)).max(10).optional(),
}).strict().openapi('WatcherSettings')

// ─── API Keys Schemas ─────────────────────────────────────────────────────────

export const WatcherApiKeysUpdateSchema = z.object({
  openai_api_key: z.string().max(200, 'API key must be 200 characters or fewer').optional(),
  clear_openai_key: z.boolean().optional(),
  gemini_api_key: z.string().max(200, 'API key must be 200 characters or fewer').optional(),
  clear_gemini_key: z.boolean().optional(),
}).openapi('WatcherApiKeysUpdate')

export const WatcherApiKeysMaskedSchema = z.object({
  openai_api_key_set: z.boolean(),
  openai_api_key_masked: z.string().nullable(),
  gemini_api_key_set: z.boolean(),
  gemini_api_key_masked: z.string().nullable(),
}).openapi('WatcherApiKeysMasked')

export const TestConnectionResponseSchema = z.object({
  success: z.boolean(),
  message: z.string(),
  model_count: z.number().int().optional(),
}).openapi('WatcherTestConnectionResponse')

export const SettingsSavedSchema = z.object({
  success: z.literal(true),
}).openapi('WatcherSettingsSaved')

// ─── Step Completions Schema ──────────────────────────────────────────────────

export const updateStepCompletionsSchema = z.object({
  step_completions: z.record(z.string(), z.boolean()),
}).openapi('WatcherUpdateStepCompletions')

// ─── NIST Scores Schema ───────────────────────────────────────────────────────

const scoreField = z.number().int().min(1, 'Score must be between 1 and 5').max(5, 'Score must be between 1 and 5')

export const createNistScoreSchema = z.object({
  identify_score: scoreField.optional(),
  protect_score: scoreField.optional(),
  detect_score: scoreField.optional(),
  respond_score: scoreField.optional(),
  recover_score: scoreField.optional(),
  notes: z.string().max(2000, 'Notes must be 2000 characters or fewer').optional(),
}).openapi('WatcherCreateNistScore')

export const WatcherNistScoreSchema = z.object({
  id: z.string().uuid(),
  user_id: z.string(),
  identify_score: z.number().int().nullable(),
  protect_score: z.number().int().nullable(),
  detect_score: z.number().int().nullable(),
  respond_score: z.number().int().nullable(),
  recover_score: z.number().int().nullable(),
  notes: z.string().nullable(),
  created_at: z.string(),
}).openapi('WatcherNistScore')

export const NistScoreListResponseSchema = z.object({
  scores: z.array(WatcherNistScoreSchema),
}).openapi('WatcherNistScoreListResponse')

// ─── AI Schemas ───────────────────────────────────────────────────────────────

export const aiTriageRequestSchema = z.object({
  raw_input: z.string().min(10, 'Input must be at least 10 characters').max(8000, 'Input must be 8000 characters or fewer'),
}).openapi('WatcherAiTriageRequest')

export const aiPlaybookRequestSchema = z.object({
  description: z.string().min(10, 'Description must be at least 10 characters').max(2000, 'Description must be 2000 characters or fewer'),
  attack_type: z.enum(ATTACK_TYPES, { errorMap: () => ({ message: 'Invalid attack type' }) }),
}).openapi('WatcherAiPlaybookRequest')

// ─── Analytics Schema ─────────────────────────────────────────────────────────

export const WatcherAnalyticsSchema = z.object({
  total_incidents: z.number().int(),
  open_incidents: z.number().int(),
  critical_incidents: z.number().int(),
  attack_type_counts: z.record(z.string(), z.number()),
  severity_counts: z.record(z.string(), z.number()),
  status_counts: z.record(z.string(), z.number()),
  monthly_counts: z.array(z.object({ month: z.string(), count: z.number() })),
  mean_time_to_contain_hours: z.number().nullable(),
}).openapi('WatcherAnalytics')
