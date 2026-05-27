import { pgTable, index, pgPolicy, uuid, text, integer, timestamp, jsonb } from 'drizzle-orm/pg-core'
import { sql } from 'drizzle-orm'

export const watcherIncidents = pgTable('watcher_incidents', {
  id: uuid().defaultRandom().primaryKey().notNull(),
  userId: text('user_id').notNull(),
  title: text('title').notNull(),
  attackType: text('attack_type').notNull(),
  systemsHit: text('systems_hit').array().notNull().default(sql`'{}'`),
  dataSensitivity: integer('data_sensitivity').notNull(),
  attackTypeWeight: integer('attack_type_weight').notNull(),
  severityScore: integer('severity_score').notNull(),
  severityLevel: text('severity_level').notNull(),
  status: text('status').notNull().default('open'),
  recommendedPlaybookId: uuid('recommended_playbook_id'),
  notes: text('notes'),
  debriefText: text('debrief_text'),
  stepCompletions: jsonb('step_completions').notNull().default(sql`'{}'::jsonb`),
  statusHistory: jsonb('status_history').notNull().default(sql`'[]'::jsonb`),
  createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' }).notNull().defaultNow(),
}, (table) => [
  index('idx_watcher_incidents_user_created').using('btree', table.userId.asc(), table.createdAt.desc()),
  index('idx_watcher_incidents_user_status').using('btree', table.userId.asc(), table.status.asc()),
  index('idx_watcher_incidents_user_attack').using('btree', table.userId.asc(), table.attackType.asc()),
  index('idx_watcher_incidents_user_severity').using('btree', table.userId.asc(), table.severityLevel.asc()),
  pgPolicy('watcher_incidents_rls_select', { as: 'permissive', for: 'select', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_incidents_rls_insert', { as: 'permissive', for: 'insert', to: ['public'], withCheck: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_incidents_rls_update', { as: 'permissive', for: 'update', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_incidents_rls_delete', { as: 'permissive', for: 'delete', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
])

export const watcherPlaybooks = pgTable('watcher_playbooks', {
  id: uuid().defaultRandom().primaryKey().notNull(),
  userId: text('user_id').notNull(),
  name: text('name').notNull(),
  attackType: text('attack_type').notNull(),
  detectionSteps: jsonb('detection_steps').notNull().default(sql`'[]'::jsonb`),
  containmentSteps: jsonb('containment_steps').notNull().default(sql`'[]'::jsonb`),
  eradicationSteps: jsonb('eradication_steps').notNull().default(sql`'[]'::jsonb`),
  recoverySteps: jsonb('recovery_steps').notNull().default(sql`'[]'::jsonb`),
  createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' }).notNull().defaultNow(),
}, (table) => [
  index('idx_watcher_playbooks_user_created').using('btree', table.userId.asc(), table.createdAt.desc()),
  index('idx_watcher_playbooks_user_attack').using('btree', table.userId.asc(), table.attackType.asc()),
  pgPolicy('watcher_playbooks_rls_select', { as: 'permissive', for: 'select', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_playbooks_rls_insert', { as: 'permissive', for: 'insert', to: ['public'], withCheck: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_playbooks_rls_update', { as: 'permissive', for: 'update', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_playbooks_rls_delete', { as: 'permissive', for: 'delete', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
])

export const watcherEvidence = pgTable('watcher_evidence', {
  id: uuid().defaultRandom().primaryKey().notNull(),
  userId: text('user_id').notNull(),
  incidentId: uuid('incident_id'),
  evidenceType: text('evidence_type').notNull(),
  content: text('content'),
  fileName: text('file_name'),
  fileBucket: text('file_bucket'),
  notes: text('notes'),
  createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' }).notNull().defaultNow(),
}, (table) => [
  index('idx_watcher_evidence_user_created').using('btree', table.userId.asc(), table.createdAt.desc()),
  index('idx_watcher_evidence_incident').using('btree', table.incidentId.asc()),
  index('idx_watcher_evidence_user_type').using('btree', table.userId.asc(), table.evidenceType.asc()),
  pgPolicy('watcher_evidence_rls_select', { as: 'permissive', for: 'select', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_evidence_rls_insert', { as: 'permissive', for: 'insert', to: ['public'], withCheck: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_evidence_rls_update', { as: 'permissive', for: 'update', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_evidence_rls_delete', { as: 'permissive', for: 'delete', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
])

export const watcherNistScores = pgTable('watcher_nist_scores', {
  id: uuid().defaultRandom().primaryKey().notNull(),
  userId: text('user_id').notNull(),
  identifyScore: integer('identify_score'),
  protectScore: integer('protect_score'),
  detectScore: integer('detect_score'),
  respondScore: integer('respond_score'),
  recoverScore: integer('recover_score'),
  notes: text('notes'),
  createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).notNull().defaultNow(),
}, (table) => [
  index('idx_watcher_nist_scores_user_created').using('btree', table.userId.asc(), table.createdAt.desc()),
  pgPolicy('watcher_nist_scores_rls_select', { as: 'permissive', for: 'select', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_nist_scores_rls_insert', { as: 'permissive', for: 'insert', to: ['public'], withCheck: sql`(user_id = (select current_setting('app.current_user_id')))` }),
  pgPolicy('watcher_nist_scores_rls_delete', { as: 'permissive', for: 'delete', to: ['public'], using: sql`(user_id = (select current_setting('app.current_user_id')))` }),
])
