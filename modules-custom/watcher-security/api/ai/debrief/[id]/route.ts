import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherIncidents, watcherEvidence, moduleSettings } from '@/lib/db/schema'
import { and, eq } from 'drizzle-orm'
import { ATTACK_TYPE_LABELS } from '@/modules/watcher-security/lib/playbooks'
import { callAiCompletion, parseAiJson } from '@/modules/watcher-security/lib/ai-client'
import type { AttackType, StatusHistoryEntry } from '@/modules/watcher-security/types'
import { z } from 'zod'

registry.registerPath({
  method: 'post',
  path: '/api/modules/watcher-security/ai/debrief/{id}',
  operationId: 'watcherAiDebrief',
  summary: 'Generate an AI post-incident debrief report for a closed incident',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Debrief saved to incident', content: { 'application/json': { schema: z.object({ debrief: z.any() }) } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    404: { description: 'Incident not found', content: { 'application/json': { schema: ErrorResponseSchema } } },
    503: { description: 'AI API key not configured', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

type RouteParams = { params: Promise<{ id: string }> }

const PHASE_KEYS = ['detection_steps', 'containment_steps', 'eradication_steps', 'recovery_steps'] as const
const PHASE_LABELS: Record<typeof PHASE_KEYS[number], string> = {
  detection_steps: 'Detection',
  containment_steps: 'Containment',
  eradication_steps: 'Eradication',
  recovery_steps: 'Recovery',
}

export async function POST(_request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const settingsRows = await withRLS((db) =>
      db.select({ settings: moduleSettings.settings })
        .from(moduleSettings)
        .where(and(eq(moduleSettings.userId, user.id), eq(moduleSettings.moduleId, 'watcher-security')))
        .limit(1)
    )
    const modSettings = (settingsRows[0]?.settings ?? {}) as Record<string, unknown>
    const model = (modSettings['aiModel'] as string) || 'gpt-4o-mini'

    const [incident] = await withRLS((db) =>
      db.select().from(watcherIncidents)
        .where(and(eq(watcherIncidents.id, id), eq(watcherIncidents.userId, user.id)))
        .limit(1)
    )
    if (!incident) return createErrorResponse('Incident not found', 404)

    const evidenceRows = await withRLS((db) =>
      db.select().from(watcherEvidence)
        .where(and(eq(watcherEvidence.incidentId, id), eq(watcherEvidence.userId, user.id)))
    )

    // ── Context assembly ───────────────────────────────────────────────────────

    const attackLabel = ATTACK_TYPE_LABELS[incident.attackType as AttackType] ?? incident.attackType
    const statusHistory = (incident.statusHistory as StatusHistoryEntry[] | null) ?? []

    // MTTR: open → closed in hours
    const openEntry = statusHistory.find((e) => e.status === 'open')
    const closedEntry = statusHistory.find((e) => e.status === 'closed')
    const mttrHours = openEntry && closedEntry
      ? ((new Date(closedEntry.at).getTime() - new Date(openEntry.at).getTime()) / 3_600_000).toFixed(1)
      : null

    // Step completion by phase
    const stepCompletions = (incident.stepCompletions ?? {}) as Record<string, boolean>
    const phaseStats = PHASE_KEYS.map((phase) => {
      const keys = Object.keys(stepCompletions).filter((k) => k.startsWith(phase))
      const done = keys.filter((k) => stepCompletions[k]).length
      return { label: PHASE_LABELS[phase], done, total: keys.length }
    }).filter((p) => p.total > 0)

    const playbookText = phaseStats.length > 0
      ? phaseStats.map((p) => `  - ${p.label}: ${p.done}/${p.total} steps completed (${Math.round((p.done / p.total) * 100)}%)`).join('\n')
      : '  - No playbook steps tracked'

    const timelineText = statusHistory.length > 0
      ? statusHistory.map((e) => `  - ${new Date(e.at).toLocaleString()}: → ${e.status}`).join('\n')
      : '  - No status history recorded'

    const evidenceText = evidenceRows.length > 0
      ? evidenceRows.map((e) => `  - [${e.evidenceType}] ${e.notes || ''}: ${(e.content ?? '').slice(0, 150)}`).join('\n')
      : '  - No evidence logged'

    const prompt = `You are a senior cybersecurity incident response analyst writing a formal post-incident debrief report.

Incident: ${incident.title}
Attack type: ${attackLabel}
Severity: ${incident.severityLevel.toUpperCase()} (score ${incident.severityScore}/13)
Systems affected: ${(incident.systemsHit as string[]).join(', ') || 'None listed'}
Data sensitivity: ${incident.dataSensitivity}/5 (1=public, 5=highly confidential)
Final status: ${incident.status}
Notes: ${incident.notes || 'None'}
${mttrHours ? `Mean time to resolve: ${mttrHours} hours` : ''}

Playbook execution:
${playbookText}

Status timeline:
${timelineText}

Evidence collected:
${evidenceText}

Return a JSON object with exactly these fields:
- executive_summary: 2-3 sentences for leadership (non-technical, focus on business impact and outcome)
- attack_analysis: Technical root cause and attack vector used (2-3 sentences)
- impact_assessment: What was actually impacted — systems, data, operations, users (2-3 sentences)
- response_effectiveness: How well the IR process was executed, referencing playbook completion and timeline (1-2 sentences, be honest about gaps)
- lessons_learned: Array of 3-5 specific, actionable lessons unique to this incident (not generic advice)
- recommendations: Array of 3-5 objects each with:
    - priority: "critical" | "high" | "medium"
    - action: The specific remediation or hardening action (1 concise sentence)
    - rationale: Why this matters given what happened (1 sentence)
- residual_risk: "low" | "medium" | "high" | "critical" — risk level remaining after the response

Respond with only valid JSON.`

    let content: string
    try {
      content = await callAiCompletion(user.id, model, [{ role: 'user', content: prompt }], {
        maxTokens: 1200,
        temperature: 0.3,
        jsonMode: true,
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'AI generation failed'
      const isConfig = msg.includes('not configured')
      return createErrorResponse(msg, isConfig ? 503 : 502)
    }

    let debrief: Record<string, unknown>
    try {
      debrief = parseAiJson(content)
    } catch {
      console.error('AI debrief JSON parse failed. Raw content:', content.slice(0, 500))
      return createErrorResponse('AI returned malformed JSON', 502)
    }

    const debriefText = JSON.stringify(debrief)

    const updated = await withRLS((db) =>
      db.update(watcherIncidents)
        .set({ debriefText, updatedAt: new Date().toISOString() })
        .where(and(eq(watcherIncidents.id, id), eq(watcherIncidents.userId, user.id)))
        .returning()
    )

    return NextResponse.json({ debrief, incident: toSnakeCase(updated[0]) })
  } catch (error) {
    console.error('POST /api/modules/watcher-security/ai/debrief/[id] error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
