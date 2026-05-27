import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherIncidents, watcherEvidence, moduleSettings } from '@/lib/db/schema'
import { and, eq } from 'drizzle-orm'
import { ATTACK_TYPE_LABELS } from '@/modules/watcher-security/lib/playbooks'
import { callAiCompletion } from '@/modules/watcher-security/lib/ai-client'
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

    const attackLabel = ATTACK_TYPE_LABELS[incident.attackType as AttackType] ?? incident.attackType
    const statusHistory = (incident.statusHistory as StatusHistoryEntry[] | null) ?? []
    const timelineText = statusHistory
      .map((e) => `  - ${new Date(e.at).toLocaleString()}: Status → ${e.status}`)
      .join('\n') || '  - No status history recorded'

    const evidenceText = evidenceRows.length > 0
      ? evidenceRows.map((e) => `  - [${e.evidenceType}] ${e.notes || ''}: ${(e.content ?? '').slice(0, 200)}`).join('\n')
      : '  - No evidence logged'

    const prompt = `You are a cybersecurity incident response manager writing a post-incident debrief report.

Incident: ${incident.title}
Attack type: ${attackLabel}
Severity: ${incident.severityLevel.toUpperCase()} (score ${incident.severityScore}/13)
Systems affected: ${(incident.systemsHit as string[]).join(', ') || 'None listed'}
Data sensitivity: ${incident.dataSensitivity}/5
Final status: ${incident.status}
Notes: ${incident.notes || 'None'}

Status timeline:
${timelineText}

Evidence collected:
${evidenceText}

Return a JSON object with these fields:
- executive_summary: 2-3 sentences for leadership (non-technical)
- root_cause: Technical root cause analysis (2-3 sentences)
- timeline_summary: Narrative of what happened and when (3-4 sentences)
- lessons_learned: Array of 3-5 key takeaways
- recommendations: Array of 3-5 specific remediation recommendations

Respond with only valid JSON.`

    let content: string
    try {
      content = await callAiCompletion(user.id, model, [{ role: 'user', content: prompt }], {
        maxTokens: 1000,
        temperature: 0.4,
        jsonMode: true,
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'AI generation failed'
      const isConfig = msg.includes('not configured')
      return createErrorResponse(msg, isConfig ? 503 : 502)
    }

    let debrief: Record<string, unknown>
    try {
      debrief = JSON.parse(content)
    } catch {
      return createErrorResponse('AI returned malformed JSON', 502)
    }
    const debriefText = JSON.stringify(debrief)

    const updated = await withRLS((db) =>
      db.update(watcherIncidents)
        .set({
          debriefText,
          updatedAt: new Date().toISOString(),
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
        } as any)
        .where(and(eq(watcherIncidents.id, id), eq(watcherIncidents.userId, user.id)))
        .returning()
    )

    return NextResponse.json({ debrief, incident: toSnakeCase(updated[0]) })
  } catch (error) {
    console.error('POST /api/modules/watcher-security/ai/debrief/[id] error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
