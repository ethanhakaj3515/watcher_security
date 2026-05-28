import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, validateQueryParams, createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import {
  createIncidentSchema,
  listIncidentsQuerySchema,
  IncidentListResponseSchema,
  IncidentSingleResponseSchema,
} from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherIncidents, watcherPlaybooks, moduleSettings } from '@/lib/db/schema'
import { and, eq, desc } from 'drizzle-orm'
import { calculateSeverity, getBuiltInPlaybookByType } from '@/modules/watcher-security/lib/playbooks'
import type { AttackType } from '@/modules/watcher-security/types'

registry.registerPath({
  method: 'get',
  path: '/api/modules/watcher-security/incidents',
  operationId: 'listWatcherIncidents',
  summary: 'List incidents with optional filters',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { query: listIncidentsQuerySchema },
  responses: {
    200: { description: 'List of incidents', content: { 'application/json': { schema: IncidentListResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

registry.registerPath({
  method: 'post',
  path: '/api/modules/watcher-security/incidents',
  operationId: 'createWatcherIncident',
  summary: 'Create a new incident with auto-calculated severity',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: createIncidentSchema } } } },
  responses: {
    201: { description: 'Created incident', content: { 'application/json': { schema: IncidentSingleResponseSchema } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url)
    const queryValidation = validateQueryParams(searchParams, listIncidentsQuerySchema)
    if (!queryValidation.success) return queryValidation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const { limit = 100, offset = 0, status, attack_type, severity_level } = queryValidation.data

    const conditions = [eq(watcherIncidents.userId, user.id)]
    if (status) conditions.push(eq(watcherIncidents.status, status))
    if (attack_type) conditions.push(eq(watcherIncidents.attackType, attack_type))
    if (severity_level) conditions.push(eq(watcherIncidents.severityLevel, severity_level))

    const rows = await withRLS((db) =>
      db.select().from(watcherIncidents)
        .where(and(...conditions))
        .orderBy(desc(watcherIncidents.createdAt))
        .limit(limit)
        .offset(offset)
    )

    return NextResponse.json({ incidents: toSnakeCase(rows), count: rows.length })
  } catch (error) {
    console.error('GET /api/modules/watcher-security/incidents error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}

export async function POST(request: NextRequest) {
  try {
    const validation = await validateRequestBody(request, createIncidentSchema)
    if (!validation.success) return validation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const { title, attack_type, systems_hit, data_sensitivity, notes } = validation.data
    const { score, level, weight } = calculateSeverity(data_sensitivity, attack_type as AttackType, systems_hit.length)

    getBuiltInPlaybookByType(attack_type as AttackType)

    // Check if auto-link playbook is enabled in settings
    let recommendedPlaybookId: string | null = null
    const settingsRows = await withRLS((db) =>
      db.select({ settings: moduleSettings.settings })
        .from(moduleSettings)
        .where(and(eq(moduleSettings.userId, user.id), eq(moduleSettings.moduleId, 'watcher-security')))
        .limit(1)
    )
    const modSettings = (settingsRows[0]?.settings ?? {}) as Record<string, unknown>
    if (modSettings['autoLinkPlaybook'] === true) {
      const matching = await withRLS((db) =>
        db.select({ id: watcherPlaybooks.id })
          .from(watcherPlaybooks)
          .where(eq(watcherPlaybooks.attackType, attack_type))
          .orderBy(desc(watcherPlaybooks.createdAt))
          .limit(1)
      )
      if (matching.length > 0) recommendedPlaybookId = matching[0].id
    }

    const now = new Date().toISOString()
    const rows = await withRLS((db) =>
      db.insert(watcherIncidents).values({
        userId: user.id,
        title,
        attackType: attack_type,
        systemsHit: systems_hit,
        dataSensitivity: data_sensitivity,
        attackTypeWeight: weight,
        severityScore: score,
        severityLevel: level,
        status: 'open',
        recommendedPlaybookId,
        notes: notes ?? null,
        statusHistory: [{ status: 'open', at: now }],
      }).returning()
    )

    return NextResponse.json({ incident: toSnakeCase(rows[0]) }, { status: 201 })
  } catch (error) {
    console.error('POST /api/modules/watcher-security/incidents error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
