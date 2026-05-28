import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import {
  createPlaybookSchema,
  PlaybookListResponseSchema,
  PlaybookSingleResponseSchema,
} from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherPlaybooks } from '@/lib/db/schema'
import { eq, desc } from 'drizzle-orm'

registry.registerPath({
  method: 'get',
  path: '/api/modules/watcher-security/playbooks',
  operationId: 'listWatcherPlaybooks',
  summary: 'List user custom playbooks',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'List of custom playbooks', content: { 'application/json': { schema: PlaybookListResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

registry.registerPath({
  method: 'post',
  path: '/api/modules/watcher-security/playbooks',
  operationId: 'createWatcherPlaybook',
  summary: 'Create a custom playbook',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: createPlaybookSchema } } } },
  responses: {
    201: { description: 'Created playbook', content: { 'application/json': { schema: PlaybookSingleResponseSchema } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

function normalizePlaybook(row: typeof watcherPlaybooks.$inferSelect) {
  const { detectionSteps, containmentSteps, eradicationSteps, recoverySteps, ...rest } = row
  return {
    ...rest,
    detection_steps: Array.isArray(detectionSteps) ? detectionSteps : [],
    containment_steps: Array.isArray(containmentSteps) ? containmentSteps : [],
    eradication_steps: Array.isArray(eradicationSteps) ? eradicationSteps : [],
    recovery_steps: Array.isArray(recoverySteps) ? recoverySteps : [],
  }
}

export async function GET(_request: NextRequest) {
  try {
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rows = await withRLS((db) =>
      db.select().from(watcherPlaybooks)
        .where(eq(watcherPlaybooks.userId, user.id))
        .orderBy(desc(watcherPlaybooks.createdAt))
    )

    const normalized = rows.map(normalizePlaybook)
    return NextResponse.json({ playbooks: toSnakeCase(normalized), count: normalized.length })
  } catch (error) {
    console.error('GET /api/modules/watcher-security/playbooks error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}

export async function POST(request: NextRequest) {
  try {
    const validation = await validateRequestBody(request, createPlaybookSchema)
    if (!validation.success) return validation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const { name, attack_type, detection_steps, containment_steps, eradication_steps, recovery_steps } = validation.data

    const rows = await withRLS((db) =>
      db.insert(watcherPlaybooks).values({
        userId: user.id,
        name,
        attackType: attack_type,
        detectionSteps: detection_steps,
        containmentSteps: containment_steps,
        eradicationSteps: eradication_steps,
        recoverySteps: recovery_steps,
      }).returning()
    )

    return NextResponse.json({ playbook: toSnakeCase(normalizePlaybook(rows[0])) }, { status: 201 })
  } catch (error) {
    console.error('POST /api/modules/watcher-security/playbooks error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
