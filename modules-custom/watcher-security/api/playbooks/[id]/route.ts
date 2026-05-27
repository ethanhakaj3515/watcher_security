import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import {
  updatePlaybookSchema,
  PlaybookSingleResponseSchema,
  PlaybookDeleteResponseSchema,
} from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherPlaybooks } from '@/lib/db/schema'
import { and, eq } from 'drizzle-orm'

registry.registerPath({
  method: 'patch',
  path: '/api/modules/watcher-security/playbooks/{id}',
  operationId: 'updateWatcherPlaybook',
  summary: 'Update a custom playbook',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: updatePlaybookSchema } } } },
  responses: {
    200: { description: 'Updated playbook', content: { 'application/json': { schema: PlaybookSingleResponseSchema } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    404: { description: 'Not found', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

registry.registerPath({
  method: 'delete',
  path: '/api/modules/watcher-security/playbooks/{id}',
  operationId: 'deleteWatcherPlaybook',
  summary: 'Delete a custom playbook',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Deleted', content: { 'application/json': { schema: PlaybookDeleteResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    404: { description: 'Not found', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

type RouteParams = { params: Promise<{ id: string }> }

export async function PATCH(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const validation = await validateRequestBody(request, updatePlaybookSchema)
    if (!validation.success) return validation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const patch: Record<string, unknown> = { updatedAt: new Date().toISOString() }
    if (validation.data.name !== undefined) patch.name = validation.data.name
    if (validation.data.detection_steps !== undefined) patch.detectionSteps = validation.data.detection_steps
    if (validation.data.containment_steps !== undefined) patch.containmentSteps = validation.data.containment_steps
    if (validation.data.eradication_steps !== undefined) patch.eradicationSteps = validation.data.eradication_steps
    if (validation.data.recovery_steps !== undefined) patch.recoverySteps = validation.data.recovery_steps

    const rows = await withRLS((db) =>
      db.update(watcherPlaybooks)
        .set(patch)
        .where(and(eq(watcherPlaybooks.id, id), eq(watcherPlaybooks.userId, user.id)))
        .returning()
    )

    if (rows.length === 0) return createErrorResponse('Playbook not found', 404)

    const row = rows[0]
    const normalized = {
      ...row,
      detection_steps: Array.isArray(row.detectionSteps) ? row.detectionSteps : [],
      containment_steps: Array.isArray(row.containmentSteps) ? row.containmentSteps : [],
      eradication_steps: Array.isArray(row.eradicationSteps) ? row.eradicationSteps : [],
      recovery_steps: Array.isArray(row.recoverySteps) ? row.recoverySteps : [],
    }
    return NextResponse.json({ playbook: toSnakeCase(normalized) })
  } catch (error) {
    console.error('PATCH /api/modules/watcher-security/playbooks/[id] error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}

export async function DELETE(_request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rows = await withRLS((db) =>
      db.delete(watcherPlaybooks)
        .where(and(eq(watcherPlaybooks.id, id), eq(watcherPlaybooks.userId, user.id)))
        .returning({ id: watcherPlaybooks.id })
    )

    if (rows.length === 0) return createErrorResponse('Playbook not found', 404)
    return NextResponse.json({ success: true as const })
  } catch (error) {
    console.error('DELETE /api/modules/watcher-security/playbooks/[id] error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
