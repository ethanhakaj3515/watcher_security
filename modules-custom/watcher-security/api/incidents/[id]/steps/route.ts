import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import { updateStepCompletionsSchema, IncidentSingleResponseSchema } from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherIncidents } from '@/lib/db/schema'
import { and, eq } from 'drizzle-orm'

registry.registerPath({
  method: 'patch',
  path: '/api/modules/watcher-security/incidents/{id}/steps',
  operationId: 'updateWatcherIncidentSteps',
  summary: 'Update playbook step completions for an incident',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: updateStepCompletionsSchema } } } },
  responses: {
    200: { description: 'Updated incident', content: { 'application/json': { schema: IncidentSingleResponseSchema } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    404: { description: 'Incident not found', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

type RouteParams = { params: Promise<{ id: string }> }

export async function PATCH(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const validation = await validateRequestBody(request, updateStepCompletionsSchema)
    if (!validation.success) return validation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rows = await withRLS((db) =>
      db.update(watcherIncidents)
        .set({
          stepCompletions: validation.data.step_completions,
          updatedAt: new Date().toISOString(),
        })
        .where(and(eq(watcherIncidents.id, id), eq(watcherIncidents.userId, user.id)))
        .returning()
    )

    if (rows.length === 0) return createErrorResponse('Incident not found', 404)
    return NextResponse.json({ incident: toSnakeCase(rows[0]) })
  } catch (error) {
    console.error('PATCH /api/modules/watcher-security/incidents/[id]/steps error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
