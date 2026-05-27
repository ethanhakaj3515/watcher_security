import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import {
  updateIncidentSchema,
  IncidentSingleResponseSchema,
  IncidentDeleteResponseSchema,
} from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherIncidents } from '@/lib/db/schema'
import { and, eq, sql } from 'drizzle-orm'

registry.registerPath({
  method: 'get',
  path: '/api/modules/watcher-security/incidents/{id}',
  operationId: 'getWatcherIncident',
  summary: 'Get a single incident by ID',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Incident', content: { 'application/json': { schema: IncidentSingleResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    404: { description: 'Not found', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

registry.registerPath({
  method: 'patch',
  path: '/api/modules/watcher-security/incidents/{id}',
  operationId: 'updateWatcherIncident',
  summary: 'Update incident status, title, or notes',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: updateIncidentSchema } } } },
  responses: {
    200: { description: 'Updated incident', content: { 'application/json': { schema: IncidentSingleResponseSchema } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    404: { description: 'Not found', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

registry.registerPath({
  method: 'delete',
  path: '/api/modules/watcher-security/incidents/{id}',
  operationId: 'deleteWatcherIncident',
  summary: 'Delete an incident',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Deleted', content: { 'application/json': { schema: IncidentDeleteResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    404: { description: 'Not found', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

type RouteParams = { params: Promise<{ id: string }> }

export async function GET(_request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rows = await withRLS((db) =>
      db.select().from(watcherIncidents)
        .where(and(eq(watcherIncidents.id, id), eq(watcherIncidents.userId, user.id)))
        .limit(1)
    )

    if (rows.length === 0) return createErrorResponse('Incident not found', 404)
    return NextResponse.json({ incident: toSnakeCase(rows[0]) })
  } catch (error) {
    console.error('GET /api/modules/watcher-security/incidents/[id] error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}

export async function PATCH(request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const validation = await validateRequestBody(request, updateIncidentSchema)
    if (!validation.success) return validation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const now = new Date().toISOString()
    type IncidentPatch = Partial<typeof watcherIncidents.$inferInsert> & { statusHistory?: ReturnType<typeof sql> }
    const patch: IncidentPatch = { updatedAt: now }
    if (validation.data.status !== undefined) patch.status = validation.data.status
    if (validation.data.title !== undefined) patch.title = validation.data.title
    if (validation.data.notes !== undefined) patch.notes = validation.data.notes
    if (validation.data.status !== undefined) {
      patch.statusHistory = sql`status_history || ${JSON.stringify([{ status: validation.data.status, at: now }])}::jsonb`
    }

    const rows = await withRLS((db) =>
      db.update(watcherIncidents)
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        .set(patch as any)
        .where(and(eq(watcherIncidents.id, id), eq(watcherIncidents.userId, user.id)))
        .returning()
    )

    if (rows.length === 0) return createErrorResponse('Incident not found', 404)
    return NextResponse.json({ incident: toSnakeCase(rows[0]) })
  } catch (error) {
    console.error('PATCH /api/modules/watcher-security/incidents/[id] error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}

export async function DELETE(_request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rows = await withRLS((db) =>
      db.delete(watcherIncidents)
        .where(and(eq(watcherIncidents.id, id), eq(watcherIncidents.userId, user.id)))
        .returning({ id: watcherIncidents.id })
    )

    if (rows.length === 0) return createErrorResponse('Incident not found', 404)
    return NextResponse.json({ success: true as const })
  } catch (error) {
    console.error('DELETE /api/modules/watcher-security/incidents/[id] error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
