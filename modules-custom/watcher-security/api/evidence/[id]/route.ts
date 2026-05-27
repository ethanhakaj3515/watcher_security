import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import {
  EvidenceSingleResponseSchema,
  EvidenceDeleteResponseSchema,
} from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherEvidence } from '@/lib/db/schema'
import { and, eq } from 'drizzle-orm'

registry.registerPath({
  method: 'get',
  path: '/api/modules/watcher-security/evidence/{id}',
  operationId: 'getWatcherEvidence',
  summary: 'Get a single evidence entry by ID',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Evidence entry', content: { 'application/json': { schema: EvidenceSingleResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    404: { description: 'Not found', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

registry.registerPath({
  method: 'delete',
  path: '/api/modules/watcher-security/evidence/{id}',
  operationId: 'deleteWatcherEvidence',
  summary: 'Delete an evidence entry',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Deleted', content: { 'application/json': { schema: EvidenceDeleteResponseSchema } } },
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
      db.select().from(watcherEvidence)
        .where(and(eq(watcherEvidence.id, id), eq(watcherEvidence.userId, user.id)))
        .limit(1)
    )

    if (rows.length === 0) return createErrorResponse('Evidence not found', 404)
    return NextResponse.json({ evidence: toSnakeCase(rows[0]) })
  } catch (error) {
    console.error('GET /api/modules/watcher-security/evidence/[id] error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}

export async function DELETE(_request: NextRequest, { params }: RouteParams) {
  try {
    const { id } = await params
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rows = await withRLS((db) =>
      db.delete(watcherEvidence)
        .where(and(eq(watcherEvidence.id, id), eq(watcherEvidence.userId, user.id)))
        .returning({ id: watcherEvidence.id })
    )

    if (rows.length === 0) return createErrorResponse('Evidence not found', 404)
    return NextResponse.json({ success: true as const })
  } catch (error) {
    console.error('DELETE /api/modules/watcher-security/evidence/[id] error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
