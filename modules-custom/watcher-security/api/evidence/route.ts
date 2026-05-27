import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, validateQueryParams, createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import {
  createEvidenceSchema,
  listEvidenceQuerySchema,
  EvidenceListResponseSchema,
  EvidenceSingleResponseSchema,
} from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherEvidence } from '@/lib/db/schema'
import { and, eq, desc } from 'drizzle-orm'

registry.registerPath({
  method: 'get',
  path: '/api/modules/watcher-security/evidence',
  operationId: 'listWatcherEvidence',
  summary: 'List evidence entries with optional filters',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { query: listEvidenceQuerySchema },
  responses: {
    200: { description: 'List of evidence entries', content: { 'application/json': { schema: EvidenceListResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

registry.registerPath({
  method: 'post',
  path: '/api/modules/watcher-security/evidence',
  operationId: 'createWatcherEvidence',
  summary: 'Create a new evidence entry',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: createEvidenceSchema } } } },
  responses: {
    201: { description: 'Created evidence entry', content: { 'application/json': { schema: EvidenceSingleResponseSchema } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

export async function GET(request: NextRequest) {
  try {
    const { searchParams } = new URL(request.url)
    const queryValidation = validateQueryParams(searchParams, listEvidenceQuerySchema)
    if (!queryValidation.success) return queryValidation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const { limit = 100, offset = 0, incident_id, evidence_type } = queryValidation.data

    const conditions = [eq(watcherEvidence.userId, user.id)]
    if (incident_id) conditions.push(eq(watcherEvidence.incidentId, incident_id))
    if (evidence_type) conditions.push(eq(watcherEvidence.evidenceType, evidence_type))

    const rows = await withRLS((db) =>
      db.select().from(watcherEvidence)
        .where(and(...conditions))
        .orderBy(desc(watcherEvidence.createdAt))
        .limit(limit)
        .offset(offset)
    )

    return NextResponse.json({ evidence: toSnakeCase(rows), count: rows.length })
  } catch (error) {
    console.error('GET /api/modules/watcher-security/evidence error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}

export async function POST(request: NextRequest) {
  try {
    const validation = await validateRequestBody(request, createEvidenceSchema)
    if (!validation.success) return validation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const { incident_id, evidence_type, content, file_name, file_bucket, notes } = validation.data

    const rows = await withRLS((db) =>
      db.insert(watcherEvidence).values({
        userId: user.id,
        incidentId: incident_id ?? null,
        evidenceType: evidence_type,
        content: content ?? null,
        fileName: file_name ?? null,
        fileBucket: file_bucket ?? null,
        notes: notes ?? null,
      }).returning()
    )

    return NextResponse.json({ evidence: toSnakeCase(rows[0]) }, { status: 201 })
  } catch (error) {
    console.error('POST /api/modules/watcher-security/evidence error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
