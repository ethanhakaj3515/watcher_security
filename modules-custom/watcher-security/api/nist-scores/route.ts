import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, createErrorResponse, toSnakeCase } from '@/lib/api-helpers'
import { createNistScoreSchema, NistScoreListResponseSchema } from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherNistScores } from '@/lib/db/schema'
import { eq, desc } from 'drizzle-orm'

registry.registerPath({
  method: 'get',
  path: '/api/modules/watcher-security/nist-scores',
  operationId: 'listWatcherNistScores',
  summary: 'List NIST CSF self-assessment scores (newest first)',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'NIST scores', content: { 'application/json': { schema: NistScoreListResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

registry.registerPath({
  method: 'post',
  path: '/api/modules/watcher-security/nist-scores',
  operationId: 'createWatcherNistScore',
  summary: 'Record a new NIST CSF self-assessment',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: createNistScoreSchema } } } },
  responses: {
    201: { description: 'Created score', content: { 'application/json': { schema: NistScoreListResponseSchema } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

export async function GET(_request: NextRequest) {
  try {
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rows = await withRLS((db) =>
      db.select().from(watcherNistScores)
        .where(eq(watcherNistScores.userId, user.id))
        .orderBy(desc(watcherNistScores.createdAt))
        .limit(20)
    )

    return NextResponse.json({ scores: toSnakeCase(rows) })
  } catch (error) {
    console.error('GET /api/modules/watcher-security/nist-scores error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}

export async function POST(request: NextRequest) {
  try {
    const validation = await validateRequestBody(request, createNistScoreSchema)
    if (!validation.success) return validation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rows = await withRLS((db) =>
      db.insert(watcherNistScores).values({
        userId: user.id,
        identifyScore: validation.data.identify_score ?? null,
        protectScore: validation.data.protect_score ?? null,
        detectScore: validation.data.detect_score ?? null,
        respondScore: validation.data.respond_score ?? null,
        recoverScore: validation.data.recover_score ?? null,
        notes: validation.data.notes ?? null,
      }).returning()
    )

    return NextResponse.json({ score: toSnakeCase(rows[0]) }, { status: 201 })
  } catch (error) {
    console.error('POST /api/modules/watcher-security/nist-scores error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
