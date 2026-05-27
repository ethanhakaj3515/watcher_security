import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { createErrorResponse } from '@/lib/api-helpers'
import { TestConnectionResponseSchema } from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema } from '@/lib/openapi/common'
import { testAiConnection } from '@/modules/watcher-security/lib/ai-client'
import { moduleSettings } from '@/lib/db/schema'
import { eq, and } from 'drizzle-orm'

registry.registerPath({
  method: 'post',
  path: '/api/modules/watcher-security/ai/test-connection',
  operationId: 'watcherAiTestConnection',
  summary: 'Test whether the configured AI API key is valid',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Connection result', content: { 'application/json': { schema: TestConnectionResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
  },
})

export async function POST(_request: NextRequest) {
  try {
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    // Read the currently selected model to know which provider to test
    const rows = await withRLS((db) =>
      db.select({ settings: moduleSettings.settings })
        .from(moduleSettings)
        .where(and(eq(moduleSettings.userId, user.id), eq(moduleSettings.moduleId, 'watcher-security')))
        .limit(1)
    )
    const settings = (rows[0]?.settings ?? {}) as Record<string, unknown>
    const model = (settings['aiModel'] as string) || 'gpt-4o-mini'

    const result = await testAiConnection(user.id, model)
    return NextResponse.json(result)
  } catch (error) {
    console.error('POST /api/modules/watcher-security/ai/test-connection error:', error instanceof Error ? error.message : error)
    return NextResponse.json({ success: false, message: 'Connection failed — check network or API key' })
  }
}
