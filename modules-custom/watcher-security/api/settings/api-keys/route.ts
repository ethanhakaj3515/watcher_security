import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, createErrorResponse } from '@/lib/api-helpers'
import { WatcherApiKeysUpdateSchema, WatcherApiKeysMaskedSchema } from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { moduleSettings } from '@/lib/db/schema'
import { eq, and, sql } from 'drizzle-orm'
import { encrypt, decrypt, isEncrypted } from '@/lib/crypto'

const INTEGRATIONS_MODULE_ID = 'integrations'
const WATCHER_MODULE_ID = 'watcher-security'

registry.registerPath({
  method: 'get',
  path: '/api/modules/watcher-security/settings/api-keys',
  operationId: 'getWatcherApiKeys',
  summary: 'Get masked API key status for Watcher Security',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Masked key status', content: { 'application/json': { schema: WatcherApiKeysMaskedSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

registry.registerPath({
  method: 'put',
  path: '/api/modules/watcher-security/settings/api-keys',
  operationId: 'updateWatcherApiKeys',
  summary: 'Update or clear API keys for Watcher Security',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: WatcherApiKeysUpdateSchema } } } },
  responses: {
    200: { description: 'Saved', content: { 'application/json': { schema: WatcherApiKeysMaskedSchema } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

function maskKey(raw: unknown): { set: boolean; masked: string | null } {
  if (typeof raw !== 'string' || raw.length === 0) return { set: false, masked: null }
  const plain = isEncrypted(raw) ? decrypt(raw) : raw
  const masked = plain.length > 7 ? plain.slice(0, 3) + '••••••••' + plain.slice(-4) : '••••••••'
  return { set: true, masked }
}

export async function GET(_request: NextRequest) {
  try {
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    // OpenAI key lives in integrations module settings
    const intRows = await withRLS((db) =>
      db.select({ settings: moduleSettings.settings })
        .from(moduleSettings)
        .where(and(eq(moduleSettings.userId, user.id), eq(moduleSettings.moduleId, INTEGRATIONS_MODULE_ID)))
        .limit(1)
    )
    const intSettings = (intRows[0]?.settings ?? {}) as Record<string, unknown>
    const openai = maskKey(intSettings['OPENAI_API_KEY'])

    // Gemini key lives in watcher-security module settings
    const watcherRows = await withRLS((db) =>
      db.select({ settings: moduleSettings.settings })
        .from(moduleSettings)
        .where(and(eq(moduleSettings.userId, user.id), eq(moduleSettings.moduleId, WATCHER_MODULE_ID)))
        .limit(1)
    )
    const watcherSettings = (watcherRows[0]?.settings ?? {}) as Record<string, unknown>
    const gemini = maskKey(watcherSettings['GEMINI_API_KEY'])

    return NextResponse.json({
      openai_api_key_set: openai.set,
      openai_api_key_masked: openai.masked,
      gemini_api_key_set: gemini.set,
      gemini_api_key_masked: gemini.masked,
    })
  } catch (error) {
    console.error('GET /api/modules/watcher-security/settings/api-keys error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}

export async function PUT(request: NextRequest) {
  try {
    const validation = await validateRequestBody(request, WatcherApiKeysUpdateSchema)
    if (!validation.success) return validation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const { openai_api_key, clear_openai_key, gemini_api_key, clear_gemini_key } = validation.data

    // ── OpenAI key (stored in integrations module) ──────────────────────────
    if (clear_openai_key) {
      await withRLS((db) =>
        db.insert(moduleSettings)
          .values({ userId: user.id, moduleId: INTEGRATIONS_MODULE_ID, settings: {} })
          .onConflictDoUpdate({
            target: [moduleSettings.userId, moduleSettings.moduleId],
            set: {
              settings: sql`COALESCE(${moduleSettings.settings}, '{}'::jsonb) - 'OPENAI_API_KEY'`,
              updatedAt: sql`timezone('utc'::text, now())`,
            },
          })
      )
    } else if (openai_api_key) {
      const encrypted = encrypt(openai_api_key)
      const patch = JSON.stringify({ OPENAI_API_KEY: encrypted })
      await withRLS((db) =>
        db.insert(moduleSettings)
          .values({ userId: user.id, moduleId: INTEGRATIONS_MODULE_ID, settings: { OPENAI_API_KEY: encrypted } })
          .onConflictDoUpdate({
            target: [moduleSettings.userId, moduleSettings.moduleId],
            set: {
              settings: sql`COALESCE(${moduleSettings.settings}, '{}'::jsonb) || ${patch}::jsonb`,
              updatedAt: sql`timezone('utc'::text, now())`,
            },
          })
      )
    }

    // ── Gemini key (stored in watcher-security module) ──────────────────────
    if (clear_gemini_key) {
      await withRLS((db) =>
        db.insert(moduleSettings)
          .values({ userId: user.id, moduleId: WATCHER_MODULE_ID, settings: {} })
          .onConflictDoUpdate({
            target: [moduleSettings.userId, moduleSettings.moduleId],
            set: {
              settings: sql`COALESCE(${moduleSettings.settings}, '{}'::jsonb) - 'GEMINI_API_KEY'`,
              updatedAt: sql`timezone('utc'::text, now())`,
            },
          })
      )
    } else if (gemini_api_key) {
      const encrypted = encrypt(gemini_api_key)
      const patch = JSON.stringify({ GEMINI_API_KEY: encrypted })
      await withRLS((db) =>
        db.insert(moduleSettings)
          .values({ userId: user.id, moduleId: WATCHER_MODULE_ID, settings: { GEMINI_API_KEY: encrypted } })
          .onConflictDoUpdate({
            target: [moduleSettings.userId, moduleSettings.moduleId],
            set: {
              settings: sql`COALESCE(${moduleSettings.settings}, '{}'::jsonb) || ${patch}::jsonb`,
              updatedAt: sql`timezone('utc'::text, now())`,
            },
          })
      )
    }

    return NextResponse.json({ success: true })
  } catch (error) {
    console.error('PUT /api/modules/watcher-security/settings/api-keys error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
