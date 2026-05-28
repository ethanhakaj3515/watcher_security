import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, createErrorResponse } from '@/lib/api-helpers'
import { aiTriageRequestSchema } from '@/modules/watcher-security/lib/validation'
import { callAiCompletion, parseAiJson } from '@/modules/watcher-security/lib/ai-client'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { moduleSettings } from '@/lib/db/schema'
import { eq, and } from 'drizzle-orm'
import { z } from 'zod'

const ATTACK_TYPES = [
  'phishing', 'bec', 'malware', 'ransomware', 'resource_exhaustion',
  'dos', 'ddos', 'mitm', 'brute_force', 'rogue_ap',
  'sql_injection', 'api_breach', 'insider_threat',
] as const

registry.registerPath({
  method: 'post',
  path: '/api/modules/watcher-security/ai/triage',
  operationId: 'watcherAiTriage',
  summary: 'Analyze raw alert text and return structured incident fields',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: aiTriageRequestSchema } } } },
  responses: {
    200: { description: 'AI-extracted incident fields', content: { 'application/json': { schema: z.object({ result: z.any() }) } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    503: { description: 'AI API key not configured', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

export async function POST(request: NextRequest) {
  try {
    const validation = await validateRequestBody(request, aiTriageRequestSchema)
    if (!validation.success) return validation.response

    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rows = await withRLS((db) =>
      db.select({ settings: moduleSettings.settings })
        .from(moduleSettings)
        .where(and(eq(moduleSettings.userId, user.id), eq(moduleSettings.moduleId, 'watcher-security')))
        .limit(1)
    )
    const settings = (rows[0]?.settings ?? {}) as Record<string, unknown>
    const model = (settings['aiModel'] as string) || 'gpt-4o-mini'

    const prompt = `You are a cybersecurity incident response analyst. Analyze the following raw security alert or log and extract structured incident information.

Raw input:
${validation.data.raw_input}

Return a JSON object with exactly these fields:
- title: A concise incident title (max 200 chars)
- attack_type: One of: ${ATTACK_TYPES.join(', ')}
- systems_hit: Array of system/host names mentioned or implied (max 10 items, each max 100 chars)
- data_sensitivity: Integer 1-5 (1=public, 5=highly confidential) based on context clues
- notes: Brief analyst observations about this alert (max 500 chars)

Respond with only valid JSON.`

    let content: string
    try {
      content = await callAiCompletion(user.id, model, [{ role: 'user', content: prompt }], {
        maxTokens: 600,
        temperature: 0.2,
        jsonMode: true,
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'AI analysis failed'
      const isConfig = msg.includes('not configured')
      return createErrorResponse(msg, isConfig ? 503 : 502)
    }

    let result: Record<string, unknown>
    try {
      result = parseAiJson(content)
    } catch (parseErr) {
      console.error('AI triage JSON parse failed. Raw content:', content.slice(0, 500))
      return createErrorResponse('AI returned malformed JSON', 502)
    }

    if (!ATTACK_TYPES.includes(result.attack_type as (typeof ATTACK_TYPES)[number])) result.attack_type = 'phishing'
    if (!Array.isArray(result.systems_hit)) result.systems_hit = []
    result.systems_hit = (result.systems_hit as unknown[]).slice(0, 10).map((s: unknown) => String(s).slice(0, 100))
    result.data_sensitivity = Math.min(5, Math.max(1, Number(result.data_sensitivity) || 3))
    result.title = String(result.title || 'Untitled Incident').slice(0, 200)
    result.notes = String(result.notes || '').slice(0, 500)

    return NextResponse.json({ result })
  } catch (error) {
    console.error('POST /api/modules/watcher-security/ai/triage error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
