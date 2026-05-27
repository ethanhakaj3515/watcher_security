import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { createErrorResponse } from '@/lib/api-helpers'
import { TestConnectionResponseSchema } from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema } from '@/lib/openapi/common'
import { getOpenAiKey } from '@/modules/watcher-security/lib/get-openai-key'

registry.registerPath({
  method: 'post',
  path: '/api/modules/watcher-security/ai/test-connection',
  operationId: 'watcherAiTestConnection',
  summary: 'Test whether the configured OpenAI API key is valid',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Connection result', content: { 'application/json': { schema: TestConnectionResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
  },
})

export async function POST(_request: NextRequest) {
  try {
    const { user } = await getAuthenticatedUser()
    if (!user) return createErrorResponse('Unauthorized', 401)

    const apiKey = await getOpenAiKey(user.id)
    if (!apiKey) {
      return NextResponse.json({ success: false, message: 'No API key configured' })
    }

    const response = await fetch('https://api.openai.com/v1/models', {
      headers: { 'Authorization': `Bearer ${apiKey}` },
    })

    if (!response.ok) {
      const errText = await response.text().catch(() => '')
      const isAuth = response.status === 401
      console.error('OpenAI test connection failed:', errText)
      return NextResponse.json({
        success: false,
        message: isAuth ? 'Invalid API key — check your key and try again' : 'Connection failed',
      })
    }

    const data = await response.json()
    const modelCount: number = data.data?.length ?? 0
    return NextResponse.json({
      success: true,
      message: `Connected — ${modelCount} models available`,
      model_count: modelCount,
    })
  } catch (error) {
    console.error('POST /api/modules/watcher-security/ai/test-connection error:', error instanceof Error ? error.message : error)
    return NextResponse.json({ success: false, message: 'Connection failed — check network or API key' })
  }
}
