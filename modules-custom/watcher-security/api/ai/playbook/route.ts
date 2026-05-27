import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { validateRequestBody, createErrorResponse } from '@/lib/api-helpers'
import { aiPlaybookRequestSchema } from '@/modules/watcher-security/lib/validation'
import { ATTACK_TYPE_LABELS } from '@/modules/watcher-security/lib/playbooks'
import { getOpenAiKey } from '@/modules/watcher-security/lib/get-openai-key'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { z } from 'zod'
import type { AttackType } from '@/modules/watcher-security/types'

registry.registerPath({
  method: 'post',
  path: '/api/modules/watcher-security/ai/playbook',
  operationId: 'watcherAiGeneratePlaybook',
  summary: 'Generate NIST-aligned playbook steps from a threat description',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  request: { body: { content: { 'application/json': { schema: aiPlaybookRequestSchema } } } },
  responses: {
    200: { description: 'Generated playbook steps', content: { 'application/json': { schema: z.object({ result: z.any() }) } } },
    400: { description: 'Validation error', content: { 'application/json': { schema: ErrorResponseSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    503: { description: 'OpenAI API key not configured', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

export async function POST(request: NextRequest) {
  try {
    const validation = await validateRequestBody(request, aiPlaybookRequestSchema)
    if (!validation.success) return validation.response

    const { user } = await getAuthenticatedUser()
    if (!user) return createErrorResponse('Unauthorized', 401)

    const apiKey = await getOpenAiKey(user.id)
    if (!apiKey) return createErrorResponse('OpenAI API key not configured. Add it in Settings → Integrations or set OPENAI_API_KEY in .env.local.', 503)

    const { description, attack_type } = validation.data
    const attackLabel = ATTACK_TYPE_LABELS[attack_type as AttackType] ?? attack_type

    const prompt = `You are a senior cybersecurity incident response engineer. Create a NIST CSF-aligned incident response playbook.

Attack type: ${attackLabel}
Scenario description: ${description}

Return a JSON object with exactly these fields:
- name: A descriptive playbook name (max 200 chars)
- detection_steps: Array of 4-6 specific, actionable detection steps
- containment_steps: Array of 4-6 specific, actionable containment steps
- eradication_steps: Array of 3-5 specific, actionable eradication steps
- recovery_steps: Array of 3-5 specific, actionable recovery steps

Each step should be a single sentence of 20-150 characters. Be specific and technical. Respond with only valid JSON.`

    const aiResponse = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        model: 'gpt-4o-mini',
        response_format: { type: 'json_object' },
        messages: [{ role: 'user', content: prompt }],
        max_tokens: 1200,
        temperature: 0.3,
      }),
    })

    if (!aiResponse.ok) {
      console.error('OpenAI error:', await aiResponse.text().catch(() => ''))
      return createErrorResponse('AI generation failed. Check your OpenAI API key.', 502)
    }

    const aiData = await aiResponse.json()
    const content = aiData.choices?.[0]?.message?.content
    if (!content) return createErrorResponse('Empty response from AI', 502)

    const result = JSON.parse(content)
    const normalizeSteps = (steps: unknown): string[] => {
      if (!Array.isArray(steps)) return ['Review and update this step']
      return steps.slice(0, 8).map((s) => String(s).slice(0, 500)).filter(Boolean)
    }

    result.name = String(result.name || `${attackLabel} Response Playbook`).slice(0, 200)
    result.detection_steps = normalizeSteps(result.detection_steps)
    result.containment_steps = normalizeSteps(result.containment_steps)
    result.eradication_steps = normalizeSteps(result.eradication_steps)
    result.recovery_steps = normalizeSteps(result.recovery_steps)

    return NextResponse.json({ result })
  } catch (error) {
    console.error('POST /api/modules/watcher-security/ai/playbook error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
