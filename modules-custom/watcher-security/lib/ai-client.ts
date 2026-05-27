import { getOpenAiKey } from './get-openai-key'
import { getGeminiKey } from './get-gemini-key'

const OPENAI_BASE = 'https://api.openai.com/v1'
const GEMINI_BASE = 'https://generativelanguage.googleapis.com/v1beta/openai'

export function isGeminiModel(model: string): boolean {
  return model.startsWith('gemini-')
}

export async function callAiCompletion(
  userId: string,
  model: string,
  messages: { role: string; content: string }[],
  options: { maxTokens?: number; temperature?: number; jsonMode?: boolean } = {}
): Promise<string> {
  const { maxTokens = 600, temperature = 0.2, jsonMode = false } = options

  const gemini = isGeminiModel(model)
  const apiKey = gemini ? await getGeminiKey(userId) : await getOpenAiKey(userId)
  const baseUrl = gemini ? GEMINI_BASE : OPENAI_BASE
  const providerName = gemini ? 'Gemini' : 'OpenAI'

  if (!apiKey) throw new Error(`${providerName} API key not configured`)

  const body: Record<string, unknown> = { model, messages, max_tokens: maxTokens, temperature }
  if (jsonMode) body.response_format = { type: 'json_object' }

  const response = await fetch(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })

  if (!response.ok) {
    const errText = await response.text().catch(() => '')
    console.error(`${providerName} API error:`, errText)
    throw new Error(`AI analysis failed. Check your ${providerName} API key.`)
  }

  const data = await response.json()
  const content = data.choices?.[0]?.message?.content
  if (!content) throw new Error('Empty response from AI')

  return content
}

export async function testAiConnection(
  userId: string,
  model: string
): Promise<{ success: boolean; message: string; model_count?: number }> {
  const gemini = isGeminiModel(model)
  const apiKey = gemini ? await getGeminiKey(userId) : await getOpenAiKey(userId)
  const baseUrl = gemini ? GEMINI_BASE : OPENAI_BASE
  const providerName = gemini ? 'Gemini' : 'OpenAI'

  if (!apiKey) return { success: false, message: `No ${providerName} API key configured` }

  try {
    const response = await fetch(`${baseUrl}/models`, {
      headers: { 'Authorization': `Bearer ${apiKey}` },
    })

    if (!response.ok) {
      const isAuth = response.status === 401
      return {
        success: false,
        message: isAuth ? `Invalid ${providerName} key — check your key and try again` : 'Connection failed',
      }
    }

    const data = await response.json()
    const modelCount: number = data.data?.length ?? 0
    return { success: true, message: `Connected to ${providerName} — ${modelCount} models available`, model_count: modelCount }
  } catch {
    return { success: false, message: `Connection failed — check network or ${providerName} key` }
  }
}
