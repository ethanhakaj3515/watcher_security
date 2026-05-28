import { getOpenAiKey } from './get-openai-key'
import { getGeminiKey } from './get-gemini-key'

const OPENAI_BASE = 'https://api.openai.com/v1'
const GEMINI_NATIVE_BASE = 'https://generativelanguage.googleapis.com/v1beta'

export function isGeminiModel(model: string): boolean {
  return model.startsWith('gemini-')
}

function parseGeminiError(status: number, errText: string, model: string): never {
  let reason = ''
  try {
    const j = JSON.parse(errText)
    reason = j?.error?.message ?? j?.message ?? ''
  } catch { reason = errText }
  console.error(`Gemini API error (${status}):`, reason || errText)
  if (status === 400 && reason.toLowerCase().includes('api key')) throw new Error('Invalid Gemini API key — check your key in Settings.')
  if (status === 401 || status === 403) throw new Error('Invalid Gemini API key — check your key in Settings.')
  if (status === 404) throw new Error(`Model "${model}" not found. Check the model name in Settings → API Keys.`)
  if (status === 429) throw new Error('Gemini rate limit or quota exceeded. Try again shortly.')
  throw new Error(reason ? `Gemini error: ${reason}` : `Gemini request failed (${status}).`)
}

async function callGeminiCompletion(
  apiKey: string,
  model: string,
  messages: { role: string; content: string }[],
  options: { maxTokens?: number; temperature?: number; jsonMode?: boolean }
): Promise<string> {
  const { maxTokens = 600, temperature = 0.2, jsonMode = false } = options

  // Native Gemini API uses "model" role instead of "assistant"
  const contents = messages.map((m) => ({
    role: m.role === 'assistant' ? 'model' : 'user',
    parts: [{ text: m.content }],
  }))

  const body: Record<string, unknown> = {
    contents,
    generationConfig: {
      temperature,
      maxOutputTokens: maxTokens,
      ...(jsonMode && { responseMimeType: 'application/json' }),
      // Disable thinking for JSON tasks — thinking models (gemini-2.5-*) interfere
      // with JSON formatting when thinking is active, causing parse failures.
      ...(jsonMode && { thinkingConfig: { thinkingBudget: 0 } }),
    },
  }

  const response = await fetch(
    `${GEMINI_NATIVE_BASE}/models/${model}:generateContent?key=${apiKey}`,
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
  )

  if (!response.ok) {
    const errText = await response.text().catch(() => '')
    parseGeminiError(response.status, errText, model)
  }

  const data = await response.json()
  // Thinking models (e.g. gemini-2.5-flash) return multiple parts: thought parts
  // (thought: true) followed by the actual response. Skip thought parts.
  const parts: { text?: string; thought?: boolean }[] = data.candidates?.[0]?.content?.parts ?? []
  const content = parts
    .filter((p) => !p.thought)
    .map((p) => p.text ?? '')
    .join('')
    .trim()
  if (!content) throw new Error('Empty response from Gemini')
  return content
}

async function callOpenAiCompletion(
  apiKey: string,
  model: string,
  messages: { role: string; content: string }[],
  options: { maxTokens?: number; temperature?: number; jsonMode?: boolean }
): Promise<string> {
  const { maxTokens = 600, temperature = 0.2, jsonMode = false } = options

  const body: Record<string, unknown> = { model, messages, max_tokens: maxTokens, temperature }
  if (jsonMode) body.response_format = { type: 'json_object' }

  const response = await fetch(`${OPENAI_BASE}/chat/completions`, {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })

  if (!response.ok) {
    const errText = await response.text().catch(() => '')
    let reason = ''
    try {
      const j = JSON.parse(errText)
      reason = j?.error?.message ?? j?.message ?? ''
    } catch { reason = errText }
    console.error(`OpenAI API error (${response.status}):`, reason || errText)
    if (response.status === 401 || response.status === 403) throw new Error('Invalid OpenAI API key — check your key in Settings.')
    if (response.status === 404) throw new Error(`Model "${model}" not found. Check the model name in Settings → API Keys.`)
    if (response.status === 429) throw new Error('OpenAI rate limit or quota exceeded. Try again shortly.')
    throw new Error(reason ? `OpenAI error: ${reason}` : `OpenAI request failed (${response.status}).`)
  }

  const data = await response.json()
  const content = data.choices?.[0]?.message?.content
  if (!content) throw new Error('Empty response from OpenAI')
  return content
}

export async function callAiCompletion(
  userId: string,
  model: string,
  messages: { role: string; content: string }[],
  options: { maxTokens?: number; temperature?: number; jsonMode?: boolean } = {}
): Promise<string> {
  const gemini = isGeminiModel(model)
  const apiKey = gemini ? await getGeminiKey(userId) : await getOpenAiKey(userId)
  const providerName = gemini ? 'Gemini' : 'OpenAI'

  if (!apiKey) throw new Error(`${providerName} API key not configured`)

  return gemini
    ? callGeminiCompletion(apiKey, model, messages, options)
    : callOpenAiCompletion(apiKey, model, messages, options)
}

function cleanJson(s: string): string {
  // Remove trailing commas before } or ] — common AI mistake
  return s.replace(/,\s*([}\]])/g, '$1')
}

export function parseAiJson(raw: string): Record<string, unknown> {
  // 1. Direct parse
  try { return JSON.parse(raw) } catch { /* fall through */ }

  // 2. Strip markdown code fences (```json ... ``` or ``` ... ```)
  const fenceStripped = raw.replace(/^```(?:json)?\s*/i, '').replace(/\s*```\s*$/, '').trim()
  try { return JSON.parse(fenceStripped) } catch { /* fall through */ }

  // 3. Clean trailing commas and retry
  const cleaned = cleanJson(fenceStripped)
  try { return JSON.parse(cleaned) } catch { /* fall through */ }

  // 4. Extract the first {...} block in case the model added preamble/postamble text
  const match = fenceStripped.match(/\{[\s\S]*\}/)
  if (match) {
    try { return JSON.parse(match[0]) } catch { /* fall through */ }
    try { return JSON.parse(cleanJson(match[0])) } catch { /* fall through */ }
  }

  throw new Error(`Could not parse AI response as JSON. Preview: ${raw.slice(0, 300)}`)
}

export async function testAiConnection(
  userId: string,
  model: string
): Promise<{ success: boolean; message: string; model_count?: number }> {
  const gemini = isGeminiModel(model)
  const apiKey = gemini ? await getGeminiKey(userId) : await getOpenAiKey(userId)
  const providerName = gemini ? 'Gemini' : 'OpenAI'

  if (!apiKey) return { success: false, message: `No ${providerName} API key configured` }

  try {
    let modelCount = 0

    if (gemini) {
      const response = await fetch(`${GEMINI_NATIVE_BASE}/models?key=${apiKey}`)
      if (!response.ok) {
        const isAuth = response.status === 401 || response.status === 403
        return { success: false, message: isAuth ? 'Invalid Gemini key — check your key and try again' : 'Connection failed' }
      }
      const data = await response.json()
      modelCount = Array.isArray(data.models) ? data.models.length : 0
    } else {
      const response = await fetch(`${OPENAI_BASE}/models`, {
        headers: { 'Authorization': `Bearer ${apiKey}` },
      })
      if (!response.ok) {
        const isAuth = response.status === 401
        return { success: false, message: isAuth ? 'Invalid OpenAI key — check your key and try again' : 'Connection failed' }
      }
      const data = await response.json()
      modelCount = data.data?.length ?? 0
    }

    return { success: true, message: `Connected to ${providerName} — ${modelCount} models available`, model_count: modelCount }
  } catch {
    return { success: false, message: `Connection failed — check network or ${providerName} key` }
  }
}
