import { withAdminDb } from '@/lib/db'
import { moduleSettings } from '@/lib/db/schema'
import { eq, and } from 'drizzle-orm'
import { decrypt, isEncrypted } from '@/lib/crypto'

const INTEGRATIONS_MODULE_ID = 'integrations'

export async function getOpenAiKey(userId: string): Promise<string | null> {
  try {
    const rows = await withAdminDb((db) =>
      db.select({ settings: moduleSettings.settings })
        .from(moduleSettings)
        .where(and(
          eq(moduleSettings.userId, userId),
          eq(moduleSettings.moduleId, INTEGRATIONS_MODULE_ID),
        ))
        .limit(1)
    )

    const settings = (rows[0]?.settings ?? {}) as Record<string, unknown>
    const raw = settings['OPENAI_API_KEY']
    if (typeof raw === 'string' && raw.length > 0) {
      return isEncrypted(raw) ? decrypt(raw) : raw
    }
  } catch {
    // fall through to env var
  }

  return process.env.OPENAI_API_KEY ?? null
}
