import { NextRequest, NextResponse } from 'next/server'
import { getAuthenticatedUser } from '@/lib/auth-helpers'
import { createErrorResponse } from '@/lib/api-helpers'
import { WatcherAnalyticsSchema } from '@/modules/watcher-security/lib/validation'
import { registry } from '@/lib/openapi/registry'
import { DEFAULT_SECURITY, ErrorResponseSchema, InternalServerErrorResponse } from '@/lib/openapi/common'
import { watcherIncidents } from '@/lib/db/schema'
import { eq } from 'drizzle-orm'
import type { StatusHistoryEntry } from '@/modules/watcher-security/types'

registry.registerPath({
  method: 'get',
  path: '/api/modules/watcher-security/analytics',
  operationId: 'getWatcherAnalytics',
  summary: 'Aggregate incident analytics (counts, trends, MTTR)',
  tags: ['watcher-security'],
  security: DEFAULT_SECURITY,
  responses: {
    200: { description: 'Analytics data', content: { 'application/json': { schema: WatcherAnalyticsSchema } } },
    401: { description: 'Unauthorized', content: { 'application/json': { schema: ErrorResponseSchema } } },
    500: InternalServerErrorResponse,
  },
})

export async function GET(request: NextRequest) {
  try {
    const { user, withRLS } = await getAuthenticatedUser()
    if (!user || !withRLS) return createErrorResponse('Unauthorized', 401)

    const rawMonths = Number(request.nextUrl.searchParams.get('months') ?? '6')
    const months = [3, 6, 12].includes(rawMonths) ? rawMonths : 6

    const incidents = await withRLS((db) =>
      db.select().from(watcherIncidents)
        .where(eq(watcherIncidents.userId, user.id))
    )

    const attack_type_counts: Record<string, number> = {}
    const severity_counts: Record<string, number> = {}
    const status_counts: Record<string, number> = {}
    const monthly_counts_map: Record<string, number> = {}
    const containTimes: number[] = []

    const now = new Date()
    for (let i = months - 1; i >= 0; i--) {
      const d = new Date(now.getFullYear(), now.getMonth() - i, 1)
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`
      monthly_counts_map[key] = 0
    }

    for (const inc of incidents) {
      attack_type_counts[inc.attackType] = (attack_type_counts[inc.attackType] ?? 0) + 1
      severity_counts[inc.severityLevel] = (severity_counts[inc.severityLevel] ?? 0) + 1
      status_counts[inc.status] = (status_counts[inc.status] ?? 0) + 1

      const monthKey = inc.createdAt.slice(0, 7)
      if (monthKey in monthly_counts_map) {
        monthly_counts_map[monthKey]++
      }

      const history = (inc.statusHistory as StatusHistoryEntry[] | null) ?? []
      const containedEntry = history.find((e) => e.status === 'contained')
      if (containedEntry) {
        const created = new Date(inc.createdAt).getTime()
        const contained = new Date(containedEntry.at).getTime()
        const hours = (contained - created) / (1000 * 60 * 60)
        if (hours >= 0) containTimes.push(hours)
      }
    }

    const mean_time_to_contain_hours = containTimes.length > 0
      ? Math.round((containTimes.reduce((a, b) => a + b, 0) / containTimes.length) * 10) / 10
      : null

    const monthly_counts = Object.entries(monthly_counts_map).map(([month, count]) => ({ month, count }))

    return NextResponse.json({
      total_incidents: incidents.length,
      open_incidents: status_counts['open'] ?? 0,
      critical_incidents: severity_counts['critical'] ?? 0,
      attack_type_counts,
      severity_counts,
      status_counts,
      monthly_counts,
      mean_time_to_contain_hours,
    })
  } catch (error) {
    console.error('GET /api/modules/watcher-security/analytics error:', error instanceof Error ? error.message : error)
    return createErrorResponse('Internal server error', 500)
  }
}
