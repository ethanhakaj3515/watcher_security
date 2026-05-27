'use client'

import { useState } from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Shield, AlertTriangle, Loader2, AlertCircle } from 'lucide-react'
import { useWatcherIncidents, useWatcherEvidence, useWatcherSettings } from '../hooks/use-watcher-security'
import type { IncidentStatus, SeverityLevel } from '../types'
import { ATTACK_TYPE_LABELS } from '../lib/playbooks'

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  low: 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200',
  medium: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200',
  high: 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200',
  critical: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200',
}

const STATUS_COLORS: Record<IncidentStatus, string> = {
  open: 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200',
  contained: 'bg-orange-100 text-orange-800 dark:bg-orange-900 dark:text-orange-200',
  eradicated: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900 dark:text-yellow-200',
  recovered: 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200',
  closed: 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200',
}

const NIST_TIER_LABELS: Record<number, string> = {
  1: 'Tier 1 — Partial',
  2: 'Tier 2 — Risk Informed',
  3: 'Tier 3 — Repeatable',
  4: 'Tier 4 — Adaptive',
}

export function WatcherSecurityWidget() {
  const [statusFilter, setStatusFilter] = useState<string>('all')

  const { data: incidents = [], isLoading: incidentsLoading, isError: incidentsError } = useWatcherIncidents()
  const { data: evidence = [], isLoading: evidenceLoading } = useWatcherEvidence()
  const { data: settings } = useWatcherSettings()

  const isLoading = incidentsLoading || evidenceLoading

  const filtered = statusFilter === 'all'
    ? incidents
    : incidents.filter((i) => i.status === statusFilter)

  const recentIncidents = filtered.slice(0, 5)
  const recentEvidence = evidence.slice(0, 3)

  const openCount = incidents.filter((i) => i.status === 'open').length
  const criticalCount = incidents.filter((i) => i.severity_level === 'critical').length
  const highCount = incidents.filter((i) => i.severity_level === 'high').length

  if (isLoading) {
    return (
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
          <CardTitle className="text-sm font-medium">Watcher Security</CardTitle>
          <Shield className="h-4 w-4 text-muted-foreground" />
        </CardHeader>
        <CardContent>
          <div className="flex items-center justify-center py-8">
            <Loader2 className="w-5 h-5 animate-spin text-muted-foreground" />
          </div>
        </CardContent>
      </Card>
    )
  }

  if (incidentsError) {
    return (
      <Card className="border-red-200">
        <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
          <CardTitle className="text-sm font-medium">Watcher Security</CardTitle>
          <AlertCircle className="h-4 w-4 text-red-600" />
        </CardHeader>
        <CardContent>
          <p className="text-xs text-red-600">Failed to load incident data</p>
        </CardContent>
      </Card>
    )
  }

  return (
    <Card className="hover:shadow-md transition-shadow">
      <CardHeader className="pb-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-blue-600" />
            <CardTitle className="text-base font-medium">Watcher Security</CardTitle>
          </div>
          {settings?.nistTier && (
            <Badge variant="outline" className="text-xs font-normal">
              {NIST_TIER_LABELS[settings.nistTier]}
            </Badge>
          )}
        </div>
        {settings?.organizationName && (
          <p className="text-xs text-muted-foreground">{settings.organizationName}</p>
        )}
      </CardHeader>

      <CardContent className="space-y-4">
        {/* Summary stats */}
        <div className="grid grid-cols-3 gap-3">
          <div className="text-center">
            <div className="text-2xl font-semibold text-red-600">{openCount}</div>
            <p className="text-xs text-muted-foreground">Open</p>
          </div>
          <div className="text-center">
            <div className="text-2xl font-semibold text-orange-600">{criticalCount}</div>
            <p className="text-xs text-muted-foreground">Critical</p>
          </div>
          <div className="text-center">
            <div className="text-2xl font-semibold">{incidents.length}</div>
            <p className="text-xs text-muted-foreground">Total</p>
          </div>
        </div>

        {/* Filter */}
        <div className="flex items-center gap-2">
          <AlertTriangle className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger className="h-7 text-xs">
              <SelectValue placeholder="Filter by status" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All Incidents</SelectItem>
              <SelectItem value="open">Open</SelectItem>
              <SelectItem value="contained">Contained</SelectItem>
              <SelectItem value="eradicated">Eradicated</SelectItem>
              <SelectItem value="recovered">Recovered</SelectItem>
              <SelectItem value="closed">Closed</SelectItem>
            </SelectContent>
          </Select>
        </div>

        {/* Recent incidents */}
        {recentIncidents.length === 0 ? (
          <p className="text-xs text-muted-foreground text-center py-2">No incidents found</p>
        ) : (
          <div className="space-y-2">
            {recentIncidents.map((incident) => (
              <div key={incident.id} className="flex items-center justify-between gap-2 p-2 rounded-md bg-muted/40">
                <div className="flex-1 min-w-0">
                  <p className="text-xs font-medium truncate">{incident.title}</p>
                  <p className="text-xs text-muted-foreground">
                    {ATTACK_TYPE_LABELS[incident.attack_type as keyof typeof ATTACK_TYPE_LABELS] ?? incident.attack_type}
                  </p>
                </div>
                <div className="flex gap-1 shrink-0">
                  <Badge className={`text-[10px] px-1.5 py-0 ${SEVERITY_COLORS[incident.severity_level]}`}>
                    {incident.severity_level}
                  </Badge>
                  <Badge className={`text-[10px] px-1.5 py-0 ${STATUS_COLORS[incident.status]}`}>
                    {incident.status}
                  </Badge>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Recent evidence */}
        {recentEvidence.length > 0 && (
          <div className="border-t pt-3">
            <p className="text-xs font-medium text-muted-foreground mb-2">Recent Evidence</p>
            <div className="space-y-1">
              {recentEvidence.map((ev) => (
                <div key={ev.id} className="flex items-center gap-2">
                  <div className="w-1.5 h-1.5 rounded-full bg-blue-500 shrink-0" />
                  <p className="text-xs text-muted-foreground truncate">
                    {ev.evidence_type.replace('_', ' ')} — {ev.notes || ev.content?.slice(0, 40) || ev.file_name || 'No description'}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        <Button
          variant="ghost"
          size="sm"
          className="w-full text-xs"
          onClick={() => window.location.href = '/watcher-security'}
        >
          <Shield className="w-3 h-3 mr-1" />
          Open Watcher Security
        </Button>
      </CardContent>
    </Card>
  )
}
