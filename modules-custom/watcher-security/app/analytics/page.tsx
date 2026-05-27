'use client'

import { useState } from 'react'
import { useToast } from '@/hooks/use-toast'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Label } from '@/components/ui/label'
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter,
} from '@/components/ui/dialog'
import { Loader2, BarChart2, TrendingUp, Shield, Plus, Bell } from 'lucide-react'
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, RadarChart, Radar, PolarGrid, PolarAngleAxis, LineChart, Line,
} from 'recharts'
import {
  useWatcherAnalytics,
  useWatcherNistScores,
  useCreateWatcherNistScore,
  useWatcherSettings,
} from '@/modules/watcher-security/hooks/use-watcher-security'
import { ATTACK_TYPE_LABELS } from '@/modules/watcher-security/lib/playbooks'
import type { AttackType, CreateNistScoreRequest } from '@/modules/watcher-security/types'

const SEVERITY_COLORS: Record<string, string> = {
  low: '#3b82f6',
  medium: '#eab308',
  high: '#f97316',
  critical: '#ef4444',
}

const STATUS_COLORS: Record<string, string> = {
  open: '#ef4444',
  contained: '#f97316',
  eradicated: '#eab308',
  recovered: '#3b82f6',
  closed: '#22c55e',
}

const NIST_FUNCTIONS = [
  { key: 'identify_score' as const, label: 'Identify', color: '#6366f1' },
  { key: 'protect_score' as const, label: 'Protect', color: '#22c55e' },
  { key: 'detect_score' as const, label: 'Detect', color: '#f97316' },
  { key: 'respond_score' as const, label: 'Respond', color: '#ef4444' },
  { key: 'recover_score' as const, label: 'Recover', color: '#3b82f6' },
]

const EMPTY_SCORE: CreateNistScoreRequest = {
  identify_score: 3,
  protect_score: 3,
  detect_score: 3,
  respond_score: 3,
  recover_score: 3,
}

const DEFAULT_MTTR = { critical: 4, high: 24, medium: 72, low: 168 }

export default function AnalyticsPage() {
  const { toast } = useToast()
  const { data: settings } = useWatcherSettings()

  const rollingMonths = settings?.analyticsRollingMonths ?? 6
  const hiddenSections = settings?.analyticsHiddenSections ?? []
  const nistReminderFrequency = settings?.nistReminderFrequency ?? 'quarterly'
  const mttrTargets = { ...DEFAULT_MTTR, ...settings?.mttrTargets }

  const { data: analytics, isLoading: analyticsLoading } = useWatcherAnalytics(rollingMonths)
  const { data: nistScores = [], isLoading: scoresLoading } = useWatcherNistScores()
  const createScore = useCreateWatcherNistScore()

  const [dialogOpen, setDialogOpen] = useState(false)
  const [scoreForm, setScoreForm] = useState<CreateNistScoreRequest>(EMPTY_SCORE)

  const latestScore = nistScores[0]

  const showNistReminder = (() => {
    if (nistReminderFrequency === 'never') return false
    if (!latestScore) return true
    const daysSinceLastAssessment = (Date.now() - new Date(latestScore.created_at).getTime()) / 86_400_000
    return nistReminderFrequency === 'monthly' ? daysSinceLastAssessment > 30 : daysSinceLastAssessment > 90
  })()

  const attackTypeData = analytics
    ? Object.entries(analytics.attack_type_counts)
        .map(([type, count]) => ({ name: ATTACK_TYPE_LABELS[type as AttackType] ?? type, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 8)
    : []

  const severityData = analytics
    ? Object.entries(analytics.severity_counts).map(([name, value]) => ({ name, value }))
    : []

  const statusData = analytics
    ? Object.entries(analytics.status_counts).map(([name, value]) => ({ name, value }))
    : []

  const nistRadarData = NIST_FUNCTIONS.map((fn) => ({
    subject: fn.label,
    score: latestScore ? (latestScore[fn.key] ?? 0) : 0,
    fullMark: 5,
  }))

  const handleSaveScore = () => {
    createScore.mutate(scoreForm, {
      onSuccess: () => {
        setDialogOpen(false)
        toast({ title: 'Assessment saved', description: 'NIST CSF scores recorded.' })
      },
      onError: (err) => {
        toast({ variant: 'destructive', title: 'Failed to save scores', description: err.message })
      },
    })
  }

  const isLoading = analyticsLoading || scoresLoading

  return (
    <div className="p-6 space-y-6">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-4xl font-medium">Analytics</h1>
          <p className="text-muted-foreground mt-1">Incident trends, severity distribution, and NIST CSF posture</p>
        </div>
        <Button onClick={() => setDialogOpen(true)}>
          <Plus className="w-4 h-4 mr-2" />
          Record NIST Assessment
        </Button>
      </div>

      {showNistReminder && (
        <div className="flex items-start gap-3 rounded-lg border border-yellow-400/50 bg-yellow-50 px-4 py-3 text-yellow-800 dark:bg-yellow-950/30 dark:text-yellow-300 dark:border-yellow-600/50">
          <Bell className="w-4 h-4 mt-0.5 shrink-0" />
          <div className="text-sm">
            <span className="font-medium">NIST CSF Assessment Due — </span>
            {latestScore
              ? `Your last self-assessment was on ${new Date(latestScore.created_at).toLocaleDateString()}. Consider recording a new one.`
              : 'No assessments recorded yet. Click "Record NIST Assessment" to get started.'}
            <button
              type="button"
              className="ml-3 underline underline-offset-2 opacity-70 hover:opacity-100"
              onClick={() => setDialogOpen(true)}
            >
              Record now
            </button>
          </div>
        </div>
      )}

      {isLoading ? (
        <div className="flex items-center justify-center py-12">
          <Loader2 className="w-6 h-6 animate-spin text-muted-foreground" />
        </div>
      ) : !analytics ? null : (
        <>
          {/* KPI Row */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <Card>
              <CardContent className="pt-4">
                <p className="text-xs text-muted-foreground">Total Incidents</p>
                <p className="text-3xl font-bold mt-1">{analytics.total_incidents}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4">
                <p className="text-xs text-muted-foreground">Open</p>
                <p className="text-3xl font-bold mt-1 text-red-500">{analytics.open_incidents}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4">
                <p className="text-xs text-muted-foreground">Critical</p>
                <p className="text-3xl font-bold mt-1 text-orange-500">{analytics.critical_incidents}</p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="pt-4">
                <p className="text-xs text-muted-foreground">Avg Time to Contain</p>
                <p className="text-3xl font-bold mt-1">
                  {analytics.mean_time_to_contain_hours !== null
                    ? `${analytics.mean_time_to_contain_hours}h`
                    : '—'}
                </p>
                <p className="text-xs text-muted-foreground mt-1">
                  targets: <span className="text-red-500">{mttrTargets.critical}h</span>{' '}
                  <span className="text-orange-500">{mttrTargets.high}h</span>{' '}
                  <span className="text-yellow-500">{mttrTargets.medium}h</span>{' '}
                  <span className="text-blue-500">{mttrTargets.low}h</span>
                </p>
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Monthly trend */}
            {!hiddenSections.includes('monthly-trend') && (
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm flex items-center gap-2">
                    <TrendingUp className="w-4 h-4" />
                    Incidents — Last {rollingMonths} Months
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <ResponsiveContainer width="100%" height={200}>
                    <LineChart data={analytics.monthly_counts}>
                      <CartesianGrid strokeDasharray="3 3" className="stroke-muted" />
                      <XAxis dataKey="month" tick={{ fontSize: 11 }} />
                      <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                      <Tooltip />
                      <Line type="monotone" dataKey="count" stroke="#6366f1" strokeWidth={2} dot />
                    </LineChart>
                  </ResponsiveContainer>
                </CardContent>
              </Card>
            )}

            {/* Attack type frequency */}
            {!hiddenSections.includes('attack-types') && (
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm flex items-center gap-2">
                    <BarChart2 className="w-4 h-4" />
                    Top Attack Types
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <ResponsiveContainer width="100%" height={200}>
                    <BarChart data={attackTypeData} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" className="stroke-muted" />
                      <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                      <YAxis dataKey="name" type="category" width={110} tick={{ fontSize: 10 }} />
                      <Tooltip />
                      <Bar dataKey="count" fill="#6366f1" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </CardContent>
              </Card>
            )}

            {/* Severity distribution */}
            {!hiddenSections.includes('severity-distribution') && (
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">Severity Distribution</CardTitle>
                </CardHeader>
                <CardContent className="flex items-center gap-4">
                  <ResponsiveContainer width={160} height={160}>
                    <PieChart>
                      <Pie data={severityData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={70}>
                        {severityData.map((entry) => (
                          <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] ?? '#94a3b8'} />
                        ))}
                      </Pie>
                      <Tooltip />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="space-y-2">
                    {severityData.map((entry) => (
                      <div key={entry.name} className="flex items-center gap-2 text-sm">
                        <div className="w-3 h-3 rounded-full shrink-0" style={{ backgroundColor: SEVERITY_COLORS[entry.name] ?? '#94a3b8' }} />
                        <span className="capitalize">{entry.name}</span>
                        <span className="text-muted-foreground ml-auto">{entry.value}</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}

            {/* NIST CSF Radar */}
            {!hiddenSections.includes('nist-radar') && (
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm flex items-center gap-2">
                    <Shield className="w-4 h-4" />
                    NIST CSF Posture
                    {latestScore && (
                      <Badge variant="outline" className="text-xs font-normal ml-auto">
                        {new Date(latestScore.created_at).toLocaleDateString()}
                      </Badge>
                    )}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  {!latestScore ? (
                    <div className="text-center py-8 text-muted-foreground text-sm">
                      <Shield className="w-8 h-8 mx-auto mb-2 opacity-30" />
                      <p>No assessments recorded yet.</p>
                      <Button variant="outline" size="sm" className="mt-3" onClick={() => setDialogOpen(true)}>
                        Record First Assessment
                      </Button>
                    </div>
                  ) : (
                    <ResponsiveContainer width="100%" height={200}>
                      <RadarChart data={nistRadarData}>
                        <PolarGrid />
                        <PolarAngleAxis dataKey="subject" tick={{ fontSize: 11 }} />
                        <Radar name="Score" dataKey="score" stroke="#6366f1" fill="#6366f1" fillOpacity={0.25} />
                        <Tooltip formatter={(v) => [`${v}/5`, 'Score']} />
                      </RadarChart>
                    </ResponsiveContainer>
                  )}
                </CardContent>
              </Card>
            )}
          </div>

          {/* Status breakdown */}
          {!hiddenSections.includes('status-breakdown') && statusData.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">Incident Status Breakdown</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex flex-wrap gap-4">
                  {statusData.map((s) => (
                    <div key={s.name} className="flex items-center gap-2">
                      <div className="w-3 h-3 rounded-full" style={{ backgroundColor: STATUS_COLORS[s.name] ?? '#94a3b8' }} />
                      <span className="text-sm capitalize">{s.name}</span>
                      <span className="text-sm font-medium">{s.value}</span>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          )}

          {/* NIST Score History */}
          {!hiddenSections.includes('nist-history') && nistScores.length > 1 && (
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">NIST CSF Score History</CardTitle>
              </CardHeader>
              <CardContent>
                <ResponsiveContainer width="100%" height={220}>
                  <LineChart data={[...nistScores].reverse().map((s) => ({
                    date: new Date(s.created_at).toLocaleDateString(),
                    Identify: s.identify_score,
                    Protect: s.protect_score,
                    Detect: s.detect_score,
                    Respond: s.respond_score,
                    Recover: s.recover_score,
                  }))}>
                    <CartesianGrid strokeDasharray="3 3" className="stroke-muted" />
                    <XAxis dataKey="date" tick={{ fontSize: 10 }} />
                    <YAxis domain={[0, 5]} ticks={[1, 2, 3, 4, 5]} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    {NIST_FUNCTIONS.map((fn) => (
                      <Line key={fn.key} type="monotone" dataKey={fn.label} stroke={fn.color} strokeWidth={2} dot />
                    ))}
                  </LineChart>
                </ResponsiveContainer>
              </CardContent>
            </Card>
          )}
        </>
      )}

      {/* Record NIST Assessment Dialog */}
      <Dialog open={dialogOpen} onOpenChange={(open) => { if (!createScore.isPending) setDialogOpen(open) }}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Shield className="w-5 h-5 text-indigo-500" />
              NIST CSF Self-Assessment
            </DialogTitle>
          </DialogHeader>

          <div className="space-y-4 py-2">
            <p className="text-sm text-muted-foreground">Rate your organization&apos;s maturity in each NIST CSF function (1 = ad-hoc, 5 = optimized).</p>
            {NIST_FUNCTIONS.map((fn) => (
              <div key={fn.key} className="flex items-center justify-between gap-4">
                <Label className="text-sm w-20 shrink-0">{fn.label}</Label>
                <Select
                  value={String(scoreForm[fn.key] ?? 3)}
                  onValueChange={(v) => setScoreForm((prev) => ({ ...prev, [fn.key]: Number(v) }))}
                  disabled={createScore.isPending}
                >
                  <SelectTrigger className="w-36">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="1">1 — Ad-hoc</SelectItem>
                    <SelectItem value="2">2 — Developing</SelectItem>
                    <SelectItem value="3">3 — Defined</SelectItem>
                    <SelectItem value="4">4 — Managed</SelectItem>
                    <SelectItem value="5">5 — Optimized</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            ))}
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)} disabled={createScore.isPending}>
              Cancel
            </Button>
            <Button onClick={handleSaveScore} disabled={createScore.isPending}>
              {createScore.isPending ? <><Loader2 className="w-4 h-4 animate-spin mr-2" />Saving...</> : 'Save Assessment'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
