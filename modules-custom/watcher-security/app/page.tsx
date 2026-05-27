'use client'

import { useEffect, useRef, useState } from 'react'
import { useModuleEnabled } from '@/lib/modules/module-hooks'
import { useToast } from '@/hooks/use-toast'
import { cn } from '@/lib/utils'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Badge } from '@/components/ui/badge'
import {
  Shield, Loader2, CheckCircle2, AlertTriangle, BookOpen,
  FileSearch, TrendingUp, Activity,
} from 'lucide-react'
import { useWatcherSettings, useUpdateWatcherSettings, useWatcherIncidents, useWatcherEvidence } from '../hooks/use-watcher-security'
import type { SeverityLevel, IncidentStatus } from '../types'
import { ATTACK_TYPE_LABELS } from '../lib/playbooks'

const NIST_TIERS = [
  { value: '1', label: 'Tier 1 — Partial', description: 'Limited cybersecurity practices, ad-hoc responses' },
  { value: '2', label: 'Tier 2 — Risk Informed', description: 'Risk-aware but not organization-wide' },
  { value: '3', label: 'Tier 3 — Repeatable', description: 'Formally approved policies and practices' },
  { value: '4', label: 'Tier 4 — Adaptive', description: 'Continuously improving, adaptive practices' },
]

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

type OnboardingFields = {
  organizationName: string
  nistTier: string
  primaryContactName: string
  primaryContactEmail: string
}

type FieldErrors = Partial<Record<keyof OnboardingFields, string>>

function validateOnboarding(form: OnboardingFields): FieldErrors {
  const errors: FieldErrors = {}
  if (!form.organizationName.trim()) errors.organizationName = 'Organization name is required'
  else if (form.organizationName.length > 200) errors.organizationName = 'Must be 200 characters or fewer'
  if (!form.nistTier) errors.nistTier = 'Please select your current NIST CSF Tier'
  if (form.primaryContactName.length > 200) errors.primaryContactName = 'Must be 200 characters or fewer'
  if (form.primaryContactEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.primaryContactEmail)) {
    errors.primaryContactEmail = 'Must be a valid email address'
  }
  return errors
}

export default function WatcherSecurityPage() {
  const { toast } = useToast()
  const { enabled: quotesEnabled, loading: quotesLoading } = useModuleEnabled('quotes')
  const [randomQuote, setRandomQuote] = useState<{ quote: string; author?: string } | null>(null)

  const { data: settings, isLoading: settingsLoading } = useWatcherSettings()
  const updateSettings = useUpdateWatcherSettings()
  const { data: incidents = [] } = useWatcherIncidents()
  const { data: evidence = [] } = useWatcherEvidence()

  const [form, setForm] = useState<OnboardingFields>({
    organizationName: '',
    nistTier: '',
    primaryContactName: '',
    primaryContactEmail: '',
  })
  const [errors, setErrors] = useState<FieldErrors>({})
  const [justSaved, setJustSaved] = useState(false)
  const transitionTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const hydrated = useRef(false)

  useEffect(() => {
    if (settings && !hydrated.current) {
      setForm({
        organizationName: settings.organizationName ?? '',
        nistTier: settings.nistTier ? String(settings.nistTier) : '',
        primaryContactName: settings.primaryContactName ?? '',
        primaryContactEmail: settings.primaryContactEmail ?? '',
      })
      hydrated.current = true
    }
  }, [settings])

  useEffect(() => () => {
    if (transitionTimer.current) clearTimeout(transitionTimer.current)
  }, [])

  useEffect(() => {
    if (!quotesEnabled || quotesLoading) return
    let cancelled = false
    fetch('/api/modules/quotes/quotes')
      .then((res) => (res.ok ? res.json() : []))
      .then((quotes) => {
        if (!cancelled && quotes.length > 0) {
          setRandomQuote(quotes[Math.floor(Math.random() * quotes.length)])
        }
      })
      .catch(() => {})
    return () => { cancelled = true }
  }, [quotesEnabled, quotesLoading])

  const updateField = (field: keyof OnboardingFields, value: string) => {
    setForm((prev) => ({ ...prev, [field]: value }))
    if (errors[field]) setErrors((prev) => { const next = { ...prev }; delete next[field]; return next })
  }

  const handleSetup = () => {
    const fieldErrors = validateOnboarding(form)
    setErrors(fieldErrors)
    if (Object.keys(fieldErrors).length > 0) return

    updateSettings.mutate(
      {
        onboardingCompleted: true,
        organizationName: form.organizationName.trim(),
        nistTier: Number(form.nistTier) as 1 | 2 | 3 | 4,
        primaryContactName: form.primaryContactName.trim() || undefined,
        primaryContactEmail: form.primaryContactEmail.trim() || undefined,
      },
      {
        onSuccess: () => {
          setJustSaved(true)
          toast({ title: 'Setup complete', description: 'Watcher Security is ready.' })
          transitionTimer.current = setTimeout(() => setJustSaved(false), 1200)
        },
        onError: (err) => {
          const message = err instanceof Error ? err.message : 'Please try again.'
          toast({ variant: 'destructive', title: 'Failed to save settings', description: message })
        },
      },
    )
  }

  if (settingsLoading) {
    return (
      <div className="flex items-center justify-center h-96">
        <Loader2 className="w-8 h-8 animate-spin text-muted-foreground" />
      </div>
    )
  }

  if (!settings?.onboardingCompleted) {
    return (
      <div className="p-6 max-w-lg mx-auto">
        <Card>
          <CardHeader className="text-center">
            <div className="w-16 h-16 bg-primary/10 rounded-full flex items-center justify-center mx-auto mb-4">
              <Shield className="w-8 h-8 text-primary" />
            </div>
            <CardTitle className="text-2xl">Welcome to Watcher Security</CardTitle>
            <CardDescription>
              Your NIST-based Incident Response platform. Let&apos;s configure your organization profile to get started.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="organizationName">Organization Name *</Label>
              <Input
                id="organizationName"
                value={form.organizationName}
                onChange={(e) => updateField('organizationName', e.target.value)}
                placeholder="Acme Corp"
                maxLength={200}
                disabled={updateSettings.isPending}
                className={cn(errors.organizationName && 'border-red-500 focus-visible:ring-red-500')}
              />
              {errors.organizationName && <p className="text-xs text-red-500">{errors.organizationName}</p>}
            </div>

            <div className="space-y-2">
              <Label htmlFor="nistTier">Current NIST CSF Tier *</Label>
              <Select value={form.nistTier} onValueChange={(v) => updateField('nistTier', v)} disabled={updateSettings.isPending}>
                <SelectTrigger
                  id="nistTier"
                  className={cn(errors.nistTier && 'border-red-500 ring-red-500')}
                >
                  <SelectValue placeholder="Select your security posture tier" />
                </SelectTrigger>
                <SelectContent>
                  {NIST_TIERS.map((t) => (
                    <SelectItem key={t.value} value={t.value}>
                      <div>
                        <div className="font-medium">{t.label}</div>
                        <div className="text-xs text-muted-foreground">{t.description}</div>
                      </div>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {errors.nistTier && <p className="text-xs text-red-500">{errors.nistTier}</p>}
            </div>

            <div className="space-y-2">
              <Label htmlFor="primaryContactName">Primary IR Contact Name</Label>
              <Input
                id="primaryContactName"
                value={form.primaryContactName}
                onChange={(e) => updateField('primaryContactName', e.target.value)}
                placeholder="Jane Smith"
                maxLength={200}
                disabled={updateSettings.isPending}
                className={cn(errors.primaryContactName && 'border-red-500 focus-visible:ring-red-500')}
              />
              {errors.primaryContactName && <p className="text-xs text-red-500">{errors.primaryContactName}</p>}
            </div>

            <div className="space-y-2">
              <Label htmlFor="primaryContactEmail">Primary IR Contact Email</Label>
              <Input
                id="primaryContactEmail"
                type="email"
                value={form.primaryContactEmail}
                onChange={(e) => updateField('primaryContactEmail', e.target.value)}
                placeholder="security@acmecorp.com"
                maxLength={254}
                disabled={updateSettings.isPending}
                className={cn(errors.primaryContactEmail && 'border-red-500 focus-visible:ring-red-500')}
              />
              {errors.primaryContactEmail && <p className="text-xs text-red-500">{errors.primaryContactEmail}</p>}
            </div>

            <Button
              className="w-full"
              onClick={handleSetup}
              disabled={updateSettings.isPending || justSaved}
            >
              {updateSettings.isPending ? (
                <><Loader2 className="w-4 h-4 animate-spin mr-2" />Saving...</>
              ) : justSaved ? (
                <><CheckCircle2 className="w-4 h-4 mr-2 text-green-600" />Saved!</>
              ) : (
                'Get Started'
              )}
            </Button>
          </CardContent>
        </Card>
      </div>
    )
  }

  // Main overview dashboard
  const openIncidents = incidents.filter((i) => i.status === 'open')
  const criticalIncidents = incidents.filter((i) => i.severity_level === 'critical')
  const recentIncidents = incidents.slice(0, 5)

  const tierLabel = settings.nistTier
    ? NIST_TIERS.find((t) => t.value === String(settings.nistTier))?.label ?? `Tier ${settings.nistTier}`
    : null

  return (
    <div className="p-6 space-y-6">
      <div>
        <h1 className="text-4xl font-medium">Watcher Security</h1>
        {quotesEnabled && randomQuote && (
          <p className="text-sm text-[#aa2020] mt-1">{randomQuote.quote}</p>
        )}
        {settings.organizationName && (
          <p className="text-muted-foreground mt-1">{settings.organizationName}</p>
        )}
      </div>

      {/* NIST Tier + Contact */}
      <div className="flex flex-wrap gap-3">
        {tierLabel && (
          <Badge variant="outline" className="px-3 py-1 text-sm">
            <Shield className="w-3.5 h-3.5 mr-1.5" />
            {tierLabel}
          </Badge>
        )}
        {settings.primaryContactName && (
          <Badge variant="outline" className="px-3 py-1 text-sm">
            IR Lead: {settings.primaryContactName}
          </Badge>
        )}
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <Card>
          <CardContent className="pt-4">
            <div className="text-3xl font-semibold text-red-600">{openIncidents.length}</div>
            <p className="text-xs text-muted-foreground mt-1">Open Incidents</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4">
            <div className="text-3xl font-semibold text-orange-600">{criticalIncidents.length}</div>
            <p className="text-xs text-muted-foreground mt-1">Critical Severity</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4">
            <div className="text-3xl font-semibold">{incidents.length}</div>
            <p className="text-xs text-muted-foreground mt-1">Total Incidents</p>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4">
            <div className="text-3xl font-semibold">{evidence.length}</div>
            <p className="text-xs text-muted-foreground mt-1">Evidence Entries</p>
          </CardContent>
        </Card>
      </div>

      {/* Quick actions */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <Card className="hover:shadow-md transition-shadow cursor-pointer" onClick={() => window.location.href = '/watcher-security/triage'}>
          <CardContent className="pt-4 flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-orange-500 mt-0.5 shrink-0" />
            <div>
              <p className="font-medium text-sm">Triage Incident</p>
              <p className="text-xs text-muted-foreground">Log and track a new security incident</p>
            </div>
          </CardContent>
        </Card>
        <Card className="hover:shadow-md transition-shadow cursor-pointer" onClick={() => window.location.href = '/watcher-security/playbooks'}>
          <CardContent className="pt-4 flex items-start gap-3">
            <BookOpen className="w-5 h-5 text-blue-500 mt-0.5 shrink-0" />
            <div>
              <p className="font-medium text-sm">Browse Playbooks</p>
              <p className="text-xs text-muted-foreground">NIST-aligned response playbooks</p>
            </div>
          </CardContent>
        </Card>
        <Card className="hover:shadow-md transition-shadow cursor-pointer" onClick={() => window.location.href = '/watcher-security/evidence'}>
          <CardContent className="pt-4 flex items-start gap-3">
            <FileSearch className="w-5 h-5 text-green-500 mt-0.5 shrink-0" />
            <div>
              <p className="font-medium text-sm">Evidence Log</p>
              <p className="text-xs text-muted-foreground">Centralize forensic evidence</p>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Recent incidents */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between pb-3">
          <CardTitle className="text-base font-medium">
            <Activity className="w-4 h-4 inline mr-2" />
            Recent Incidents
          </CardTitle>
          <Button variant="ghost" size="sm" onClick={() => window.location.href = '/watcher-security/triage'}>
            View all
          </Button>
        </CardHeader>
        <CardContent>
          {recentIncidents.length === 0 ? (
            <div className="text-center py-8 text-muted-foreground">
              <Shield className="w-10 h-10 mx-auto mb-2 opacity-30" />
              <p className="text-sm">No incidents yet. Use Triage to log your first incident.</p>
            </div>
          ) : (
            <div className="space-y-2">
              {recentIncidents.map((incident) => (
                <div
                  key={incident.id}
                  className="flex items-center justify-between p-3 rounded-lg border hover:bg-accent/50 transition-colors cursor-pointer"
                  onClick={() => window.location.href = '/watcher-security/triage'}
                >
                  <div className="flex-1 min-w-0">
                    <p className="font-medium text-sm truncate">{incident.title}</p>
                    <p className="text-xs text-muted-foreground">
                      {ATTACK_TYPE_LABELS[incident.attack_type as keyof typeof ATTACK_TYPE_LABELS] ?? incident.attack_type}
                      {' · '}
                      {new Date(incident.created_at).toLocaleDateString()}
                    </p>
                  </div>
                  <div className="flex gap-1.5 ml-3 shrink-0">
                    <Badge className={`text-xs ${SEVERITY_COLORS[incident.severity_level]}`}>
                      {incident.severity_level}
                    </Badge>
                    <Badge className={`text-xs ${STATUS_COLORS[incident.status]}`}>
                      {incident.status}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Severity breakdown */}
      {incidents.length > 0 && (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-base font-medium">
              <TrendingUp className="w-4 h-4 inline mr-2" />
              Severity Breakdown
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-4 gap-3">
              {(['critical', 'high', 'medium', 'low'] as SeverityLevel[]).map((level) => {
                const count = incidents.filter((i) => i.severity_level === level).length
                return (
                  <div key={level} className="text-center">
                    <Badge className={`w-full justify-center py-1 ${SEVERITY_COLORS[level]}`}>
                      {level}
                    </Badge>
                    <div className="text-xl font-semibold mt-1">{count}</div>
                  </div>
                )
              })}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  )
}
