'use client'

import { useState, useEffect } from 'react'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Button } from '@/components/ui/button'
import { useToast } from '@/hooks/use-toast'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Loader2, Eye, EyeOff, CheckCircle2, XCircle, Zap } from 'lucide-react'
import {
  useWatcherSettings,
  useUpdateWatcherSettings,
  useWatcherApiKeys,
  useUpdateWatcherApiKeys,
  useTestWatcherConnection,
} from '../../hooks/use-watcher-security'
import { ATTACK_TYPE_LABELS } from '../../lib/playbooks'
import type { AttackType, EvidenceType } from '../../types'

const EVIDENCE_TYPE_LABELS: Record<EvidenceType, string> = {
  terminal_output: 'Terminal Output',
  ip_address: 'IP Address / Network',
  file_hash: 'File Hash',
  file_upload: 'File Upload',
  other: 'Other',
}

const NIST_TIERS = [
  { value: 1 as const, label: 'Tier 1', sublabel: 'Partial', description: 'Ad hoc, reactive risk management' },
  { value: 2 as const, label: 'Tier 2', sublabel: 'Risk Informed', description: 'Risk practices approved but not enterprise-wide' },
  { value: 3 as const, label: 'Tier 3', sublabel: 'Repeatable', description: 'Formally approved, consistently applied' },
  { value: 4 as const, label: 'Tier 4', sublabel: 'Adaptive', description: 'Continuously improved based on lessons learned' },
]

export default function WatcherSettingsPage() {
  const { toast } = useToast()

  // ── API Keys state ─────────────────────────────────────────────────────────
  const { data: apiKeysData, isLoading: keysLoading } = useWatcherApiKeys()
  const updateApiKeys = useUpdateWatcherApiKeys()
  const testConnection = useTestWatcherConnection()

  const [newKey, setNewKey] = useState('')
  const [showKey, setShowKey] = useState(false)
  const [newGeminiKey, setNewGeminiKey] = useState('')
  const [showGeminiKey, setShowGeminiKey] = useState(false)
  const [testResult, setTestResult] = useState<{ success: boolean; message: string } | null>(null)
  const [aiModel, setAiModel] = useState<'gpt-4o-mini' | 'gpt-4o' | 'gemini-2.0-flash' | 'gemini-1.5-pro'>('gpt-4o-mini')

  // ── General state ──────────────────────────────────────────────────────────
  const { data: settings, isLoading: settingsLoading } = useWatcherSettings()
  const updateSettings = useUpdateWatcherSettings()

  const [orgName, setOrgName] = useState('')
  const [contactName, setContactName] = useState('')
  const [contactEmail, setContactEmail] = useState('')
  const [nistTier, setNistTier] = useState<1 | 2 | 3 | 4>(1)

  // ── Playbook settings state ────────────────────────────────────────────────
  const [defaultAttackType, setDefaultAttackType] = useState<AttackType | 'none'>('none')
  const [autoLinkPlaybook, setAutoLinkPlaybook] = useState(false)
  const [playbookAiPanelOpen, setPlaybookAiPanelOpen] = useState(false)

  // ── Evidence settings state ────────────────────────────────────────────────
  const [defaultEvidenceType, setDefaultEvidenceType] = useState<string>('terminal_output')
  const [requireIncidentLink, setRequireIncidentLink] = useState(false)
  const [contentWarningThreshold, setContentWarningThreshold] = useState('5000')

  // ── Triage settings state ──────────────────────────────────────────────────
  const [slaCritical, setSlaCritical] = useState('4')
  const [slaHigh, setSlaHigh] = useState('8')
  const [slaMedium, setSlaMedium] = useState('24')
  const [slaLow, setSlaLow] = useState('72')
  const [knownSystemsText, setKnownSystemsText] = useState('')
  const [autoTriage, setAutoTriage] = useState(false)

  // ── Analytics settings state ───────────────────────────────────────────────
  const [analyticsRollingMonths, setAnalyticsRollingMonths] = useState<3 | 6 | 12>(6)
  const [nistReminderFrequency, setNistReminderFrequency] = useState<'never' | 'monthly' | 'quarterly'>('quarterly')
  const [mttrCritical, setMttrCritical] = useState('4')
  const [mttrHigh, setMttrHigh] = useState('24')
  const [mttrMedium, setMttrMedium] = useState('72')
  const [mttrLow, setMttrLow] = useState('168')
  const [hiddenSections, setHiddenSections] = useState<string[]>([])

  useEffect(() => {
    if (settings) {
      setOrgName(settings.organizationName ?? '')
      setContactName(settings.primaryContactName ?? '')
      setContactEmail(settings.primaryContactEmail ?? '')
      setNistTier(settings.nistTier ?? 1)
      setAiModel(settings.aiModel ?? 'gpt-4o-mini')
      setNewKey('')
      setNewGeminiKey('')
      setDefaultEvidenceType(settings.defaultEvidenceType ?? 'terminal_output')
      setRequireIncidentLink(settings.requireIncidentLink ?? false)
      setContentWarningThreshold(String(settings.contentWarningThreshold ?? 5000))
      setDefaultAttackType(settings.defaultPlaybookAttackType ?? 'none')
      setAutoLinkPlaybook(settings.autoLinkPlaybook ?? false)
      setPlaybookAiPanelOpen(settings.playbookAiPanelOpen ?? false)
      setSlaCritical(String(settings.slaTargets?.critical ?? 4))
      setSlaHigh(String(settings.slaTargets?.high ?? 8))
      setSlaMedium(String(settings.slaTargets?.medium ?? 24))
      setSlaLow(String(settings.slaTargets?.low ?? 72))
      setKnownSystemsText((settings.knownSystems ?? []).join('\n'))
      setAutoTriage(settings.autoTriage ?? false)
      setAnalyticsRollingMonths(settings.analyticsRollingMonths ?? 6)
      setNistReminderFrequency(settings.nistReminderFrequency ?? 'quarterly')
      setMttrCritical(String(settings.mttrTargets?.critical ?? 4))
      setMttrHigh(String(settings.mttrTargets?.high ?? 24))
      setMttrMedium(String(settings.mttrTargets?.medium ?? 72))
      setMttrLow(String(settings.mttrTargets?.low ?? 168))
      setHiddenSections(settings.analyticsHiddenSections ?? [])
    }
  }, [settings])

  // ── Handlers ───────────────────────────────────────────────────────────────

  const handleSaveApiKeys = async () => {
    try {
      const update: { openai_api_key?: string; gemini_api_key?: string } = {}
      if (newKey.trim()) update.openai_api_key = newKey.trim()
      if (newGeminiKey.trim()) update.gemini_api_key = newGeminiKey.trim()
      if (Object.keys(update).length > 0) await updateApiKeys.mutateAsync(update)
      await updateSettings.mutateAsync({ aiModel })
      setNewKey('')
      setNewGeminiKey('')
      toast({ title: 'API settings saved' })
      setTestResult(null)
    } catch (e) {
      toast({ title: 'Failed to save', description: (e as Error).message, variant: 'destructive' })
    }
  }

  const handleClearKey = async () => {
    try {
      await updateApiKeys.mutateAsync({ clear_openai_key: true })
      setNewKey('')
      setTestResult(null)
      toast({ title: 'OpenAI key cleared' })
    } catch (e) {
      toast({ title: 'Failed to clear key', description: (e as Error).message, variant: 'destructive' })
    }
  }

  const handleClearGeminiKey = async () => {
    try {
      await updateApiKeys.mutateAsync({ clear_gemini_key: true })
      setNewGeminiKey('')
      setTestResult(null)
      toast({ title: 'Gemini key cleared' })
    } catch (e) {
      toast({ title: 'Failed to clear key', description: (e as Error).message, variant: 'destructive' })
    }
  }

  const handleTestConnection = async () => {
    setTestResult(null)
    try {
      const result = await testConnection.mutateAsync()
      setTestResult(result)
    } catch (e) {
      setTestResult({ success: false, message: (e as Error).message })
    }
  }

  const handleSaveEvidence = async () => {
    try {
      await updateSettings.mutateAsync({
        defaultEvidenceType: defaultEvidenceType as import('../../types').EvidenceType,
        requireIncidentLink,
        contentWarningThreshold: Number(contentWarningThreshold) || 0,
      })
      toast({ title: 'Evidence settings saved' })
    } catch (e) {
      toast({ title: 'Failed to save', description: (e as Error).message, variant: 'destructive' })
    }
  }

  const handleSaveTriage = async () => {
    try {
      const knownSystems = knownSystemsText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean)
        .slice(0, 100)
      await updateSettings.mutateAsync({
        slaTargets: {
          critical: Number(slaCritical) || 4,
          high: Number(slaHigh) || 8,
          medium: Number(slaMedium) || 24,
          low: Number(slaLow) || 72,
        },
        knownSystems,
        autoTriage,
      })
      toast({ title: 'Triage settings saved' })
    } catch (e) {
      toast({ title: 'Failed to save', description: (e as Error).message, variant: 'destructive' })
    }
  }

  const handleSavePlaybookSettings = async () => {
    try {
      await updateSettings.mutateAsync({
        defaultPlaybookAttackType: defaultAttackType === 'none' ? undefined : defaultAttackType,
        autoLinkPlaybook,
        playbookAiPanelOpen,
      })
      toast({ title: 'Playbook settings saved' })
    } catch (e) {
      toast({ title: 'Failed to save', description: (e as Error).message, variant: 'destructive' })
    }
  }

  const handleSaveGeneral = async () => {
    try {
      await updateSettings.mutateAsync({
        organizationName: orgName || undefined,
        primaryContactName: contactName || undefined,
        primaryContactEmail: contactEmail || undefined,
        nistTier,
      })
      toast({ title: 'General settings saved' })
    } catch (e) {
      toast({ title: 'Failed to save', description: (e as Error).message, variant: 'destructive' })
    }
  }

  const handleSaveAnalytics = async () => {
    try {
      await updateSettings.mutateAsync({
        analyticsRollingMonths,
        nistReminderFrequency,
        mttrTargets: {
          critical: Number(mttrCritical) || 4,
          high: Number(mttrHigh) || 24,
          medium: Number(mttrMedium) || 72,
          low: Number(mttrLow) || 168,
        },
        analyticsHiddenSections: hiddenSections,
      })
      toast({ title: 'Analytics settings saved' })
    } catch (e) {
      toast({ title: 'Failed to save', description: (e as Error).message, variant: 'destructive' })
    }
  }

  const isSavingApiKeys = updateApiKeys.isPending || updateSettings.isPending

  return (
    <div className="flex flex-col gap-6 p-6 max-w-3xl">
      <div>
        <h1 className="text-2xl font-bold">Settings</h1>
        <p className="text-sm text-muted-foreground mt-1">
          Configure Watcher Security integrations and module behavior
        </p>
      </div>

      <Tabs defaultValue="api-keys">
        <TabsList>
          <TabsTrigger value="api-keys">API Keys</TabsTrigger>
          <TabsTrigger value="general">General</TabsTrigger>
          <TabsTrigger value="playbooks">Playbook Library</TabsTrigger>
          <TabsTrigger value="triage">Triage</TabsTrigger>
          <TabsTrigger value="evidence">Evidence Log</TabsTrigger>
          <TabsTrigger value="analytics">Analytics</TabsTrigger>
        </TabsList>

        {/* ── API Keys Tab ───────────────────────────────────────────────── */}
        <TabsContent value="api-keys" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle>AI Provider</CardTitle>
              <CardDescription>
                Choose your AI provider and model for triage, playbook generation, and debrief reports.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-6">

              {/* Provider selector */}
              <div className="flex flex-col gap-2">
                <Label>Provider</Label>
                <div className="flex gap-3">
                  {([
                    { id: 'openai', label: 'OpenAI', sub: 'GPT-4o models' },
                    { id: 'google', label: 'Google Gemini', sub: 'Gemini models' },
                  ] as const).map((p) => {
                    const isActive = p.id === 'openai'
                      ? !aiModel.startsWith('gemini-')
                      : aiModel.startsWith('gemini-')
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => {
                          if (p.id === 'openai' && aiModel.startsWith('gemini-')) setAiModel('gpt-4o-mini')
                          if (p.id === 'google' && !aiModel.startsWith('gemini-')) setAiModel('gemini-2.0-flash')
                        }}
                        className={`flex flex-1 flex-col items-start rounded-md border px-4 py-3 text-sm transition-colors ${
                          isActive
                            ? 'border-foreground bg-foreground/5 font-medium'
                            : 'border-border hover:border-foreground/40'
                        }`}
                      >
                        <span>{p.label}</span>
                        <span className="text-xs text-muted-foreground mt-0.5">{p.sub}</span>
                      </button>
                    )
                  })}
                </div>
              </div>

              {/* Model selector — filtered by provider */}
              <div className="flex flex-col gap-2">
                <Label>Model</Label>
                {settingsLoading ? (
                  <div className="flex gap-2 h-16 rounded-md bg-muted animate-pulse" />
                ) : (
                  <div className="flex gap-2">
                    {(aiModel.startsWith('gemini-')
                      ? [
                          { id: 'gemini-2.0-flash' as const, label: 'Gemini 2.0 Flash', sub: 'Fast · low cost · recommended' },
                          { id: 'gemini-1.5-pro' as const, label: 'Gemini 1.5 Pro', sub: 'Detailed · higher cost' },
                        ]
                      : [
                          { id: 'gpt-4o-mini' as const, label: 'GPT-4o Mini', sub: 'Fast · low cost · recommended' },
                          { id: 'gpt-4o' as const, label: 'GPT-4o', sub: 'Detailed · higher cost' },
                        ]
                    ).map((m) => (
                      <button
                        key={m.id}
                        type="button"
                        onClick={() => setAiModel(m.id)}
                        className={`flex flex-1 flex-col items-start rounded-md border px-4 py-3 text-sm transition-colors ${
                          aiModel === m.id
                            ? 'border-foreground bg-foreground/5 font-medium'
                            : 'border-border hover:border-foreground/40'
                        }`}
                      >
                        <span>{m.label}</span>
                        <span className="text-xs text-muted-foreground mt-0.5">{m.sub}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {/* OpenAI API Key */}
              <div className="flex flex-col gap-2">
                <Label htmlFor="api-key">OpenAI API Key</Label>
                {!keysLoading && apiKeysData?.openai_api_key_set && (
                  <p className="text-xs text-muted-foreground">
                    Current key: <code className="font-mono">{apiKeysData.openai_api_key_masked}</code>
                  </p>
                )}
                <div className="flex gap-2">
                  <div className="relative flex-1">
                    <Input
                      id="api-key"
                      type={showKey ? 'text' : 'password'}
                      value={newKey}
                      onChange={(e) => setNewKey(e.target.value)}
                      placeholder={apiKeysData?.openai_api_key_set ? 'Enter new key to replace current' : 'sk-...'}
                      className="pr-10"
                    />
                    <button
                      type="button"
                      onClick={() => setShowKey((v) => !v)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                      tabIndex={-1}
                    >
                      {showKey ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                    </button>
                  </div>
                  {apiKeysData?.openai_api_key_set && (
                    <Button variant="outline" onClick={handleClearKey} disabled={updateApiKeys.isPending}>
                      Clear
                    </Button>
                  )}
                </div>
                <p className="text-xs text-muted-foreground">
                  You can also configure this via{' '}
                  <a href="/settings?tab=integrations" className="underline underline-offset-2">
                    Settings → Integrations
                  </a>.
                </p>
              </div>

              {/* Gemini API Key */}
              <div className="flex flex-col gap-2">
                <Label htmlFor="gemini-key">Google Gemini API Key</Label>
                {!keysLoading && apiKeysData?.gemini_api_key_set && (
                  <p className="text-xs text-muted-foreground">
                    Current key: <code className="font-mono">{apiKeysData.gemini_api_key_masked}</code>
                  </p>
                )}
                <div className="flex gap-2">
                  <div className="relative flex-1">
                    <Input
                      id="gemini-key"
                      type={showGeminiKey ? 'text' : 'password'}
                      value={newGeminiKey}
                      onChange={(e) => setNewGeminiKey(e.target.value)}
                      placeholder={apiKeysData?.gemini_api_key_set ? 'Enter new key to replace current' : 'AIza...'}
                      className="pr-10"
                    />
                    <button
                      type="button"
                      onClick={() => setShowGeminiKey((v) => !v)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                      tabIndex={-1}
                    >
                      {showGeminiKey ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                    </button>
                  </div>
                  {apiKeysData?.gemini_api_key_set && (
                    <Button variant="outline" onClick={handleClearGeminiKey} disabled={updateApiKeys.isPending}>
                      Clear
                    </Button>
                  )}
                </div>
                <p className="text-xs text-muted-foreground">
                  Get your key from{' '}
                  <a href="https://aistudio.google.com/app/apikey" target="_blank" rel="noreferrer" className="underline underline-offset-2">
                    Google AI Studio
                  </a>.
                </p>
              </div>

              {/* Test connection */}
              <div className="flex items-center gap-4">
                <Button
                  variant="outline"
                  onClick={handleTestConnection}
                  disabled={testConnection.isPending}
                >
                  {testConnection.isPending
                    ? <Loader2 className="mr-2 size-4 animate-spin" />
                    : <Zap className="mr-2 size-4" />}
                  Test Connection
                </Button>
                {testResult && (
                  <span className={`flex items-center gap-1.5 text-sm ${testResult.success ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-400'}`}>
                    {testResult.success
                      ? <CheckCircle2 className="size-4 shrink-0" />
                      : <XCircle className="size-4 shrink-0" />}
                    {testResult.message}
                  </span>
                )}
              </div>

              {/* Save */}
              <div className="flex justify-end border-t pt-4">
                <Button onClick={handleSaveApiKeys} disabled={isSavingApiKeys}>
                  {isSavingApiKeys && <Loader2 className="mr-2 size-4 animate-spin" />}
                  Save API Settings
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ── General Tab ────────────────────────────────────────────────── */}
        <TabsContent value="general" className="mt-4 flex flex-col gap-4">

          {/* Organization */}
          <Card>
            <CardHeader>
              <CardTitle>Organization</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-col gap-2">
                <Label htmlFor="org-name">Organization Name</Label>
                <Input
                  id="org-name"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="Acme Corp"
                  maxLength={200}
                  disabled={settingsLoading}
                />
              </div>
            </CardContent>
          </Card>

          {/* Primary Contact */}
          <Card>
            <CardHeader>
              <CardTitle>Primary Contact</CardTitle>
              <CardDescription>Main point of contact for security incidents.</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="contact-name">Name</Label>
                  <Input
                    id="contact-name"
                    value={contactName}
                    onChange={(e) => setContactName(e.target.value)}
                    placeholder="Jane Smith"
                    maxLength={200}
                    disabled={settingsLoading}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="contact-email">Email</Label>
                  <Input
                    id="contact-email"
                    type="email"
                    value={contactEmail}
                    onChange={(e) => setContactEmail(e.target.value)}
                    placeholder="jane@acme.com"
                    maxLength={254}
                    disabled={settingsLoading}
                  />
                </div>
              </div>
            </CardContent>
          </Card>

          {/* NIST Tier */}
          <Card>
            <CardHeader>
              <CardTitle>NIST Framework Tier</CardTitle>
              <CardDescription>Your organization&apos;s current cybersecurity maturity level.</CardDescription>
            </CardHeader>
            <CardContent>
              {settingsLoading ? (
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  {[1, 2, 3, 4].map((i) => (
                    <div key={i} className="h-24 rounded-lg bg-muted animate-pulse" />
                  ))}
                </div>
              ) : (
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  {NIST_TIERS.map((tier) => (
                    <button
                      key={tier.value}
                      type="button"
                      onClick={() => setNistTier(tier.value)}
                      className={`flex flex-col gap-1 rounded-lg border p-3 text-left transition-colors ${
                        nistTier === tier.value
                          ? 'border-foreground bg-foreground/5'
                          : 'border-border hover:border-foreground/40'
                      }`}
                    >
                      <span className="text-sm font-semibold">{tier.label}</span>
                      <span className="text-xs font-medium text-muted-foreground">{tier.sublabel}</span>
                      <span className="text-xs leading-tight text-muted-foreground">{tier.description}</span>
                    </button>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <div className="flex justify-end">
            <Button onClick={handleSaveGeneral} disabled={updateSettings.isPending || settingsLoading}>
              {updateSettings.isPending && <Loader2 className="mr-2 size-4 animate-spin" />}
              Save General Settings
            </Button>
          </div>
        </TabsContent>

        {/* ── Triage Tab ────────────────────────────────────────────────── */}
        <TabsContent value="triage" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle>Triage</CardTitle>
              <CardDescription>
                SLA targets, known systems for autocomplete, and AI assist defaults.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col divide-y">

              {/* SLA targets */}
              <div className="flex flex-col gap-3 py-5 first:pt-0">
                <div>
                  <Label>SLA Targets (hours to contain)</Label>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Incidents approaching or exceeding these thresholds will show a warning badge.
                  </p>
                </div>
                {settingsLoading ? (
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {[1, 2, 3, 4].map((i) => (
                      <div key={i} className="h-14 rounded-md bg-muted animate-pulse" />
                    ))}
                  </div>
                ) : (
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {([
                      { label: 'Critical', value: slaCritical, onChange: setSlaCritical, color: 'text-red-600' },
                      { label: 'High', value: slaHigh, onChange: setSlaHigh, color: 'text-orange-600' },
                      { label: 'Medium', value: slaMedium, onChange: setSlaMedium, color: 'text-yellow-600' },
                      { label: 'Low', value: slaLow, onChange: setSlaLow, color: 'text-blue-600' },
                    ] as const).map((item) => (
                      <div key={item.label} className="flex flex-col gap-1.5">
                        <Label className={`text-xs ${item.color}`}>{item.label}</Label>
                        <div className="relative">
                          <Input
                            type="number"
                            min={1}
                            max={720}
                            value={item.value}
                            onChange={(e) => item.onChange(e.target.value)}
                            className="pr-8"
                          />
                          <span className="absolute right-3 top-1/2 -translate-y-1/2 text-xs text-muted-foreground pointer-events-none">h</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Known systems */}
              <div className="flex flex-col gap-2 py-5">
                <Label htmlFor="known-systems">Known Systems</Label>
                <p className="text-xs text-muted-foreground">
                  One hostname or IP per line. These appear as quick-add chips in the incident form.
                </p>
                <textarea
                  id="known-systems"
                  value={knownSystemsText}
                  onChange={(e) => setKnownSystemsText(e.target.value)}
                  placeholder={'web-server-01\ndb-primary\nmail-relay\n10.0.1.50'}
                  rows={6}
                  disabled={settingsLoading}
                  className="flex min-h-[80px] w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 font-mono resize-y"
                />
                <p className="text-xs text-muted-foreground">Max 100 systems.</p>
              </div>

              {/* Auto AI triage */}
              <div className="flex items-center justify-between py-5">
                <div className="flex flex-col gap-1">
                  <Label>Auto-Open AI Assist on New Incident</Label>
                  <p className="text-xs text-muted-foreground max-w-md">
                    Automatically expand the AI Assist panel when you open the Log New Incident dialog.
                  </p>
                </div>
                <Switch
                  checked={autoTriage}
                  onCheckedChange={setAutoTriage}
                  disabled={settingsLoading}
                />
              </div>

              <div className="flex justify-end pt-5">
                <Button onClick={handleSaveTriage} disabled={updateSettings.isPending || settingsLoading}>
                  {updateSettings.isPending && <Loader2 className="mr-2 size-4 animate-spin" />}
                  Save Triage Settings
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        {/* ── Playbook Library Tab ───────────────────────────────────────── */}
        <TabsContent value="playbooks" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle>Playbook Library</CardTitle>
              <CardDescription>
                Configure defaults and automation for playbook creation and incident linking.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col divide-y">

              {/* Default attack type */}
              <div className="flex flex-col gap-2 py-5 first:pt-0">
                <Label>Default Attack Type</Label>
                <p className="text-xs text-muted-foreground">
                  Pre-selects this attack type when you open the new playbook dialog.
                </p>
                {settingsLoading ? (
                  <div className="h-10 w-64 rounded-md bg-muted animate-pulse" />
                ) : (
                  <Select
                    value={defaultAttackType}
                    onValueChange={(v) => setDefaultAttackType(v as AttackType | 'none')}
                  >
                    <SelectTrigger className="w-64">
                      <SelectValue placeholder="No default" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">No default</SelectItem>
                      {(Object.entries(ATTACK_TYPE_LABELS) as [AttackType, string][]).map(([type, label]) => (
                        <SelectItem key={type} value={type}>{label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </div>

              {/* Auto-link playbook */}
              <div className="flex items-center justify-between py-5">
                <div className="flex flex-col gap-1">
                  <Label>Auto-Link Playbook on New Incident</Label>
                  <p className="text-xs text-muted-foreground max-w-md">
                    When creating an incident, automatically finds your most recent custom playbook
                    matching the attack type and links it as the recommended playbook.
                  </p>
                </div>
                <Switch
                  checked={autoLinkPlaybook}
                  onCheckedChange={setAutoLinkPlaybook}
                  disabled={settingsLoading}
                />
              </div>

              {/* AI panel open by default */}
              <div className="flex items-center justify-between py-5">
                <div className="flex flex-col gap-1">
                  <Label>AI Generate Panel Open by Default</Label>
                  <p className="text-xs text-muted-foreground max-w-md">
                    Show the AI Generate panel already expanded when opening the new playbook dialog.
                  </p>
                </div>
                <Switch
                  checked={playbookAiPanelOpen}
                  onCheckedChange={setPlaybookAiPanelOpen}
                  disabled={settingsLoading}
                />
              </div>

              <div className="flex justify-end pt-5">
                <Button onClick={handleSavePlaybookSettings} disabled={updateSettings.isPending || settingsLoading}>
                  {updateSettings.isPending && <Loader2 className="mr-2 size-4 animate-spin" />}
                  Save Playbook Settings
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
        {/* ── Evidence Log Tab ───────────────────────────────────────────── */}
        <TabsContent value="evidence" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle>Evidence Log</CardTitle>
              <CardDescription>
                Defaults and constraints for logging forensic evidence.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col divide-y">

              {/* Default evidence type */}
              <div className="flex flex-col gap-2 py-5 first:pt-0">
                <Label>Default Evidence Type</Label>
                <p className="text-xs text-muted-foreground">
                  Pre-selected when opening the Add Evidence dialog.
                </p>
                {settingsLoading ? (
                  <div className="h-10 w-56 rounded-md bg-muted animate-pulse" />
                ) : (
                  <Select value={defaultEvidenceType} onValueChange={setDefaultEvidenceType}>
                    <SelectTrigger className="w-56">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {(Object.entries(EVIDENCE_TYPE_LABELS) as [EvidenceType, string][]).map(([k, v]) => (
                        <SelectItem key={k} value={k}>{v}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
              </div>

              {/* Require incident link */}
              <div className="flex items-center justify-between py-5">
                <div className="flex flex-col gap-1">
                  <Label>Require Incident Link</Label>
                  <p className="text-xs text-muted-foreground max-w-md">
                    Prevent saving evidence without linking it to an incident.
                    Useful for chain-of-custody workflows.
                  </p>
                </div>
                <Switch
                  checked={requireIncidentLink}
                  onCheckedChange={setRequireIncidentLink}
                  disabled={settingsLoading}
                />
              </div>

              {/* Content warning threshold */}
              <div className="flex flex-col gap-2 py-5">
                <Label htmlFor="content-threshold">Content Length Warning (characters)</Label>
                <p className="text-xs text-muted-foreground">
                  Show an orange warning in the evidence form when content approaches this length.
                  Set to <strong>0</strong> to disable.
                </p>
                <div className="relative w-40">
                  <Input
                    id="content-threshold"
                    type="number"
                    min={0}
                    max={10000}
                    value={contentWarningThreshold}
                    onChange={(e) => setContentWarningThreshold(e.target.value)}
                    disabled={settingsLoading}
                    className="pr-16"
                  />
                  <span className="absolute right-3 top-1/2 -translate-y-1/2 text-xs text-muted-foreground pointer-events-none">chars</span>
                </div>
              </div>

              <div className="flex justify-end pt-5">
                <Button onClick={handleSaveEvidence} disabled={updateSettings.isPending || settingsLoading}>
                  {updateSettings.isPending && <Loader2 className="mr-2 size-4 animate-spin" />}
                  Save Evidence Settings
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
        {/* ── Analytics Tab ──────────────────────────────────────────────── */}
        <TabsContent value="analytics" className="mt-4">
          <Card>
            <CardHeader>
              <CardTitle>Analytics</CardTitle>
              <CardDescription>
                Configure the rolling window, NIST reminders, MTTR targets, and visible sections.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col divide-y">

              {/* Rolling window */}
              <div className="flex flex-col gap-2 py-5 first:pt-0">
                <Label>Incident Trend Rolling Window</Label>
                <p className="text-xs text-muted-foreground">
                  Number of months shown in the monthly incident trend chart.
                </p>
                {settingsLoading ? (
                  <div className="flex gap-2">
                    {[1, 2, 3].map((i) => <div key={i} className="h-9 w-24 rounded-md bg-muted animate-pulse" />)}
                  </div>
                ) : (
                  <div className="flex gap-2">
                    {([3, 6, 12] as const).map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => setAnalyticsRollingMonths(m)}
                        className={`rounded-md border px-4 py-2 text-sm transition-colors ${
                          analyticsRollingMonths === m
                            ? 'border-foreground bg-foreground/5 font-medium'
                            : 'border-border hover:border-foreground/40'
                        }`}
                      >
                        {m} months
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {/* NIST reminder frequency */}
              <div className="flex flex-col gap-2 py-5">
                <Label>NIST CSF Reminder Frequency</Label>
                <p className="text-xs text-muted-foreground">
                  Show a banner on the Analytics page reminding you to record a NIST self-assessment.
                </p>
                {settingsLoading ? (
                  <div className="h-10 w-48 rounded-md bg-muted animate-pulse" />
                ) : (
                  <Select
                    value={nistReminderFrequency}
                    onValueChange={(v) => setNistReminderFrequency(v as 'never' | 'monthly' | 'quarterly')}
                  >
                    <SelectTrigger className="w-48">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="never">Never</SelectItem>
                      <SelectItem value="monthly">Monthly</SelectItem>
                      <SelectItem value="quarterly">Quarterly (recommended)</SelectItem>
                    </SelectContent>
                  </Select>
                )}
              </div>

              {/* MTTR targets */}
              <div className="flex flex-col gap-3 py-5">
                <div>
                  <Label>MTTR Targets (hours)</Label>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Mean-time-to-contain targets per severity, shown as reference in the KPI card.
                  </p>
                </div>
                {settingsLoading ? (
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {[1, 2, 3, 4].map((i) => (
                      <div key={i} className="h-14 rounded-md bg-muted animate-pulse" />
                    ))}
                  </div>
                ) : (
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {([
                      { label: 'Critical', value: mttrCritical, onChange: setMttrCritical, color: 'text-red-600' },
                      { label: 'High', value: mttrHigh, onChange: setMttrHigh, color: 'text-orange-600' },
                      { label: 'Medium', value: mttrMedium, onChange: setMttrMedium, color: 'text-yellow-600' },
                      { label: 'Low', value: mttrLow, onChange: setMttrLow, color: 'text-blue-600' },
                    ] as const).map((item) => (
                      <div key={item.label} className="flex flex-col gap-1.5">
                        <Label className={`text-xs ${item.color}`}>{item.label}</Label>
                        <div className="relative">
                          <Input
                            type="number"
                            min={1}
                            max={8760}
                            value={item.value}
                            onChange={(e) => item.onChange(e.target.value)}
                            className="pr-8"
                          />
                          <span className="absolute right-3 top-1/2 -translate-y-1/2 text-xs text-muted-foreground pointer-events-none">h</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Section visibility */}
              <div className="flex flex-col gap-3 py-5">
                <div>
                  <Label>Visible Sections</Label>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Toggle which charts and sections appear on the Analytics page.
                  </p>
                </div>
                {settingsLoading ? (
                  <div className="space-y-3">
                    {[1, 2, 3, 4, 5, 6].map((i) => <div key={i} className="h-9 rounded-md bg-muted animate-pulse" />)}
                  </div>
                ) : (
                  <div className="space-y-3">
                    {([
                      { id: 'monthly-trend', label: 'Monthly Incident Trend' },
                      { id: 'attack-types', label: 'Top Attack Types' },
                      { id: 'severity-distribution', label: 'Severity Distribution' },
                      { id: 'nist-radar', label: 'NIST CSF Radar' },
                      { id: 'status-breakdown', label: 'Incident Status Breakdown' },
                      { id: 'nist-history', label: 'NIST CSF Score History' },
                    ] as const).map((section) => {
                      const visible = !hiddenSections.includes(section.id)
                      return (
                        <div key={section.id} className="flex items-center justify-between">
                          <Label className="font-normal">{section.label}</Label>
                          <Switch
                            checked={visible}
                            onCheckedChange={(checked) => {
                              setHiddenSections((prev) =>
                                checked ? prev.filter((s) => s !== section.id) : [...prev, section.id]
                              )
                            }}
                          />
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>

              <div className="flex justify-end pt-5">
                <Button onClick={handleSaveAnalytics} disabled={updateSettings.isPending || settingsLoading}>
                  {updateSettings.isPending && <Loader2 className="mr-2 size-4 animate-spin" />}
                  Save Analytics Settings
                </Button>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
}
