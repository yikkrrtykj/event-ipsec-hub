<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { RefreshCw, ArrowRight, FileText } from 'lucide-vue-next'
import { api, fmtDateTime, type SyncedTimelineResponse } from '../api'
import { useAutoRefresh } from '../composables'
import { causeLabel, causeSummary, t } from '../i18n'
import { toast } from '../toast'
import { openEvidenceReport } from '../utils/evidenceReport'
import SyncedFourLayerCharts from '../components/SyncedFourLayerCharts.vue'

const props = defineProps<{ initialSite?: string; focusTsMs?: number | null }>()
const emit = defineEmits<{ (e: 'navigate', tab: string, site?: string): void }>()

const rangeOpts = [
  [15, 'range15m'],
  [60, 'range1h'],
  [360, 'range6h'],
  [1440, 'range24h'],
  [10080, 'range7d']
] as const

const site = ref(props.initialSite || 'ob-venue-1')
const siteOptions = ref<string[]>([])
const minutes = ref(60)
const activeFocusTs = ref<number | null>(props.focusTsMs ?? null)
const timeline = ref<SyncedTimelineResponse | null>(null)
const overviewData = ref<any>(null)
const chartsRef = ref<InstanceType<typeof SyncedFourLayerCharts> | null>(null)
const errMsg = ref('')
const failoverMode = ref('')
const collectError = ref('')

const { refreshSec: autoRefreshSec, refreshOptions, restartTimer, stopTimer } = useAutoRefresh(load, 15)

function applyOverview(ov: any, pickSite = false) {
  overviewData.value = ov
  failoverMode.value = ov.failover?.mode || ''
  collectError.value = ov.collect_error || ''
  if (pickSite) {
    siteOptions.value = Array.from(new Set((ov.sites || []).map((r: any) => r.sample.site_id)))
    if (siteOptions.value.length && !siteOptions.value.includes(site.value)) site.value = siteOptions.value[0]
  }
}

async function loadSites() {
  try {
    applyOverview(await api<any>('/api/v1/overview'), true)
  } catch {
    // ignore
  }
}

async function load() {
  errMsg.value = ''
  try {
    const q = new URLSearchParams({ site: site.value })
    if (activeFocusTs.value && activeFocusTs.value > 0) {
      q.set('from', String(activeFocusTs.value - 30 * 60_000))
      q.set('to', String(activeFocusTs.value + 30 * 60_000))
    } else {
      q.set('minutes', String(minutes.value))
    }
    const [tl, ov] = await Promise.all([
      api<SyncedTimelineResponse>(`/api/v1/diagnostics/timeline?${q}`),
      api<any>('/api/v1/overview').catch(() => null)
    ])
    timeline.value = tl
    if (ov) applyOverview(ov)
  } catch (e: any) {
    errMsg.value = e.message
  }
}

function exportReport() {
  if (!timeline.value?.samples.length) return toast.error(t('reportNoSamples'))
  const res = openEvidenceReport({
    siteId: site.value,
    timeline: timeline.value,
    overview: overviewData.value,
    chartImages: chartsRef.value?.exportChartImages() || [],
    focusTsMs: activeFocusTs.value
  })
  toast.success(t(res === 'opened' ? 'msgReportOpened' : 'msgReportDownloaded'))
}

function syncTimer() {
  if (activeFocusTs.value) stopTimer()
  else restartTimer()
}

function clearFocusAndReload(clearFocus = true) {
  if (clearFocus) activeFocusTs.value = null
  load()
  syncTimer()
}

watch(autoRefreshSec, syncTimer)
watch(
  () => [props.initialSite, props.focusTsMs] as const,
  ([newSite, newTs]) => {
    if (newSite) site.value = newSite
    activeFocusTs.value = newTs ?? null
    clearFocusAndReload(false)
  }
)

onMounted(async () => {
  await loadSites()
  await load()
  syncTimer()
})
</script>

<template>
  <div>
    <div class="page-header">
      <div class="row" style="gap: 8px;">
        <h2 class="page-title">{{ t('navDiagnostics') }}</h2>
        <select v-if="siteOptions.length" v-model="site" class="select" style="width: 175px;" @change="load">
          <option v-for="s in siteOptions" :key="s" :value="s">{{ s }}</option>
        </select>
        <input v-else v-model="site" class="input" style="width: 175px;" :placeholder="t('sitePlaceholder')" />
      </div>

      <div class="row" style="gap: 8px;">
        <select v-model.number="minutes" class="select" style="width: 130px;" @change="clearFocusAndReload(true)">
          <option v-for="[val, key] in rangeOpts" :key="val" :value="val">{{ t(key) }}</option>
        </select>
        <select v-model.number="autoRefreshSec" class="select" style="width: 145px;" :disabled="Boolean(activeFocusTs)">
          <option v-for="opt in refreshOptions" :key="opt.value" :value="opt.value">{{ t(opt.labelKey) }}</option>
        </select>
        <button class="btn btn-secondary" @click="load">
          <RefreshCw :size="14" :stroke-width="1.75" />
          {{ t('refresh') }}
        </button>
        <button class="btn btn-primary" :disabled="!timeline || !timeline.samples.length" @click="exportReport">
          <FileText :size="14" :stroke-width="1.75" />
          {{ t('btnExportReport') }}
        </button>
      </div>
    </div>

    <div v-if="activeFocusTs" class="alert-banner alert-warn">
      <div class="row">
        <span>{{ t('focusedEventWindow', { time: fmtDateTime(activeFocusTs) }) }}</span>
        <div class="spacer"></div>
        <button class="btn btn-secondary" @click="clearFocusAndReload(true)">{{ t('backToLiveWindow') }}</button>
      </div>
    </div>
    <div v-if="errMsg" class="alert-banner alert-critical">{{ errMsg }}</div>
    <div v-if="failoverMode === 'BACKUP_LOCKED'" class="alert-banner alert-warn">
      <div class="row">
        <span>{{ t('diagBackupLockedBanner') }}</span>
        <div class="spacer"></div>
        <button class="btn btn-secondary btn-sm" @click="emit('navigate', 'failover')">{{ t('openFailoverBtn') }}</button>
      </div>
    </div>
    <div v-else-if="collectError" class="alert-banner alert-warn">
      <span>{{ t('collectErrTitle') }}：{{ collectError }}</span>
    </div>

    <template v-if="timeline">
      <div
        class="alert-banner"
        :class="{ ok: 'alert-ok', warning: 'alert-warn', critical: 'alert-critical' }[timeline.diagnosis.severity] || 'alert-unknown'"
      >
        <div class="row">
          <span class="pill pill-info">{{ causeLabel(timeline.diagnosis.code) }}</span>
          <strong>{{ causeSummary(timeline.diagnosis) }}</strong>
        </div>
        <div v-if="timeline.diagnosis.evidence?.length" class="row" style="margin-top: 8px;">
          <span v-for="e in timeline.diagnosis.evidence" :key="e" class="pill pill-unknown">{{ e }}</span>
        </div>
      </div>

      <SyncedFourLayerCharts
        ref="chartsRef"
        :samples="timeline.samples"
        :events="timeline.events"
        :focus-ts-ms="activeFocusTs"
      />

      <div class="card" style="padding: 12px 16px;">
        <div class="row">
          <span class="muted">{{ t('windowEventSummary', { n: timeline.events.length }) }}</span>
          <div class="spacer"></div>
          <button class="btn btn-secondary btn-sm" @click="emit('navigate', 'events', site)">
            {{ t('openEventsPage') }}
            <ArrowRight :size="13" :stroke-width="1.75" />
          </button>
        </div>
      </div>
    </template>
  </div>
</template>
