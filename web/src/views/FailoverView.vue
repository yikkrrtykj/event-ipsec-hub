<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, fmtDateTime } from '../api'
import { failoverEventLabel, failoverModeLabel, t } from '../i18n'
import { copyToClipboard, toast } from '../toast'
import StatusDot from '../components/StatusDot.vue'

const emit = defineEmits<{ (e: 'updated'): void }>()

const state = ref<any>(null)
const reason = ref('manual_switch')
const applyGate = ref(true)
const force = ref(false)
const busy = ref(false)
const confirmSwitchOpen = ref(false)
const confirmForceFailbackOpen = ref(false)
const confirmForceFailbackReason = ref<'hold' | 'unhealthy'>('hold')
const peerNotReadyOpen = ref(false)
const peerNotReadyCheck = ref<any>(null)
const showHaGuide = ref(false)
const errMsg = ref('')

const peerConfig = ref<any>(null)
const peerStatus = ref<any>(null)
const peerStatusLoading = ref(false)
const peerFormOpen = ref(false)
const peerSaving = ref(false)
const peerForm = ref({
  enabled: false,
  peer_name: '',
  peer_url: '',
  shared_token: '',
  allow_insecure_tls: true,
  pinned_cert_sha256: ''
})

const syncPSKs = ref(true)
const syncApplyLive = ref(false)
const syncBusy = ref(false)
const syncResult = ref<any>(null)
const syncErr = ref('')

const autoFoSaving = ref(false)
const autoFoForm = ref({
  enabled: false,
  interval_sec: 10,
  threshold: 3,
  apply_gate: true,
  degrade_enabled: true,
  max_loss_pct: 15,
  max_rtt_ms: 200,
  max_jitter_ms: 60
})
const autoTimeoutSec = computed(() => {
  const iv = Math.min(60, Math.max(5, Number(autoFoForm.value.interval_sec) || 10))
  const th = Math.min(20, Math.max(2, Number(autoFoForm.value.threshold) || 3))
  return iv * th
})

async function load() {
  errMsg.value = ''
  try {
    const res = await api('/api/v1/failover')
    state.value = res.state
  } catch (e: any) {
    errMsg.value = e.message
  }
  await loadPeerConfig()
}

async function loadPeerConfig() {
  try {
    const cfg = await api('/api/v1/peer-hub')
    peerConfig.value = cfg
    peerForm.value = {
      enabled: Boolean(cfg.enabled),
      peer_name: cfg.peer_name || '',
      peer_url: cfg.peer_url || '',
      shared_token: '',
      allow_insecure_tls: cfg.allow_insecure_tls !== false,
      pinned_cert_sha256: cfg.pinned_cert_sha256 || ''
    }
    autoFoForm.value = {
      enabled: Boolean(cfg.auto_failover_enabled),
      interval_sec: Number(cfg.auto_failover_interval_sec) || 10,
      threshold: Number(cfg.auto_failover_threshold) || 3,
      apply_gate: cfg.auto_failover_apply_gate !== false,
      degrade_enabled: cfg.auto_failover_degrade_enabled !== false,
      max_loss_pct: Number(cfg.auto_failover_max_loss_pct) || 15,
      max_rtt_ms: Number(cfg.auto_failover_max_rtt_ms) || 200,
      max_jitter_ms: Number(cfg.auto_failover_max_jitter_ms) || 60
    }
    if (cfg.enabled) {
      await loadPeerStatus()
    } else {
      peerStatus.value = null
    }
  } catch {
    // ignore if unavailable
  }
}

async function loadPeerStatus() {
  peerStatusLoading.value = true
  try {
    peerStatus.value = await api('/api/v1/peer-hub/status')
  } catch (e: any) {
    peerStatus.value = { enabled: true, reachable: false, error: e.message }
  } finally {
    peerStatusLoading.value = false
  }
}

function generatePairingToken() {
  const bytes = new Uint8Array(32)
  window.crypto.getRandomValues(bytes)
  peerForm.value.shared_token = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  toast.success(t('msgTokenGenerated'))
}

async function copyPairingToken() {
  if (!peerForm.value.shared_token) return
  if (await copyToClipboard(peerForm.value.shared_token)) {
    toast.success(t('btnCopied'))
  }
}

function pinObservedCert() {
  if (peerStatus.value?.peer_cert_sha256) {
    peerForm.value.pinned_cert_sha256 = peerStatus.value.peer_cert_sha256
  }
}

async function savePeerConfig() {
  peerSaving.value = true
  errMsg.value = ''
  try {
    const cfg = await api('/api/v1/peer-hub', {
      method: 'PUT',
      body: JSON.stringify({
        enabled: peerForm.value.enabled,
        peer_name: peerForm.value.peer_name,
        peer_url: peerForm.value.peer_url,
        shared_token: peerForm.value.shared_token,
        keep_token: Boolean(peerConfig.value?.has_token && !peerForm.value.shared_token),
        allow_insecure_tls: peerForm.value.allow_insecure_tls,
        pinned_cert_sha256: peerForm.value.pinned_cert_sha256
      })
    })
    peerConfig.value = cfg
    peerForm.value.shared_token = ''
    emit('updated')
    if (cfg.enabled) {
      await loadPeerStatus()
      if (peerStatus.value?.reachable) {
        toast.success(t('msgPeerSavedOnline'))
        peerFormOpen.value = false
      } else {
        toast.error(t('msgPeerSavedWarn', { err: peerStatus.value?.error || t('peerUnreachable') }))
      }
    } else {
      peerStatus.value = null
      toast.success(t('btnDone'))
      peerFormOpen.value = false
    }
  } catch (e: any) {
    errMsg.value = e.message
    toast.error(e.message)
  } finally {
    peerSaving.value = false
  }
}

async function runSyncToPeer() {
  syncBusy.value = true
  syncErr.value = ''
  syncResult.value = null
  try {
    const res = await api('/api/v1/peer-hub/sync-profile', {
      method: 'POST',
      body: JSON.stringify({
        sync_psks: syncPSKs.value,
        apply_live: syncApplyLive.value
      })
    })
    syncResult.value = res
    toast.success(
      t('msgPeerSyncSuccess', {
        sites: res.summary?.sites_synced ?? 0,
        ip: res.summary?.preserved_hub_ip || '-',
        psks: res.psks_synced ?? 0
      })
    )
    await loadPeerStatus()
  } catch (e: any) {
    syncErr.value = e.message
    toast.error(e.message)
  } finally {
    syncBusy.value = false
  }
}

async function saveAutoFailover() {
  if (!peerConfig.value?.enabled) return
  autoFoSaving.value = true
  errMsg.value = ''
  try {
    const iv = Math.min(60, Math.max(5, Math.round(Number(autoFoForm.value.interval_sec) || 10)))
    const th = Math.min(20, Math.max(2, Math.round(Number(autoFoForm.value.threshold) || 3)))
    const maxLoss = Math.min(80, Math.max(5, Number(autoFoForm.value.max_loss_pct) || 15))
    const maxRtt = Math.min(2000, Math.max(50, Number(autoFoForm.value.max_rtt_ms) || 200))
    const maxJitter = Math.min(500, Math.max(15, Number(autoFoForm.value.max_jitter_ms) || 60))
    const cfg = await api('/api/v1/peer-hub', {
      method: 'PUT',
      body: JSON.stringify({
        enabled: true,
        peer_name: peerConfig.value.peer_name || '',
        peer_url: peerConfig.value.peer_url || '',
        keep_token: true,
        allow_insecure_tls: peerConfig.value.allow_insecure_tls !== false,
        pinned_cert_sha256: peerConfig.value.pinned_cert_sha256 || '',
        auto_failover_enabled: autoFoForm.value.enabled,
        auto_failover_interval_sec: iv,
        auto_failover_threshold: th,
        auto_failover_apply_gate: autoFoForm.value.apply_gate,
        auto_failover_degrade_enabled: autoFoForm.value.degrade_enabled,
        auto_failover_max_loss_pct: maxLoss,
        auto_failover_max_rtt_ms: maxRtt,
        auto_failover_max_jitter_ms: maxJitter
      })
    })
    peerConfig.value = cfg
    autoFoForm.value = {
      enabled: Boolean(cfg.auto_failover_enabled),
      interval_sec: Number(cfg.auto_failover_interval_sec) || 10,
      threshold: Number(cfg.auto_failover_threshold) || 3,
      apply_gate: cfg.auto_failover_apply_gate !== false,
      degrade_enabled: cfg.auto_failover_degrade_enabled !== false,
      max_loss_pct: Number(cfg.auto_failover_max_loss_pct) || 15,
      max_rtt_ms: Number(cfg.auto_failover_max_rtt_ms) || 200,
      max_jitter_ms: Number(cfg.auto_failover_max_jitter_ms) || 60
    }
    toast.success(t('msgAutoFoSaved'))
  } catch (e: any) {
    errMsg.value = e.message
    toast.error(e.message)
  } finally {
    autoFoSaving.value = false
  }
}

function requestSwitchBackup() {
  if (busy.value || state.value?.mode === 'BACKUP_LOCKED') return
  confirmForceFailbackOpen.value = false
  peerNotReadyOpen.value = false
  confirmSwitchOpen.value = true
}

async function switchBackup(forceUnverified = false) {
  confirmSwitchOpen.value = false
  peerNotReadyOpen.value = false
  busy.value = true
  errMsg.value = ''
  try {
    const res = await api('/api/v1/failover/switch-backup', {
      method: 'POST',
      body: JSON.stringify({
        reason: reason.value,
        apply_gate: applyGate.value,
        force_unverified_backup: forceUnverified
      })
    })
    state.value = res.state
    toast.success(t('msgSwitchedBackup'))
    emit('updated')
  } catch (e: any) {
    if (e.action === 'REJECT_PEER_NOT_READY') {
      peerNotReadyCheck.value = e.payload?.peer_check || peerStatus.value
      peerNotReadyOpen.value = true
      if (e.payload?.peer_check) {
        peerStatus.value = e.payload.peer_check
      }
    } else {
      const msg = e.action === 'REJECT_UNHEALTHY_BACKUP' ? t('errSwitchBackupUnhealthy') : e.message
      errMsg.value = msg
      toast.error(msg)
    }
  } finally {
    busy.value = false
  }
}

async function recheckAndRetrySwitch() {
  await loadPeerStatus()
  if (peerStatus.value?.reachable && peerStatus.value?.peer?.healthy_for_takeover) {
    await switchBackup(false)
  } else {
    peerNotReadyCheck.value = peerStatus.value
  }
}

async function failback(forceOverride?: boolean) {
  if (busy.value || state.value?.mode === 'PRIMARY_ACTIVE') return
  const useForce = typeof forceOverride === 'boolean' ? forceOverride : force.value
  confirmSwitchOpen.value = false
  confirmForceFailbackOpen.value = false
  busy.value = true
  errMsg.value = ''
  try {
    const res = await api('/api/v1/failover/failback', {
      method: 'POST',
      body: JSON.stringify({ force: useForce, apply_gate: applyGate.value })
    })
    state.value = res.state
    force.value = false
    toast.success(t('msgFailbackDone'))
    emit('updated')
  } catch (e: any) {
    if (e.action === 'REJECT_HOLD_NOT_MET') {
      confirmForceFailbackReason.value = 'hold'
      confirmForceFailbackOpen.value = true
    } else if (e.action === 'REJECT_UNHEALTHY_PRIMARY') {
      confirmForceFailbackReason.value = 'unhealthy'
      confirmForceFailbackOpen.value = true
    } else {
      errMsg.value = e.message
      toast.error(e.message)
    }
  } finally {
    busy.value = false
  }
}

async function setRole(role: string) {
  if (busy.value) return
  const current = state.value?.hub_role === 'backup' ? 'backup' : 'primary'
  if (current === role) return
  busy.value = true
  errMsg.value = ''
  try {
    const res = await api('/api/v1/failover/set-role', {
      method: 'POST',
      body: JSON.stringify({ role })
    })
    state.value = res.state
    toast.success(role === 'backup' ? t('msgRoleBackup') : t('msgRolePrimary'))
    emit('updated')
  } catch (e: any) {
    errMsg.value = e.message
    toast.error(e.message)
  } finally {
    busy.value = false
  }
}

function formatEndpointLabel(val?: string): string {
  if (!val) return ''
  if (val === 'primary') return t('gatewayPrimary')
  if (val === 'backup') return t('gatewayBackup')
  return failoverModeLabel(val)
}

function summarizeHistory(h: any): string {
  const parts: string[] = []
  if (h.from || h.to) parts.push(`${formatEndpointLabel(h.from)} → ${formatEndpointLabel(h.to)}`)
  if (h.role) parts.push(h.role === 'backup' ? t('gatewayBackup') : t('gatewayPrimary'))
  if (h.reason) parts.push(h.reason)
  if (h.forced) parts.push(t('historyForcedTag'))
  if (h.operator) parts.push(t('historyOperatorFmt', { op: h.operator }))
  if (h.gate_applied) parts.push('XFRM Gate')
  return parts.join(' · ') || '-'
}

onMounted(load)
</script>

<template>
  <div>
    <div class="page-header">
      <h2 class="page-title">{{ t('navFailover') }}</h2>
    </div>
    <div v-if="!peerConfig?.enabled" class="alert-banner alert-unknown" style="font-size: 12.5px; line-height: 1.55;">
      {{ t('failoverSingleNodeTip') }}
    </div>
    <div v-if="errMsg" class="alert-banner alert-critical">{{ errMsg }}</div>

    <div v-if="state" class="kpi-strip" style="grid-template-columns: repeat(3, minmax(0, 1fr));">
      <div class="kpi-cell">
        <div class="kpi-label">{{ t('switchState') }}</div>
        <div style="margin-top: 2px;">
          <StatusDot
            :state="state.mode === 'PRIMARY_ACTIVE' ? 'ok' : state.mode === 'BACKUP_LOCKED' ? 'warn' : 'unknown'"
            :label="failoverModeLabel(state.mode)"
          />
        </div>
        <div class="kpi-sub">{{ t('backupLockHint') }}</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">{{ t('currentRoutePath') }}</div>
        <div class="kpi-value" style="font-size: 18px;">
          {{ state.active_path === 'backup' ? t('pathBackup') : t('pathPrimary') }}
        </div>
        <div class="kpi-sub">{{ t('consecFail', { n: state.consecutive_primary_failures }) }}</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-label">{{ t('localGatewayRole') }}</div>
        <div class="kpi-value" style="font-size: 18px;">
          {{ state.hub_role === 'backup' ? t('gatewayBackup') : t('gatewayPrimary') }}
        </div>
        <div class="row" style="margin-top: 6px; gap: 6px;">
          <button
            class="btn btn-sm"
            :class="state.hub_role !== 'backup' ? '' : 'btn-secondary'"
            :disabled="busy || state.hub_role !== 'backup'"
            @click="setRole('primary')"
          >{{ t('setPrimaryBtn') }}</button>
          <button
            class="btn btn-sm"
            :class="state.hub_role === 'backup' ? '' : 'btn-secondary'"
            :disabled="busy || state.hub_role === 'backup'"
            @click="setRole('backup')"
          >{{ t('setBackupBtn') }}</button>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom: 10px; gap: 10px;">
        <h3 style="margin: 0;">{{ t('peerCardTitle') }}</h3>
        <template v-if="peerConfig?.enabled">
          <StatusDot
            v-if="peerStatus"
            :state="peerStatus.reachable && peerStatus.peer?.healthy_for_takeover ? 'ok' : peerStatus.reachable ? 'warn' : 'critical'"
            :label="peerStatus.reachable ? (peerStatus.peer?.healthy_for_takeover ? t('peerTakeoverReady') : t('peerTakeoverNotReady')) : t('peerStatusOffline')"
          />
          <StatusDot v-else-if="peerStatusLoading" state="unknown" :label="t('peerStatusChecking')" />
        </template>
        <span v-else class="pill pill-unknown">{{ t('peerStatusNotConfigured') }}</span>
        <div class="spacer"></div>
        <button v-if="peerConfig?.enabled" class="btn btn-secondary btn-sm" :disabled="peerStatusLoading" @click="loadPeerStatus">
          {{ t('btnRefreshPeer') }}
        </button>
        <button class="btn btn-secondary btn-sm" @click="peerFormOpen = !peerFormOpen">
          {{ peerFormOpen ? t('btnHidePeerSetup') : t('btnOpenPeerSetup') }}
        </button>
      </div>

      <div v-if="peerConfig?.enabled" style="font-size: 13px; margin-bottom: 10px;">
        <div class="row" style="gap: 10px; flex-wrap: wrap;">
          <strong>{{ peerConfig.peer_name || peerConfig.peer_url }}</strong>
          <span class="code-chip">{{ peerConfig.peer_url }}</span>
          <template v-if="peerStatus?.peer">
            <span class="pill" :class="peerStatus.peer.healthy_for_takeover ? 'pill-ok' : 'pill-warn'">
              {{ t('peerOnlineTunnelsFmt', { online: peerStatus.peer.online_tunnels, total: peerStatus.peer.total_tunnels }) }}
            </span>
            <span class="muted">{{ t('peerLatencyFmt', { ms: peerStatus.latency_ms }) }}</span>
            <span class="muted">{{ t('peerProfileFmt', { id: peerStatus.peer.active_profile_id || '-' }) }}</span>
            <span v-if="peerStatus.peer.hub_public_ip" class="code-chip">{{ peerStatus.peer.hub_public_ip }}</span>
          </template>
          <span v-else-if="peerStatus?.error" style="color: var(--danger-fg); font-size: 12.5px;">
            {{ peerStatus.error }}
          </span>
        </div>

        <!-- Smart Primary -> Backup Sync Controls -->
        <div
          v-if="state?.hub_role !== 'backup'"
          style="margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--border);"
        >
          <div style="font-weight: 600; font-size: 13px; margin-bottom: 4px;">{{ t('peerSyncTitle') }}</div>
          <div class="muted" style="font-size: 12px; margin-bottom: 10px;">{{ t('peerSyncHint') }}</div>
          <div class="row" style="gap: 14px; flex-wrap: wrap;">
            <label style="display: flex; align-items: center; gap: 6px; cursor: pointer; font-size: 12.5px;">
              <input type="checkbox" v-model="syncPSKs" />
              <span>{{ t('peerSyncPskCb') }}</span>
            </label>
            <label style="display: flex; align-items: center; gap: 6px; cursor: pointer; font-size: 12.5px;">
              <input type="checkbox" v-model="syncApplyLive" />
              <span>{{ t('peerSyncApplyCb') }}</span>
            </label>
            <div class="spacer"></div>
            <button class="btn btn-primary btn-sm" :disabled="syncBusy" @click="runSyncToPeer">
              {{ syncBusy ? t('peerSyncing') : t('btnSyncToPeer') }}
            </button>
          </div>
          <div v-if="syncErr" class="alert-banner alert-critical" style="margin-top: 10px; margin-bottom: 0; font-size: 12.5px;">
            {{ syncErr }}
          </div>
          <div v-if="syncResult" class="alert-banner alert-ok" style="margin-top: 10px; margin-bottom: 0; font-size: 12.5px;">
            <div>
              <strong>
                {{ t('msgPeerSyncSuccess', { sites: syncResult.summary?.sites_synced ?? 0, ip: syncResult.summary?.preserved_hub_ip || '-', psks: syncResult.psks_synced ?? 0 }) }}
              </strong>
              · {{ syncResult.applied_live ? t('peerSyncAppliedTag') : t('peerSyncDraftTag') }}
            </div>
            <div v-if="syncResult.warnings?.length" style="margin-top: 6px; font-size: 12px;">
              <div v-for="(w, idx) in syncResult.warnings" :key="idx">• {{ w }}</div>
            </div>
          </div>
        </div>

        <!-- Level 3 Auto-Failover After Reconnect Timeout -->
        <div
          v-if="state?.hub_role !== 'backup'"
          style="margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--border);"
        >
          <div class="row" style="margin-bottom: 8px; gap: 8px;">
            <span style="font-weight: 600; font-size: 13px;">{{ t('autoFoTitle') }}</span>
            <span class="pill" :class="peerConfig.auto_failover_enabled ? 'pill-ok' : 'pill-unknown'">
              {{ peerConfig.auto_failover_enabled ? t('autoFoOnPill', { sec: (peerConfig.auto_failover_interval_sec || 10) * (peerConfig.auto_failover_threshold || 3) }) : t('autoFoOffPill') }}
            </span>
          </div>
          <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-bottom: 10px; font-size: 12.5px;">
            <input type="checkbox" v-model="autoFoForm.enabled" />
            <span>{{ t('autoFoEnableCb') }}</span>
          </label>
          <div class="grid-2" style="margin-bottom: 10px;">
            <div class="field" style="margin-bottom: 0;">
              <label>{{ t('autoFoIntervalLabel') }}</label>
              <input v-model.number="autoFoForm.interval_sec" type="number" min="5" max="60" class="input" />
            </div>
            <div class="field" style="margin-bottom: 0;">
              <label>{{ t('autoFoThresholdLabel') }}</label>
              <input v-model.number="autoFoForm.threshold" type="number" min="2" max="20" class="input" />
            </div>
          </div>
          <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-bottom: 8px; font-size: 12.5px;">
            <input type="checkbox" v-model="autoFoForm.degrade_enabled" />
            <span>{{ t('autoFoDegradeCb') }}</span>
          </label>
          <div
            v-if="autoFoForm.degrade_enabled"
            style="display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin-bottom: 10px;"
          >
            <div class="field" style="margin-bottom: 0;">
              <label>{{ t('autoFoMaxLossLabel') }}</label>
              <input v-model.number="autoFoForm.max_loss_pct" type="number" min="5" max="80" class="input" />
            </div>
            <div class="field" style="margin-bottom: 0;">
              <label>{{ t('autoFoMaxRttLabel') }}</label>
              <input v-model.number="autoFoForm.max_rtt_ms" type="number" min="50" max="2000" class="input" />
            </div>
            <div class="field" style="margin-bottom: 0;">
              <label>{{ t('autoFoMaxJitterLabel') }}</label>
              <input v-model.number="autoFoForm.max_jitter_ms" type="number" min="15" max="500" class="input" />
            </div>
          </div>
          <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-bottom: 8px; font-size: 12.5px;">
            <input type="checkbox" v-model="autoFoForm.apply_gate" />
            <span>{{ t('autoFoApplyGateCb') }}</span>
          </label>
          <div class="muted" style="font-size: 12px; margin-bottom: 4px;">
            {{ t('autoFoPreviewFmt', { sec: autoTimeoutSec }) }}
          </div>
          <div v-if="autoFoForm.degrade_enabled" class="muted" style="font-size: 12px; margin-bottom: 6px;">
            {{ t('autoFoPreviewSoftFmt', { loss: autoFoForm.max_loss_pct, rtt: autoFoForm.max_rtt_ms, jitter: autoFoForm.max_jitter_ms, sec: autoTimeoutSec }) }}
          </div>
          <div class="muted" style="font-size: 12px; margin-bottom: 10px;">
            {{ t('autoFoHillstoneNote') }}
          </div>
          <div class="row">
            <button class="btn btn-secondary btn-sm" :disabled="autoFoSaving" @click="saveAutoFailover">
              {{ t('btnSaveAutoFo') }}
            </button>
          </div>
        </div>
      </div>

      <div v-if="peerFormOpen" style="margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--border);">
        <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-bottom: 12px; font-weight: 500;">
          <input type="checkbox" v-model="peerForm.enabled" />
          <span>{{ t('peerEnableCb') }}</span>
        </label>

        <div class="grid-2">
          <div class="field">
            <label>{{ t('peerNameLabel') }}</label>
            <input v-model="peerForm.peer_name" class="input" :placeholder="t('peerNamePh')" />
          </div>
          <div class="field">
            <label>{{ t('peerUrlLabel') }}</label>
            <input v-model="peerForm.peer_url" class="input" :placeholder="t('peerUrlPh')" />
          </div>
        </div>

        <div class="field">
          <label>{{ t('peerTokenLabel') }}</label>
          <div class="row" style="gap: 8px;">
            <input
              v-model="peerForm.shared_token"
              class="input"
              style="flex: 1; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px;"
              :placeholder="peerConfig?.has_token ? t('peerTokenPhKeep') : t('peerTokenPhNew')"
            />
            <button type="button" class="btn btn-secondary btn-sm" @click="generatePairingToken">{{ t('btnGenToken') }}</button>
            <button v-if="peerForm.shared_token" type="button" class="btn btn-secondary btn-sm" @click="copyPairingToken">{{ t('btnCopyToken') }}</button>
          </div>
        </div>

        <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; margin-bottom: 10px; font-size: 12.5px;">
          <input type="checkbox" v-model="peerForm.allow_insecure_tls" />
          <span>{{ t('peerAllowInsecureCb') }}</span>
        </label>

        <div class="field">
          <label>{{ t('peerPinnedLabel') }}</label>
          <div class="row" style="gap: 8px;">
            <input
              v-model="peerForm.pinned_cert_sha256"
              class="input"
              style="flex: 1; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px;"
              :placeholder="t('peerPinnedPh')"
            />
            <button
              v-if="peerStatus?.peer_cert_sha256 && peerStatus.peer_cert_sha256 !== peerForm.pinned_cert_sha256"
              type="button"
              class="btn btn-secondary btn-sm"
              @click="pinObservedCert"
            >{{ t('btnPinObservedCert') }}</button>
          </div>
          <div v-if="peerConfig?.local_cert_sha256" class="muted" style="font-size: 11.5px; margin-top: 6px;">
            {{ t('peerLocalCertLabel') }}
            <span
              class="code-chip"
              style="cursor: pointer;"
              :title="t('clickToCopy')"
              @click="copyToClipboard(peerConfig.local_cert_sha256).then(() => toast.success(t('btnCopied')))"
            >{{ peerConfig.local_cert_sha256 }}</span>
          </div>
        </div>

        <div class="muted" style="font-size: 12px; margin-bottom: 12px;">{{ t('peerAllowlistTip') }}</div>

        <div class="row" style="gap: 8px;">
          <button class="btn btn-primary btn-sm" :disabled="peerSaving" @click="savePeerConfig">
            {{ t('btnSaveAndTestPeer') }}
          </button>
        </div>
      </div>
    </div>

    <div class="card">
      <h3>{{ t('switchOps') }}</h3>
      <div class="row" style="margin-bottom: 14px; align-items: flex-end; gap: 14px;">
        <div class="field" style="margin-bottom: 0; width: 240px;">
          <label>{{ t('switchReasonLabel') }}</label>
          <input v-model="reason" class="input" :placeholder="t('switchNotePh')" />
        </div>
        <label style="display: flex; align-items: center; gap: 6px; cursor: pointer; padding-bottom: 6px;">
          <input type="checkbox" v-model="applyGate" />
          <span>{{ t('gateCheckbox') }}</span>
        </label>
      </div>
      <div class="row">
        <button
          class="btn btn-danger-solid"
          :disabled="busy || state?.mode === 'BACKUP_LOCKED'"
          @click="requestSwitchBackup"
        >
          {{ state?.mode === 'BACKUP_LOCKED' ? t('alreadyBackupLocked') : t('btnSwitchBackup') }}
        </button>
        <div class="spacer"></div>
        <label style="display: flex; align-items: center; gap: 6px; cursor: pointer;">
          <input type="checkbox" v-model="force" />
          <span>{{ t('forceFailbackCb') }}</span>
        </label>
        <button
          class="btn btn-ok"
          :disabled="busy || state?.mode === 'PRIMARY_ACTIVE'"
          @click="failback()"
        >
          {{ state?.mode === 'PRIMARY_ACTIVE' ? t('alreadyPrimaryActive') : t('btnFailback') }}
        </button>
      </div>

      <div v-if="confirmSwitchOpen" class="alert-banner alert-warn" style="margin-top: 14px; margin-bottom: 0;">
        <div style="font-weight: 600; margin-bottom: 4px;">{{ t('confirmSwitchTitle') }}</div>
        <div style="font-size: 12.5px; margin-bottom: 10px;">
          {{ applyGate ? t('confirmSwitchGateWarn') : t('confirmSwitchSoftWarn') }}
        </div>
        <div class="row" style="gap: 8px;">
          <button class="btn btn-danger-solid btn-sm" :disabled="busy" @click="switchBackup()">{{ t('btnConfirmSwitch') }}</button>
          <button class="btn btn-secondary btn-sm" :disabled="busy" @click="confirmSwitchOpen = false">{{ t('btnCancel') }}</button>
        </div>
      </div>

      <div v-if="peerNotReadyOpen" class="alert-banner alert-critical" style="margin-top: 14px; margin-bottom: 0;">
        <div style="font-weight: 600; margin-bottom: 4px;">{{ t('confirmPeerNotReadyTitle') }}</div>
        <div style="font-size: 12.5px; margin-bottom: 10px;">
          <template v-if="!peerNotReadyCheck?.reachable">
            {{ t('confirmPeerNotReadyOffline', { err: peerNotReadyCheck?.error || t('peerUnreachable') }) }}
          </template>
          <template v-else>
            {{ t('confirmPeerNotReadyTunnels', { online: peerNotReadyCheck?.peer?.online_tunnels ?? 0, total: peerNotReadyCheck?.peer?.total_tunnels ?? 0 }) }}
          </template>
        </div>
        <div class="row" style="gap: 8px; flex-wrap: wrap;">
          <button class="btn btn-secondary btn-sm" :disabled="busy || peerStatusLoading" @click="recheckAndRetrySwitch">{{ t('btnRefreshAndRetryPeer') }}</button>
          <button class="btn btn-danger-solid btn-sm" :disabled="busy" @click="switchBackup(true)">{{ t('btnForceSwitchUnverified') }}</button>
          <button class="btn btn-secondary btn-sm" :disabled="busy" @click="peerNotReadyOpen = false">{{ t('btnCancel') }}</button>
        </div>
      </div>

      <div v-if="confirmForceFailbackOpen" class="alert-banner alert-warn" style="margin-top: 14px; margin-bottom: 0;">
        <div style="font-weight: 600; margin-bottom: 4px;">{{ t('confirmForceFailbackTitle') }}</div>
        <div style="font-size: 12.5px; margin-bottom: 10px;">
          {{ confirmForceFailbackReason === 'unhealthy' ? t('confirmForceUnhealthyDesc') : t('confirmForceFailbackDesc') }}
        </div>
        <div class="row" style="gap: 8px;">
          <button class="btn btn-ok btn-sm" :disabled="busy" @click="failback(true)">{{ t('btnForceFailbackNow') }}</button>
          <button class="btn btn-secondary btn-sm" :disabled="busy" @click="confirmForceFailbackOpen = false">{{ t('btnCancel') }}</button>
        </div>
      </div>
    </div>

    <div class="card" style="padding: 12px 16px;">
      <div class="row">
        <button class="btn btn-ghost btn-sm" @click="showHaGuide = !showHaGuide">
          {{ showHaGuide ? t('haGuideToggleHide') : t('haGuideToggleShow') }}
        </button>
      </div>
      <div v-if="showHaGuide" class="muted" style="margin-top: 10px; font-size: 12.5px; line-height: 1.7;">
        <div>{{ t('haGuideText1') }}</div>
        <div>{{ t('haGuideText2') }}</div>
        <div>{{ t('haGuideText3') }}</div>
      </div>
    </div>

    <div v-if="state?.history?.length" class="card card-flush">
      <div class="card-header">
        <h3>{{ t('switchHistory') }}</h3>
      </div>
      <table class="table">
        <thead>
          <tr>
            <th>{{ t('colTime') }}</th>
            <th>{{ t('colEvent') }}</th>
            <th>{{ t('colDetails') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(h, i) in state.history.slice().reverse()" :key="i">
            <td class="muted">{{ fmtDateTime(Math.round((h.at || 0) * 1000)) }}</td>
            <td><span class="code-chip" :title="h.event">{{ failoverEventLabel(h.event) }}</span></td>
            <td>{{ summarizeHistory(h) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
