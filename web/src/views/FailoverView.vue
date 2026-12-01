<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, fmtDateTime } from '../api'
import { failoverEventLabel, failoverModeLabel, t } from '../i18n'
import { toast } from '../toast'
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
const showHaGuide = ref(false)
const errMsg = ref('')

async function load() {
  errMsg.value = ''
  try {
    const res = await api('/api/v1/failover')
    state.value = res.state
  } catch (e: any) {
    errMsg.value = e.message
  }
}

function requestSwitchBackup() {
  if (busy.value || state.value?.mode === 'BACKUP_LOCKED') return
  confirmForceFailbackOpen.value = false
  confirmSwitchOpen.value = true
}

async function switchBackup() {
  confirmSwitchOpen.value = false
  busy.value = true
  errMsg.value = ''
  try {
    const res = await api('/api/v1/failover/switch-backup', {
      method: 'POST',
      body: JSON.stringify({ reason: reason.value, apply_gate: applyGate.value })
    })
    state.value = res.state
    toast.success(t('msgSwitchedBackup'))
    emit('updated')
  } catch (e: any) {
    const msg = e.action === 'REJECT_UNHEALTHY_BACKUP' ? t('errSwitchBackupUnhealthy') : e.message
    errMsg.value = msg
    toast.error(msg)
  } finally {
    busy.value = false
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
    <div class="alert-banner alert-unknown" style="font-size: 12.5px; line-height: 1.55;">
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
          <button class="btn btn-danger-solid btn-sm" :disabled="busy" @click="switchBackup">{{ t('btnConfirmSwitch') }}</button>
          <button class="btn btn-secondary btn-sm" :disabled="busy" @click="confirmSwitchOpen = false">{{ t('btnCancel') }}</button>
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
