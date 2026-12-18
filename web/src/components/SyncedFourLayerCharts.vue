<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts/core'
import { BarChart, LineChart } from 'echarts/charts'
import {
  AxisPointerComponent,
  GridComponent,
  LegendComponent,
  MarkAreaComponent,
  MarkLineComponent,
  TitleComponent,
  TooltipComponent
} from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'
import { fmtTime, type MetricSample, type TimelineEvent } from '../api'
import { causeLabel, eventCategoryLabel, lang, t } from '../i18n'
import { theme } from '../theme'

echarts.use([
  LineChart,
  BarChart,
  TitleComponent,
  LegendComponent,
  TooltipComponent,
  GridComponent,
  AxisPointerComponent,
  MarkLineComponent,
  MarkAreaComponent,
  CanvasRenderer
])

const props = defineProps<{
  samples: MetricSample[]
  events: TimelineEvent[]
  focusTsMs?: number | null
}>()

const chartHeights = [180, 155, 185, 185]
const chartEls: HTMLElement[] = []
const hovered = ref<MetricSample | null>(null)
let charts: echarts.EChartsType[] = []

function nearestSampleIndex(samples: MetricSample[], targetTsMs: number): number {
  let lo = 0
  let hi = samples.length - 1
  while (lo < hi) {
    const mid = (lo + hi) >> 1
    if (samples[mid].ts_ms < targetTsMs) lo = mid + 1
    else hi = mid
  }
  if (lo > 0 && Math.abs(samples[lo - 1].ts_ms - targetTsMs) <= Math.abs(samples[lo].ts_ms - targetTsMs)) {
    return lo - 1
  }
  return lo
}

function buildMarkLines(times: string[], samples: MetricSample[], events: TimelineEvent[], isDark: boolean) {
  if (!samples.length || !events.length) return { labeled: [] as any[], plain: [] as any[] }
  const minGap = Math.max(3, Math.floor(samples.length * 0.16))
  const mapped = events.map((ev) => ({ ev, bestIdx: nearestSampleIndex(samples, ev.ts_ms) }))
  mapped.sort((a, b) => a.bestIdx - b.bestIdx)

  const labeled: any[] = []
  const plain: any[] = []
  const bg = isDark ? '#141418' : '#ffffff'
  let lastLabeledIdx = -9999

  for (const { ev, bestIdx } of mapped) {
    const color = ev.severity === 'critical' ? '#ef4444' : ev.severity === 'warning' ? '#f59e0b' : '#2563eb'
    const base = { xAxis: times[bestIdx], lineStyle: { color, type: 'dashed', width: 1.4 } }
    plain.push({ ...base, label: { show: false } })
    const canLabel = bestIdx - lastLabeledIdx >= minGap
    if (canLabel) lastLabeledIdx = bestIdx
    labeled.push({
      ...base,
      label: canLabel
        ? {
            show: true,
            rotate: 0,
            position: 'end',
            distance: 6,
            formatter: eventCategoryLabel(ev.category),
            color,
            backgroundColor: bg,
            borderColor: color,
            borderWidth: 1,
            borderRadius: 4,
            padding: [2, 5],
            fontSize: 10
          }
        : { show: false }
    })
  }
  return { labeled, plain }
}

const saPoint = (val: number) => ({
  value: val,
  symbolSize: val === 0 ? 7 : 0,
  itemStyle: val === 0 ? { color: '#ef4444' } : undefined
})

function buildFourOptions(isDark: boolean, disableAnimation = false): any[] {
  const titleColor = isDark ? '#fafafa' : '#09090b'
  const axisColor = isDark ? '#a1a1aa' : '#71717a'
  const samples = props.samples || []

  const times: string[] = []
  const l1Rtt: (number | null)[] = []
  const l1Loss: number[] = []
  const ikeData: any[] = []
  const childData: any[] = []
  const rxBw: number[] = []
  const txBw: number[] = []
  const errDrop: number[] = []
  const udpRtt: (number | null)[] = []
  const udpP95: (number | null)[] = []
  const udpLoss: number[] = []
  const outageAreas: any[] = []

  let startIdx = -1
  for (let i = 0; i < samples.length; i++) {
    const s = samples[i]
    times.push(fmtTime(s.ts_ms))
    l1Rtt.push(s.l1_outer_state === 0 ? null : Number(s.l1_outer_rtt_ms.toFixed(1)))
    l1Loss.push(Number((s.l1_outer_loss * 100).toFixed(1)))
    ikeData.push(saPoint(s.l2_ike_state))
    childData.push(saPoint(s.l2_child_state))
    rxBw.push(Number((s.l3_rx_bps / 1_000_000).toFixed(2)))
    txBw.push(Number((s.l3_tx_bps / 1_000_000).toFixed(2)))
    errDrop.push(s.l3_xfrm_err_delta + s.l3_nft_drop_delta)
    udpRtt.push(s.l4_udp_state <= 0 ? null : Number(s.l4_udp_rtt_ms.toFixed(1)))
    udpP95.push(s.l4_udp_state <= 0 ? null : Number(s.l4_udp_p95_ms.toFixed(1)))
    udpLoss.push(Number((s.l4_udp_loss * 100).toFixed(1)))

    if (samples.length >= 2) {
      const down = s.l2_ike_state === 0 || s.l2_child_state === 0 || s.l4_udp_state === 0 || s.l1_outer_state === 0
      if (down && startIdx < 0) startIdx = i
      else if (!down && startIdx >= 0) {
        outageAreas.push([{ xAxis: times[startIdx] }, { xAxis: times[i] }])
        startIdx = -1
      }
    }
  }
  if (samples.length >= 2 && startIdx >= 0) {
    const endIdx = samples.length - 1
    outageAreas.push([{ xAxis: times[startIdx === endIdx && startIdx > 0 ? startIdx - 1 : startIdx] }, { xAxis: times[endIdx] }])
  }

  const { labeled: markLinesLabeled, plain: markLinesPlain } = buildMarkLines(times, samples, props.events || [], isDark)
  const outageBg = isDark ? 'rgba(239, 68, 68, 0.18)' : 'rgba(239, 68, 68, 0.12)'
  const plainMarkArea = outageAreas.length ? { silent: true, itemStyle: { color: outageBg }, label: { show: false }, data: outageAreas } : undefined
  const labeledMarkArea = outageAreas.length
    ? { silent: true, itemStyle: { color: outageBg }, label: { show: true, position: 'insideTop', color: '#ef4444', fontSize: 10.5, formatter: () => t('outageAreaLabel') }, data: outageAreas }
    : undefined

  const axisLabel = { color: axisColor, fontSize: 11 }
  const splitLine = { lineStyle: { color: isDark ? '#27272a' : '#f4f4f5' } }
  const xAxis = { type: 'category', data: times, axisLabel, axisLine: { lineStyle: { color: isDark ? '#27272a' : '#e4e4e7' } }, axisPointer: { show: true } }
  const baseGrid = { left: 60, right: 54, top: disableAnimation ? 62 : 58, bottom: 26 }
  const tooltip = {
    trigger: 'axis',
    confine: true,
    backgroundColor: isDark ? '#141418' : '#ffffff',
    borderColor: isDark ? '#27272a' : '#e4e4e7',
    borderWidth: 1,
    textStyle: { color: titleColor, fontSize: 12 }
  }
  const common = (titleKey: string) => ({
    ...(disableAnimation ? { animation: false, legend: { right: 8, top: 3, itemWidth: 14, itemHeight: 8, textStyle: { color: axisColor, fontSize: 10.5 } } } : {}),
    backgroundColor: 'transparent',
    title: { text: t(titleKey), left: 8, top: 4, textStyle: { color: titleColor, fontSize: 12.5, fontWeight: 600 } },
    xAxis
  })

  return [
    {
      ...common('chartL1Title'),
      tooltip,
      grid: baseGrid,
      yAxis: [
        { type: 'value', name: 'RTT (ms)', nameTextStyle: axisLabel, axisLabel, splitLine },
        { type: 'value', name: t('axisLoss'), min: 0, max: 100, nameTextStyle: axisLabel, axisLabel, splitLine: { show: false } }
      ],
      series: [
        { name: t('seriesOuterRtt'), type: 'line', smooth: true, connectNulls: false, showSymbol: false, lineStyle: { width: 1.8 }, itemStyle: { color: isDark ? '#fafafa' : '#18181b' }, data: l1Rtt, markLine: { silent: true, symbol: 'none', data: markLinesLabeled }, markArea: plainMarkArea },
        { name: t('seriesOuterLoss'), type: 'bar', yAxisIndex: 1, itemStyle: { color: 'rgba(239, 68, 68, 0.55)' }, data: l1Loss }
      ]
    },
    {
      ...common('chartL2Title'),
      grid: { ...baseGrid, left: 68 },
      tooltip: {
        ...tooltip,
        formatter: (params: any) => {
          if (!Array.isArray(params) || !params.length) return ''
          const lines = params.map((p: any) => {
            const val = typeof p.value === 'object' && p.value !== null ? p.value.value : p.value
            return `${p.marker} ${p.seriesName}: <strong>${val === 1 ? t('stOnline') : val === 0 ? t('stOffline') : t('stUnknown')}</strong>`
          })
          return `${params[0].axisValueLabel || ''}<br/>${lines.join('<br/>')}`
        }
      },
      yAxis: {
        type: 'value', min: -1, max: 1, interval: 1, splitLine,
        axisLabel: { color: axisColor, fontSize: 11, margin: 10, formatter: (v: number) => (v === 1 ? t('stOnline') : v === 0 ? t('stOffline') : t('stUnknown')) }
      },
      series: [
        { name: 'IKE SA', type: 'line', step: 'end', showSymbol: true, lineStyle: { width: 2 }, areaStyle: { color: isDark ? 'rgba(16, 185, 129, 0.10)' : 'rgba(16, 185, 129, 0.08)' }, itemStyle: { color: '#10b981' }, data: ikeData, markLine: { silent: true, symbol: 'none', data: markLinesPlain }, markArea: labeledMarkArea },
        { name: 'IPsec SA', type: 'line', step: 'end', showSymbol: true, lineStyle: { width: 1.8, type: 'dashed' }, itemStyle: { color: '#0284c7' }, data: childData }
      ]
    },
    {
      ...common('chartL3Title'),
      tooltip,
      grid: baseGrid,
      yAxis: [
        { type: 'value', name: t('axisBw'), nameTextStyle: axisLabel, axisLabel, splitLine },
        { type: 'value', name: t('axisErrs'), minInterval: 1, nameTextStyle: axisLabel, axisLabel, splitLine: { show: false } }
      ],
      series: [
        { name: t('seriesRxBw'), type: 'line', smooth: true, showSymbol: false, lineStyle: { width: 1.8 }, areaStyle: { opacity: isDark ? 0.14 : 0.08 }, itemStyle: { color: '#10b981' }, data: rxBw, markLine: { silent: true, symbol: 'none', data: markLinesPlain }, markArea: plainMarkArea },
        { name: t('seriesTxBw'), type: 'line', smooth: true, showSymbol: false, lineStyle: { width: 1.8 }, areaStyle: { opacity: isDark ? 0.1 : 0.06 }, itemStyle: { color: isDark ? '#71717a' : '#3f3f46' }, data: txBw },
        { name: t('seriesDropErr'), type: 'bar', yAxisIndex: 1, itemStyle: { color: '#f59e0b' }, data: errDrop }
      ]
    },
    {
      ...common('chartL4Title'),
      tooltip,
      grid: baseGrid,
      yAxis: [
        { type: 'value', name: 'RTT (ms)', nameTextStyle: axisLabel, axisLabel, splitLine },
        { type: 'value', name: t('axisLoss'), min: 0, max: 100, nameTextStyle: axisLabel, axisLabel, splitLine: { show: false } }
      ],
      series: [
        { name: t('seriesUdpRtt'), type: 'line', smooth: true, connectNulls: false, showSymbol: false, lineStyle: { width: 1.8 }, itemStyle: { color: '#10b981' }, data: udpRtt, markLine: { silent: true, symbol: 'none', data: markLinesPlain }, markArea: plainMarkArea },
        { name: t('seriesUdpP95'), type: 'line', smooth: true, connectNulls: false, showSymbol: false, lineStyle: { type: 'dotted', width: 1.6 }, itemStyle: { color: '#d97706' }, data: udpP95 },
        { name: t('seriesUdpLoss'), type: 'bar', yAxisIndex: 1, itemStyle: { color: 'rgba(239, 68, 68, 0.55)' }, data: udpLoss }
      ]
    }
  ]
}

function renderCharts() {
  if (charts.length !== 4) return
  const samples = props.samples || []
  hovered.value = samples.length
    ? props.focusTsMs && props.focusTsMs > 0
      ? samples[nearestSampleIndex(samples, props.focusTsMs)]
      : samples[samples.length - 1]
    : null

  const opts = buildFourOptions(theme.value === 'dark', false)
  charts.forEach((ch, i) => ch.setOption(opts[i], true))
  if (samples.length > 0) nextTick(handleResize)
}

function exportChartImages(): string[] {
  if (!props.samples?.length) return []
  const opts = buildFourOptions(false, true)
  const container = document.createElement('div')
  container.style.cssText = 'position:fixed;left:-10000px;top:0;width:960px;height:215px;pointer-events:none;opacity:0;'
  document.body.appendChild(container)
  const images: string[] = []
  try {
    const tmp = echarts.init(container, undefined, { renderer: 'canvas', width: 960, height: 215 })
    try {
      for (const opt of opts) {
        tmp.setOption(opt, true)
        images.push(tmp.getDataURL({ type: 'png', pixelRatio: 2, backgroundColor: '#ffffff' }))
      }
    } finally {
      tmp.dispose()
    }
  } finally {
    container.remove()
  }
  return images
}

defineExpose({ exportChartImages })

function handleResize() {
  for (const ch of charts) ch.resize()
}

onMounted(() => {
  charts = chartEls.filter(Boolean).map((el) => {
    const inst = echarts.init(el)
    inst.group = 'vpn-4layer-sync'
    inst.on('updateAxisPointer', (ev: any) => {
      const idx = ev?.axesInfo?.[0]?.value
      if (typeof idx === 'number' && props.samples[idx]) hovered.value = props.samples[idx]
    })
    return inst
  })
  echarts.connect('vpn-4layer-sync')
  renderCharts()
  window.addEventListener('resize', handleResize)
})

watch(() => [props.samples, props.events, props.focusTsMs, lang.value, theme.value], renderCharts)

onBeforeUnmount(() => {
  window.removeEventListener('resize', handleResize)
  for (const ch of charts) ch.dispose()
  charts = []
})
</script>

<template>
  <div>
    <div v-if="hovered" class="card" style="padding: 10px 16px; margin-bottom: 12px;">
      <div class="row" style="font-size: 12.5px;">
        <span class="code-chip">{{ fmtTime(hovered.ts_ms) }}</span>
        <span>{{ t('hoverOuter') }} <strong>{{ hovered.l1_outer_rtt_ms.toFixed(1) }} ms</strong> ({{ (hovered.l1_outer_loss * 100).toFixed(0) }}%)</span>
        <span>IKE <strong>{{ hovered.l2_ike_state === 1 ? t('stOnline') : hovered.l2_ike_state === 0 ? t('stOffline') : '-' }}</strong></span>
        <span>IPsec <strong>{{ hovered.l2_child_state === 1 ? t('stOnline') : hovered.l2_child_state === 0 ? t('stOffline') : '-' }}</strong></span>
        <span>{{ t('hoverBw') }} <strong>{{ (hovered.l3_rx_bps / 1e6).toFixed(2) }}/{{ (hovered.l3_tx_bps / 1e6).toFixed(2) }} Mbps</strong></span>
        <span>{{ t('hoverProbe') }} <strong>{{ hovered.l4_udp_state === 1 ? `${hovered.l4_udp_rtt_ms.toFixed(1)} ms` : hovered.l4_udp_state === 0 ? t('stOffline') : t('stUnknown') }}</strong></span>
        <div class="spacer"></div>
        <span class="pill" :class="hovered.root_cause === 'VPN_HEALTHY_APP_SUSPECT' ? 'pill-ok' : 'pill-warn'">
          {{ causeLabel(hovered.root_cause) }}
        </span>
      </div>
    </div>

    <div v-show="samples.length > 0">
      <div v-for="(h, idx) in chartHeights" :key="idx" class="card" style="padding: 12px 10px;">
        <div :ref="(el) => { if (el) chartEls[idx] = el as HTMLElement }" :style="{ width: '100%', height: `${h}px` }"></div>
      </div>
    </div>
    <div v-if="!samples.length" class="card muted" style="padding: 32px 20px; text-align: center;">
      {{ t('noTelemetry') }}
    </div>
  </div>
</template>
