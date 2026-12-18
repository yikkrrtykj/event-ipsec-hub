import { fmtDateTime, type MetricSample, type SyncedTimelineResponse } from '../api'
import { causeLabel, causeSummary, eventCategoryLabel, failoverModeLabel, lang, layerLabel, sourceLabel } from '../i18n'

export interface EvidenceReportInput {
  siteId: string
  timeline: SyncedTimelineResponse
  overview: any | null
  chartImages: string[]
  focusTsMs?: number | null
}

const escapeHtml = (raw: unknown) =>
  (raw == null ? '' : String(raw))
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')

const fmtPct = (num: number, den: number) => (den ? `${((num / den) * 100).toFixed(1)}%` : '-')
const fmtNum = (val: number | null, digits = 1) => (val !== null ? val.toFixed(digits) : '-')

function computeStats(samples: MetricSample[]) {
  let l1Up = 0, l1Down = 0, l1RttSum = 0, l1MaxRtt: number | null = null
  let l1LossSum = 0, l1MaxLoss: number | null = null
  let ikeUp = 0, childUp = 0, l2Down = 0, l2MaxRekeys = 0
  let peakRx = 0, peakTx = 0, totalXfrmErr = 0, totalNftDrop = 0
  let l4Checked = 0, l4Up = 0, l4RttSum = 0, l4MaxP95: number | null = null
  let l4LossSum = 0, l4MaxLoss: number | null = null

  for (const s of samples) {
    if (s.l1_outer_state === 1) {
      l1Up++
      l1RttSum += s.l1_outer_rtt_ms
      if (l1MaxRtt === null || s.l1_outer_rtt_ms > l1MaxRtt) l1MaxRtt = s.l1_outer_rtt_ms
    } else if (s.l1_outer_state === 0) {
      l1Down++
    }
    const l1LossPct = s.l1_outer_loss * 100
    l1LossSum += l1LossPct
    if (l1MaxLoss === null || l1LossPct > l1MaxLoss) l1MaxLoss = l1LossPct

    if (s.l2_ike_state === 1) ikeUp++
    if (s.l2_child_state === 1) childUp++
    if (s.l2_ike_state === 0 || s.l2_child_state === 0) l2Down++
    if (s.l2_rekeys_10m > l2MaxRekeys) l2MaxRekeys = s.l2_rekeys_10m

    const rxMbps = s.l3_rx_bps / 1_000_000
    const txMbps = s.l3_tx_bps / 1_000_000
    if (rxMbps > peakRx) peakRx = rxMbps
    if (txMbps > peakTx) peakTx = txMbps
    totalXfrmErr += s.l3_xfrm_err_delta || 0
    totalNftDrop += s.l3_nft_drop_delta || 0

    if (s.l4_udp_state >= 0) {
      l4Checked++
      if (s.l4_udp_state === 1) {
        l4Up++
        l4RttSum += s.l4_udp_rtt_ms
        if (l4MaxP95 === null || s.l4_udp_p95_ms > l4MaxP95) l4MaxP95 = s.l4_udp_p95_ms
      }
      const l4LossPct = s.l4_udp_loss * 100
      l4LossSum += l4LossPct
      if (l4MaxLoss === null || l4LossPct > l4MaxLoss) l4MaxLoss = l4LossPct
    }
  }

  const n = samples.length
  return {
    n,
    l1UpCount: l1Up,
    l1Known: l1Up + l1Down,
    l1AvgRtt: l1Up ? l1RttSum / l1Up : null,
    l1MaxRtt,
    l1AvgLoss: n ? l1LossSum / n : null,
    l1MaxLoss,
    ikeUp,
    childUp,
    l2Down,
    l2MaxRekeys,
    peakRxMbps: peakRx,
    peakTxMbps: peakTx,
    totalXfrmErr,
    totalNftDrop,
    l4CheckedCount: l4Checked,
    l4UpCount: l4Up,
    l4AvgRtt: l4Up ? l4RttSum / l4Up : null,
    l4MaxP95,
    l4AvgLoss: l4Checked ? l4LossSum / l4Checked : null,
    l4MaxLoss
  }
}

function makeReportFilename(siteId: string, nowMs: number) {
  const safeSite = (siteId || 'site').replace(/[^a-zA-Z0-9_-]+/g, '_')
  const d = new Date(nowMs)
  const pad = (x: number) => String(x).padStart(2, '0')
  return `vpn-evidence-${safeSite}-${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}.html`
}

export function generateEvidenceReportHtml(input: EvidenceReportInput): string {
  const isEn = lang.value === 'en'
  const tl = input.timeline
  const samples = tl.samples || []
  const events = tl.events || []
  const diag = tl.diagnosis
  const stats = computeStats(samples)

  const siteCard = (input.overview?.sites || []).find((r: any) => r?.sample?.site_id === input.siteId)
  const meta = siteCard?.meta || {}
  const lastSample = samples.length ? samples[samples.length - 1] : siteCard?.sample || null

  const nowMs = Date.now()
  const nowUtc = new Date(nowMs).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')
  const fromMs = tl.from_ms || (samples.length ? samples[0].ts_ms : nowMs)
  const toMs = tl.to_ms || (samples.length ? samples[samples.length - 1].ts_ms : nowMs)

  const hubId = lastSample?.hub_id || input.overview?.active_profile?.id || '-'
  const profileId = input.overview?.active_profile?.id || '-'
  const hubRoleText = (input.overview?.failover?.hub_role || 'primary') === 'backup'
    ? (isEn ? 'Backup Gateway' : '备网关')
    : (isEn ? 'Primary Gateway' : '主网关')
  const lanCidrs = Array.isArray(meta.lan_cidrs) && meta.lan_cidrs.length ? meta.lan_cidrs.join(', ') : '-'
  const ispLabel = meta.isp_label || lastSample?.isp_label || '-'

  const sevStyleMap: Record<string, [string, string, string]> = {
    ok: ['#f0fdf4', '#86efac', '#166534'],
    warning: ['#fffbeb', '#fcd34d', '#92400e'],
    critical: ['#fef2f2', '#fca5a5', '#991b1b']
  }
  const [verdictBg, verdictBorder, verdictText] = sevStyleMap[diag?.severity || ''] || ['#f4f4f5', '#d4d4d8', '#3f3f46']

  const l1Down = stats.l1Known - stats.l1UpCount
  const l1Badge =
    l1Down > 0 || (stats.l1MaxLoss ?? 0) >= 5
      ? { cls: 'badge-crit', txt: isEn ? 'Degraded / Loss' : '外网波动 / 丢包' }
      : stats.l1Known === 0
        ? { cls: 'badge-muted', txt: isEn ? 'Unverified' : '未采样' }
        : { cls: 'badge-ok', txt: isEn ? 'Healthy' : '正常' }

  const l2Badge =
    stats.l2Down > 0
      ? { cls: 'badge-crit', txt: isEn ? `${stats.l2Down} down sample(s)` : `发生 ${stats.l2Down} 次断线采样` }
      : { cls: 'badge-ok', txt: isEn ? '100% Connected' : '全程保持连通' }

  const l3Badge =
    stats.totalXfrmErr > 0 || stats.totalNftDrop > 0
      ? { cls: 'badge-warn', txt: isEn ? 'Drops Detected' : '存在错包或拦截' }
      : { cls: 'badge-ok', txt: isEn ? '0 Errors / Drops' : '0 错包 / 0 拦截' }

  const l4Badge =
    stats.l4CheckedCount === 0
      ? { cls: 'badge-muted', txt: isEn ? 'Not Configured' : '未启用内网探针' }
      : stats.l4UpCount < stats.l4CheckedCount || (stats.l4MaxLoss ?? 0) > 2
        ? { cls: 'badge-warn', txt: isEn ? 'Degraded / Loss' : '探测波动 / 不可达' }
        : { cls: 'badge-ok', txt: isEn ? 'Healthy (0% Loss)' : '全程可达' }

  const metaCell = (label: string, val: string) =>
    `<div class="meta-item"><div class="meta-label">${escapeHtml(label)}</div><div class="meta-val">${escapeHtml(val)}</div></div>`

  const layerRow = (layer: string, sub: string, badge: { cls: string; txt: string }, metric: string) =>
    `<tr><td><strong>${escapeHtml(layer)}</strong><br><span class="note-muted">${escapeHtml(sub)}</span></td><td><span class="badge ${badge.cls}">${escapeHtml(badge.txt)}</span></td><td>${escapeHtml(metric)}</td></tr>`

  const chartTitles = isEn
    ? ['L1 Outer WAN Latency & Loss', 'L2 IKE / IPsec Tunnel State', 'L3 Tunnel Throughput & Kernel Drops', 'L4 End-to-End LAN Probe']
    : ['L1 外层公网延迟与丢包', 'L2 IKE / IPsec 隧道连通状态', 'L3 隧道吞吐带宽与内核加解密/拦截计数', 'L4 端到端内网健康探针']

  const chartsHtml = input.chartImages?.length
    ? input.chartImages.map((src, idx) => `<div class="chart-card"><div class="chart-caption">${escapeHtml(chartTitles[idx] || `Layer ${idx + 1}`)}</div><img src="${escapeHtml(src)}" alt="${escapeHtml(chartTitles[idx] || '')}" /></div>`).join('')
    : `<div class="empty-box">${escapeHtml(isEn ? 'Chart snapshots unavailable.' : '未能获取图表图像快照。')}</div>`

  const maxEvents = 200
  const eventsRowsHtml = events.length
    ? events.slice(0, maxEvents).map((ev) => {
        const [sevCls, zhSev, enSev] =
          ev.severity === 'critical' ? ['badge-crit', '严重', 'Critical']
            : ev.severity === 'warning' ? ['badge-warn', '告警', 'Warning']
              : ['badge-ok', '通知', 'Info']
        return `<tr><td class="mono">${escapeHtml(fmtDateTime(ev.ts_ms))}</td><td><span class="badge ${sevCls}">${escapeHtml(isEn ? enSev : zhSev)}</span></td><td>${escapeHtml(layerLabel(ev.layer))}</td><td><span class="chip">${escapeHtml(eventCategoryLabel(ev.category))}</span></td><td>${escapeHtml(sourceLabel(ev.source))}</td><td>${escapeHtml(ev.title)}</td></tr>`
      }).join('')
    : `<tr><td colspan="6" class="empty-cell">${escapeHtml(isEn ? 'No anomaly events or alerts were recorded in this window.' : '该时间窗口内未触发任何断线事件或异常告警，全链路运行平稳。')}</td></tr>`

  const truncatedEventsNote = events.length > maxEvents
    ? `<div class="note-muted">${escapeHtml(isEn ? `Showing first ${maxEvents} of ${events.length} events.` : `共 ${events.length} 条记录，报告正文仅展示前 ${maxEvents} 条。`)}</div>`
    : ''
  const evidenceChipsHtml = diag?.evidence?.length
    ? `<div class="chips-row">${diag.evidence.map((e) => `<span class="chip">${escapeHtml(e)}</span>`).join('')}</div>`
    : ''

  const titleText = isEn ? 'IPsec VPN Link Operations & Incident Evidence Report' : 'IPsec VPN 链路运行与故障定责证据报告'
  const subtitleText = isEn
    ? 'Synchronized 4-Layer Telemetry Attribution · Exported from Event IPsec Hub'
    : '基于四层同轴实时遥测数据生成 · 可用于业务复盘与责任边界核验'

  return `<!doctype html>
<html lang="${isEn ? 'en' : 'zh-CN'}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(titleText)} - ${escapeHtml(input.siteId)}</title>
<style>
  @page { size: A4; margin: 12mm; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; color: #09090b; background: #f4f4f5; font-size: 13px; line-height: 1.55; }
  .toolbar { position: sticky; top: 0; z-index: 20; background: #18181b; color: #fafafa; padding: 10px 20px; display: flex; align-items: center; gap: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.18); }
  .toolbar-title { font-weight: 600; font-size: 13px; margin-right: auto; }
  .tool-btn { border: 1px solid #3f3f46; background: #27272a; color: #fafafa; border-radius: 6px; padding: 6px 14px; font-size: 12.5px; font-weight: 500; cursor: pointer; }
  .tool-btn.primary { background: #10b981; border-color: #10b981; color: #052e16; font-weight: 600; }
  .sheet { max-width: 1020px; margin: 20px auto; background: #ffffff; border: 1px solid #e4e4e7; border-radius: 8px; padding: 28px 32px; box-shadow: 0 1px 4px rgba(0,0,0,0.05); }
  .doc-header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 2px solid #18181b; padding-bottom: 14px; margin-bottom: 18px; }
  .doc-title { font-size: 21px; font-weight: 700; margin: 0 0 4px 0; letter-spacing: -0.01em; }
  .doc-sub { font-size: 12px; color: #52525b; }
  .doc-meta-right { text-align: right; font-size: 11.5px; color: #52525b; white-space: nowrap; }
  h2.sec-title { font-size: 14.5px; font-weight: 700; margin: 20px 0 10px 0; padding-left: 8px; border-left: 3px solid #18181b; }
  .meta-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px 12px; background: #fafafa; border: 1px solid #e4e4e7; border-radius: 6px; padding: 12px 14px; }
  .meta-item { min-width: 0; }
  .meta-label { font-size: 11px; color: #71717a; }
  .meta-val { font-size: 12.5px; font-weight: 600; color: #09090b; word-break: break-all; }
  .verdict-box { background: ${verdictBg}; border: 1px solid ${verdictBorder}; color: ${verdictText}; border-radius: 6px; padding: 12px 16px; margin-bottom: 12px; page-break-inside: avoid; }
  .verdict-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .verdict-pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 600; background: rgba(255,255,255,0.75); border: 1px solid ${verdictBorder}; }
  .verdict-summary { font-size: 14px; font-weight: 700; }
  .chips-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .chip { display: inline-block; background: #f4f4f5; border: 1px solid #e4e4e7; border-radius: 4px; padding: 1px 6px; font-size: 11px; color: #27272a; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  table.grid-table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 10px; }
  table.grid-table th, table.grid-table td { border: 1px solid #e4e4e7; padding: 7px 9px; text-align: left; vertical-align: top; }
  table.grid-table th { background: #f4f4f5; font-weight: 600; color: #27272a; }
  .badge { display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; white-space: nowrap; }
  .badge-ok { background: #dcfce7; color: #166534; }
  .badge-warn { background: #fef3c7; color: #92400e; }
  .badge-crit { background: #fee2e2; color: #991b1b; }
  .badge-muted { background: #f4f4f5; color: #52525b; }
  .note-muted { font-size: 11.5px; color: #52525b; margin-top: 4px; }
  .chart-card { border: 1px solid #e4e4e7; border-radius: 6px; padding: 8px 10px; margin-bottom: 10px; background: #ffffff; page-break-inside: avoid; }
  .chart-caption { font-size: 11.5px; font-weight: 600; color: #3f3f46; margin-bottom: 4px; }
  .chart-card img { width: 100%; height: auto; display: block; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: nowrap; font-size: 11.5px; }
  .empty-cell, .empty-box { text-align: center; color: #71717a; padding: 14px; border: 1px dashed #d4d4d8; border-radius: 6px; }
  .doc-footer { margin-top: 18px; padding-top: 10px; border-top: 1px solid #e4e4e7; font-size: 11px; color: #71717a; display: flex; justify-content: space-between; }
  @media print {
    body { background: #ffffff; }
    .no-print { display: none !important; }
    .sheet { max-width: none; margin: 0; border: none; border-radius: 0; box-shadow: none; padding: 0; }
    .verdict-box, table.grid-table th, .meta-grid, .badge { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  }
</style>
</head>
<body>
  <div class="toolbar no-print">
    <div class="toolbar-title">${escapeHtml(titleText)} · ${escapeHtml(input.siteId)}</div>
    <button class="tool-btn" id="btn-download-html">${escapeHtml(isEn ? 'Download HTML Archive' : '下载 HTML 存档')}</button>
    <button class="tool-btn primary" onclick="window.print()">${escapeHtml(isEn ? 'Print / Save as PDF' : '打印 / 另存为 PDF')}</button>
  </div>
  <div class="sheet">
    <div class="doc-header">
      <div><h1 class="doc-title">${escapeHtml(titleText)}</h1><div class="doc-sub">${escapeHtml(subtitleText)}</div></div>
      <div class="doc-meta-right"><div>${escapeHtml(isEn ? 'Generated At' : '生成时间')}: ${escapeHtml(fmtDateTime(nowMs))}</div><div>UTC: ${escapeHtml(nowUtc)}</div></div>
    </div>
    <div class="meta-grid">
      ${metaCell(isEn ? 'Peer Site ID / Name' : '对端站点标识 / 名称', `${input.siteId} (${meta.display_name || '-'})`)}
      ${metaCell(isEn ? 'Peer Public IP' : '对端公网 IP', meta.peer_public_ip || '-')}
      ${metaCell(isEn ? 'Peer LAN CIDRs' : '对端内网网段', lanCidrs)}
      ${metaCell(isEn ? 'Local Tunnel / Probe Target' : '本端隧道口 / 内网探针目标', `${meta.tunnel_local_cidr || '-'} → ${meta.probe_target || '-'}`)}
      ${metaCell(isEn ? 'Hub Gateway / Profile' : '本端网关 / 生效配置', `${hubId} (${profileId})`)}
      ${metaCell(isEn ? 'Gateway Role & HA State' : '网关角色与主备状态', `${hubRoleText} · ${failoverModeLabel(input.overview?.failover?.mode || '')}`)}
      ${metaCell((isEn ? 'Analysis Time Window' : '统计时间窗口') + (input.focusTsMs ? (isEn ? ' (Focused)' : ' (事件聚焦)') : ''), `${fmtDateTime(fromMs)} ~ ${fmtDateTime(toMs)}`)}
      ${metaCell(isEn ? 'Telemetry Samples / ISP' : '采样点数 / 线路标签', `${stats.n} ${isEn ? 'pts' : '条'} · ${ispLabel}`)}
    </div>
    <h2 class="sec-title">${escapeHtml(isEn ? '1. Root-Cause Verdict & 4-Layer Boundary Summary' : '一、核心定责结论与四层分界核验')}</h2>
    <div class="verdict-box">
      <div class="verdict-head">
        <span class="verdict-pill">${escapeHtml(causeLabel(diag?.code || ''))}</span>
        <span class="verdict-summary">${escapeHtml(causeSummary(diag) || '-')}</span>
        <span class="chip">${escapeHtml(diag?.code || '-')}</span>
      </div>
      ${evidenceChipsHtml}
    </div>
    <table class="grid-table">
      <thead><tr><th style="width:190px;">${escapeHtml(isEn ? 'Monitoring Layer' : '排查层级与分界意义')}</th><th style="width:135px;">${escapeHtml(isEn ? 'Window Status' : '窗口状态判定')}</th><th>${escapeHtml(isEn ? 'Quantitative Metrics' : '关键量化指标')}</th></tr></thead>
      <tbody>
        ${layerRow(
          `L1 ${isEn ? 'Outer WAN Link' : '外层公网链路'}`,
          isEn ? 'Isolates venue/ISP WAN quality' : '界定运营商/场馆宽带质量',
          l1Badge,
          isEn
            ? `Reachability ${fmtPct(stats.l1UpCount, stats.l1Known)} · Avg RTT ${fmtNum(stats.l1AvgRtt)} ms (Peak ${fmtNum(stats.l1MaxRtt)} ms) · Avg Loss ${fmtNum(stats.l1AvgLoss)}% (Peak ${fmtNum(stats.l1MaxLoss)}%)`
            : `公网在线率 ${fmtPct(stats.l1UpCount, stats.l1Known)} · 平均延迟 ${fmtNum(stats.l1AvgRtt)} ms（峰值 ${fmtNum(stats.l1MaxRtt)} ms）· 平均丢包 ${fmtNum(stats.l1AvgLoss)}%（峰值 ${fmtNum(stats.l1MaxLoss)}%）`
        )}
        ${layerRow(
          `L2 ${isEn ? 'IPsec VPN Tunnel' : 'IPsec 加密隧道'}`,
          isEn ? 'Verifies IKE & Child SA stability' : '界定网关 VPN 握手是否掉线',
          l2Badge,
          isEn
            ? `IKE SA Uptime ${fmtPct(stats.ikeUp, stats.n)} · IPsec SA Uptime ${fmtPct(stats.childUp, stats.n)} · Peak 10m Rekeys: ${stats.l2MaxRekeys}`
            : `IKE 一阶段在线率 ${fmtPct(stats.ikeUp, stats.n)} · IPsec 数据隧道在线率 ${fmtPct(stats.childUp, stats.n)} · 10分钟最大重协商次数 ${stats.l2MaxRekeys} 次`
        )}
        ${layerRow(
          `L3 ${isEn ? 'Kernel XFRM / ACL' : '网关内核转发与策略'}`,
          isEn ? 'Proves zero crypto/MTU/ACL drops' : '界定网关加解密与防火墙放行',
          l3Badge,
          isEn
            ? `Peak Rx ${stats.peakRxMbps.toFixed(2)} Mbps / Tx ${stats.peakTxMbps.toFixed(2)} Mbps · Total XFRM Errors: ${stats.totalXfrmErr} · ACL Drops: ${stats.totalNftDrop}`
            : `峰值入带宽 ${stats.peakRxMbps.toFixed(2)} Mbps / 出带宽 ${stats.peakTxMbps.toFixed(2)} Mbps · 累计 XFRM 错包 ${stats.totalXfrmErr} 个 · 策略拦截 ${stats.totalNftDrop} 个`
        )}
        ${layerRow(
          `L4 ${isEn ? 'End-to-End LAN Probe' : '端到端内网健康探针'}`,
          isEn ? 'Verifies encrypted inner path' : '实测隧道内部业务可达性与丢包',
          l4Badge,
          stats.l4CheckedCount === 0
            ? (isEn ? 'Probe target not enabled' : '未配置内网健康探测目标')
            : isEn
              ? `Reachability ${fmtPct(stats.l4UpCount, stats.l4CheckedCount)} · Avg RTT ${fmtNum(stats.l4AvgRtt)} ms (Max P95 ${fmtNum(stats.l4MaxP95)} ms) · Avg Loss ${fmtNum(stats.l4AvgLoss)}% (Peak ${fmtNum(stats.l4MaxLoss)}%)`
              : `内网可达率 ${fmtPct(stats.l4UpCount, stats.l4CheckedCount)} · 平均延迟 ${fmtNum(stats.l4AvgRtt)} ms（最高 P95 ${fmtNum(stats.l4MaxP95)} ms）· 平均丢包 ${fmtNum(stats.l4AvgLoss)}%（峰值 ${fmtNum(stats.l4MaxLoss)}%）`
        )}
      </tbody>
    </table>
    <h2 class="sec-title">${escapeHtml(isEn ? '2. Synchronized 4-Layer Telemetry Charts' : '二、四层同轴实时监控波形证据')}</h2>
    ${chartsHtml}
    <h2 class="sec-title">${escapeHtml(isEn ? `3. Window Events & Alerts (${events.length})` : `三、统计窗口事件与告警明细（共 ${events.length} 条）`)}</h2>
    <table class="grid-table">
      <thead><tr><th style="width:145px;">${escapeHtml(isEn ? 'Timestamp' : '时间')}</th><th style="width:65px;">${escapeHtml(isEn ? 'Severity' : '级别')}</th><th style="width:115px;">${escapeHtml(isEn ? 'Layer' : '层级')}</th><th style="width:135px;">${escapeHtml(isEn ? 'Event' : '事件类型')}</th><th style="width:85px;">${escapeHtml(isEn ? 'Source' : '来源')}</th><th>${escapeHtml(isEn ? 'Description' : '说明')}</th></tr></thead>
      <tbody>${eventsRowsHtml}</tbody>
    </table>
    ${truncatedEventsNote}
    <div class="doc-footer">
      <span>Event IPsec Hub · ${escapeHtml(isEn ? 'Self-Contained Offline Evidence Report' : '自包含离线证据报告（无外链依赖）')}</span>
      <span>${escapeHtml(isEn ? 'Site' : '站点')}: ${escapeHtml(input.siteId)}</span>
    </div>
  </div>
  <script>
    (function () {
      var btn = document.getElementById('btn-download-html');
      if (!btn) return;
      btn.addEventListener('click', function () {
        var html = '<!doctype html>\\n' + document.documentElement.outerHTML;
        var url = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));
        var a = document.createElement('a');
        a.href = url;
        a.download = ${JSON.stringify(makeReportFilename(input.siteId, nowMs))};
        a.click();
        URL.revokeObjectURL(url);
      });
    })();
  </script>
</body>
</html>`
}

export function openEvidenceReport(input: EvidenceReportInput): 'opened' | 'downloaded' {
  const html = generateEvidenceReportHtml(input)
  const w = window.open('', '_blank')
  if (w) {
    w.document.open()
    w.document.write(html)
    w.document.close()
    return 'opened'
  }
  const url = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }))
  const a = document.createElement('a')
  a.href = url
  a.download = makeReportFilename(input.siteId, Date.now())
  a.click()
  URL.revokeObjectURL(url)
  return 'downloaded'
}
