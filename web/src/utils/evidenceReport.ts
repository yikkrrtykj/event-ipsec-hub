import { fmtDateTime, type MetricSample, type SyncedTimelineResponse } from '../api'
import { causeLabel, causeSummary, eventCategoryLabel, failoverModeLabel, lang, layerLabel, sourceLabel } from '../i18n'

export interface EvidenceReportInput {
  siteId: string
  timeline: SyncedTimelineResponse
  overview: any | null
  chartImages: string[]
  focusTsMs?: number | null
}

function escapeHtml(raw: unknown): string {
  const s = raw === null || raw === undefined ? '' : String(raw)
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function fmtPct(num: number, den: number): string {
  if (!den) return '-'
  return `${((num / den) * 100).toFixed(1)}%`
}

function avg(nums: number[]): number | null {
  if (!nums.length) return null
  return nums.reduce((a, b) => a + b, 0) / nums.length
}

function maxVal(nums: number[]): number | null {
  if (!nums.length) return null
  let m = nums[0]
  for (let i = 1; i < nums.length; i++) {
    if (nums[i] > m) m = nums[i]
  }
  return m
}

function computeStats(samples: MetricSample[]) {
  const n = samples.length
  const l1Up = samples.filter((s) => s.l1_outer_state === 1)
  const l1Down = samples.filter((s) => s.l1_outer_state === 0)
  const l1Known = l1Up.length + l1Down.length
  const l1AvgRtt = avg(l1Up.map((s) => s.l1_outer_rtt_ms))
  const l1MaxRtt = maxVal(l1Up.map((s) => s.l1_outer_rtt_ms))
  const l1AvgLoss = avg(samples.map((s) => s.l1_outer_loss * 100))
  const l1MaxLoss = maxVal(samples.map((s) => s.l1_outer_loss * 100))

  const ikeUp = samples.filter((s) => s.l2_ike_state === 1).length
  const childUp = samples.filter((s) => s.l2_child_state === 1).length
  const l2Down = samples.filter((s) => s.l2_ike_state === 0 || s.l2_child_state === 0).length
  const l2MaxRekeys = maxVal(samples.map((s) => s.l2_rekeys_10m)) ?? 0

  const peakRxMbps = maxVal(samples.map((s) => s.l3_rx_bps / 1_000_000)) ?? 0
  const peakTxMbps = maxVal(samples.map((s) => s.l3_tx_bps / 1_000_000)) ?? 0
  const totalXfrmErr = samples.reduce((acc, s) => acc + (s.l3_xfrm_err_delta || 0), 0)
  const totalNftDrop = samples.reduce((acc, s) => acc + (s.l3_nft_drop_delta || 0), 0)

  const l4Checked = samples.filter((s) => s.l4_udp_state >= 0)
  const l4Up = l4Checked.filter((s) => s.l4_udp_state === 1)
  const l4AvgRtt = avg(l4Up.map((s) => s.l4_udp_rtt_ms))
  const l4MaxP95 = maxVal(l4Up.map((s) => s.l4_udp_p95_ms))
  const l4AvgLoss = avg(l4Checked.map((s) => s.l4_udp_loss * 100))
  const l4MaxLoss = maxVal(l4Checked.map((s) => s.l4_udp_loss * 100))

  return {
    n,
    l1UpCount: l1Up.length,
    l1DownCount: l1Down.length,
    l1Known,
    l1AvgRtt,
    l1MaxRtt,
    l1AvgLoss,
    l1MaxLoss,
    ikeUp,
    childUp,
    l2Down,
    l2MaxRekeys,
    peakRxMbps,
    peakTxMbps,
    totalXfrmErr,
    totalNftDrop,
    l4CheckedCount: l4Checked.length,
    l4UpCount: l4Up.length,
    l4AvgRtt,
    l4MaxP95,
    l4AvgLoss,
    l4MaxLoss
  }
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
  const hubRoleRaw = input.overview?.failover?.hub_role || 'primary'
  const hubRoleText = hubRoleRaw === 'backup' ? (isEn ? 'Backup Gateway' : '备网关') : (isEn ? 'Primary Gateway' : '主网关')
  const failoverModeText = failoverModeLabel(input.overview?.failover?.mode || '')

  const displayName = meta.display_name || '-'
  const peerPublicIp = meta.peer_public_ip || '-'
  const lanCidrs = Array.isArray(meta.lan_cidrs) && meta.lan_cidrs.length ? meta.lan_cidrs.join(', ') : '-'
  const tunnelCidr = meta.tunnel_local_cidr || '-'
  const probeTarget = meta.probe_target || '-'
  const ispLabel = meta.isp_label || lastSample?.isp_label || '-'

  const sev = diag?.severity || 'unknown'
  const verdictBg =
    sev === 'ok' ? '#f0fdf4' : sev === 'warning' ? '#fffbeb' : sev === 'critical' ? '#fef2f2' : '#f4f4f5'
  const verdictBorder =
    sev === 'ok' ? '#86efac' : sev === 'warning' ? '#fcd34d' : sev === 'critical' ? '#fca5a5' : '#d4d4d8'
  const verdictText =
    sev === 'ok' ? '#166534' : sev === 'warning' ? '#92400e' : sev === 'critical' ? '#991b1b' : '#3f3f46'

  const l1Badge =
    stats.l1DownCount > 0 || (stats.l1MaxLoss ?? 0) >= 5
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

  const safeSiteForFile = (input.siteId || 'site').replace(/[^a-zA-Z0-9_-]+/g, '_')
  const d = new Date(nowMs)
  const pad = (x: number) => String(x).padStart(2, '0')
  const fileStamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}`
  const reportFilename = `vpn-evidence-${safeSiteForFile}-${fileStamp}.html`

  const chartTitles = isEn
    ? ['L1 Outer WAN Latency & Loss', 'L2 IKE / IPsec Tunnel State', 'L3 Tunnel Throughput & Kernel Drops', 'L4 End-to-End LAN Probe']
    : ['L1 外层公网延迟与丢包', 'L2 IKE / IPsec 隧道连通状态', 'L3 隧道吞吐带宽与内核加解密/拦截计数', 'L4 端到端内网健康探针']

  const chartsHtml =
    input.chartImages && input.chartImages.length
      ? input.chartImages
          .map(
            (src, idx) => `
          <div class="chart-card">
            <div class="chart-caption">${escapeHtml(chartTitles[idx] || `Layer ${idx + 1}`)}</div>
            <img src="${escapeHtml(src)}" alt="${escapeHtml(chartTitles[idx] || '')}" />
          </div>`
          )
          .join('')
      : `<div class="empty-box">${escapeHtml(isEn ? 'Chart snapshots unavailable.' : '未能获取图表图像快照。')}</div>`

  const maxEvents = 200
  const displayedEvents = events.slice(0, maxEvents)
  const eventsRowsHtml = displayedEvents.length
    ? displayedEvents
        .map((ev) => {
          const sevLabel =
            ev.severity === 'critical'
              ? isEn
                ? 'Critical'
                : '严重'
              : ev.severity === 'warning'
                ? isEn
                  ? 'Warning'
                  : '告警'
                : isEn
                  ? 'Info'
                  : '通知'
          const sevBadge = ev.severity === 'critical' ? 'badge-crit' : ev.severity === 'warning' ? 'badge-warn' : 'badge-ok'
          return `
            <tr>
              <td class="mono">${escapeHtml(fmtDateTime(ev.ts_ms))}</td>
              <td><span class="badge ${sevBadge}">${escapeHtml(sevLabel)}</span></td>
              <td>${escapeHtml(layerLabel(ev.layer))}</td>
              <td><span class="chip">${escapeHtml(eventCategoryLabel(ev.category))}</span></td>
              <td>${escapeHtml(sourceLabel(ev.source))}</td>
              <td>${escapeHtml(ev.title)}</td>
            </tr>`
        })
        .join('')
    : `<tr><td colspan="6" class="empty-cell">${escapeHtml(
        isEn ? 'No anomaly events or alerts were recorded in this window.' : '该时间窗口内未触发任何断线事件或异常告警，全链路运行平稳。'
      )}</td></tr>`

  const truncatedEventsNote =
    events.length > maxEvents
      ? `<div class="note-muted">${escapeHtml(
          isEn ? `Showing first ${maxEvents} of ${events.length} events.` : `共 ${events.length} 条记录，报告正文仅展示前 ${maxEvents} 条。`
        )}</div>`
      : ''

  const evidenceChipsHtml =
    diag?.evidence && diag.evidence.length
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
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    color: #09090b;
    background: #f4f4f5;
    font-size: 13px;
    line-height: 1.55;
  }
  .toolbar {
    position: sticky;
    top: 0;
    z-index: 20;
    background: #18181b;
    color: #fafafa;
    padding: 10px 20px;
    display: flex;
    align-items: center;
    gap: 10px;
    box-shadow: 0 2px 8px rgba(0,0,0,0.18);
  }
  .toolbar-title { font-weight: 600; font-size: 13px; margin-right: auto; }
  .tool-btn {
    border: 1px solid #3f3f46;
    background: #27272a;
    color: #fafafa;
    border-radius: 6px;
    padding: 6px 14px;
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
  }
  .tool-btn.primary { background: #10b981; border-color: #10b981; color: #052e16; font-weight: 600; }
  .sheet {
    max-width: 1020px;
    margin: 20px auto;
    background: #ffffff;
    border: 1px solid #e4e4e7;
    border-radius: 8px;
    padding: 28px 32px;
    box-shadow: 0 1px 4px rgba(0,0,0,0.05);
  }
  .doc-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    border-bottom: 2px solid #18181b;
    padding-bottom: 14px;
    margin-bottom: 18px;
  }
  .doc-title { font-size: 21px; font-weight: 700; margin: 0 0 4px 0; letter-spacing: -0.01em; }
  .doc-sub { font-size: 12px; color: #52525b; }
  .doc-meta-right { text-align: right; font-size: 11.5px; color: #52525b; white-space: nowrap; }
  h2.sec-title {
    font-size: 14.5px;
    font-weight: 700;
    margin: 20px 0 10px 0;
    padding-left: 8px;
    border-left: 3px solid #18181b;
  }
  .meta-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px 12px;
    background: #fafafa;
    border: 1px solid #e4e4e7;
    border-radius: 6px;
    padding: 12px 14px;
  }
  .meta-item { min-width: 0; }
  .meta-label { font-size: 11px; color: #71717a; }
  .meta-val { font-size: 12.5px; font-weight: 600; color: #09090b; word-break: break-all; }
  .verdict-box {
    background: ${verdictBg};
    border: 1px solid ${verdictBorder};
    color: ${verdictText};
    border-radius: 6px;
    padding: 12px 16px;
    margin-bottom: 12px;
    page-break-inside: avoid;
  }
  .verdict-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .verdict-pill {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 600;
    background: rgba(255,255,255,0.75);
    border: 1px solid ${verdictBorder};
  }
  .verdict-summary { font-size: 14px; font-weight: 700; }
  .chips-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .chip {
    display: inline-block;
    background: #f4f4f5;
    border: 1px solid #e4e4e7;
    border-radius: 4px;
    padding: 1px 6px;
    font-size: 11px;
    color: #27272a;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  table.grid-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
    margin-bottom: 10px;
  }
  table.grid-table th, table.grid-table td {
    border: 1px solid #e4e4e7;
    padding: 7px 9px;
    text-align: left;
    vertical-align: top;
  }
  table.grid-table th {
    background: #f4f4f5;
    font-weight: 600;
    color: #27272a;
  }
  .badge {
    display: inline-block;
    padding: 1px 7px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    white-space: nowrap;
  }
  .badge-ok { background: #dcfce7; color: #166534; }
  .badge-warn { background: #fef3c7; color: #92400e; }
  .badge-crit { background: #fee2e2; color: #991b1b; }
  .badge-muted { background: #f4f4f5; color: #52525b; }
  .note-muted { font-size: 11.5px; color: #52525b; margin-top: 4px; }
  .chart-card {
    border: 1px solid #e4e4e7;
    border-radius: 6px;
    padding: 8px 10px;
    margin-bottom: 10px;
    background: #ffffff;
    page-break-inside: avoid;
  }
  .chart-caption { font-size: 11.5px; font-weight: 600; color: #3f3f46; margin-bottom: 4px; }
  .chart-card img { width: 100%; height: auto; display: block; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: nowrap; font-size: 11.5px; }
  .empty-cell, .empty-box { text-align: center; color: #71717a; padding: 14px; border: 1px dashed #d4d4d8; border-radius: 6px; }
  .doc-footer {
    margin-top: 18px;
    padding-top: 10px;
    border-top: 1px solid #e4e4e7;
    font-size: 11px;
    color: #71717a;
    display: flex;
    justify-content: space-between;
  }
  @media print {
    body { background: #ffffff; }
    .no-print { display: none !important; }
    .sheet {
      max-width: none;
      margin: 0;
      border: none;
      border-radius: 0;
      box-shadow: none;
      padding: 0;
    }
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
      <div>
        <h1 class="doc-title">${escapeHtml(titleText)}</h1>
        <div class="doc-sub">${escapeHtml(subtitleText)}</div>
      </div>
      <div class="doc-meta-right">
        <div>${escapeHtml(isEn ? 'Generated At' : '生成时间')}: ${escapeHtml(fmtDateTime(nowMs))}</div>
        <div>UTC: ${escapeHtml(nowUtc)}</div>
      </div>
    </div>

    <div class="meta-grid">
      <div class="meta-item">
        <div class="meta-label">${escapeHtml(isEn ? 'Peer Site ID / Name' : '对端站点标识 / 名称')}</div>
        <div class="meta-val">${escapeHtml(input.siteId)} (${escapeHtml(displayName)})</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">${escapeHtml(isEn ? 'Peer Public IP' : '对端公网 IP')}</div>
        <div class="meta-val">${escapeHtml(peerPublicIp)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">${escapeHtml(isEn ? 'Peer LAN CIDRs' : '对端内网网段')}</div>
        <div class="meta-val">${escapeHtml(lanCidrs)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">${escapeHtml(isEn ? 'Local Tunnel / Probe Target' : '本端隧道口 / 内网探针目标')}</div>
        <div class="meta-val">${escapeHtml(tunnelCidr)} → ${escapeHtml(probeTarget)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">${escapeHtml(isEn ? 'Hub Gateway / Profile' : '本端网关 / 生效配置')}</div>
        <div class="meta-val">${escapeHtml(hubId)} (${escapeHtml(profileId)})</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">${escapeHtml(isEn ? 'Gateway Role & HA State' : '网关角色与主备状态')}</div>
        <div class="meta-val">${escapeHtml(hubRoleText)} · ${escapeHtml(failoverModeText)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">${escapeHtml(isEn ? 'Analysis Time Window' : '统计时间窗口')}${input.focusTsMs ? (isEn ? ' (Focused)' : ' (事件聚焦)') : ''}</div>
        <div class="meta-val">${escapeHtml(fmtDateTime(fromMs))} ~ ${escapeHtml(fmtDateTime(toMs))}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">${escapeHtml(isEn ? 'Telemetry Samples / ISP' : '采样点数 / 线路标签')}</div>
        <div class="meta-val">${escapeHtml(String(stats.n))} ${escapeHtml(isEn ? 'pts' : '条')} · ${escapeHtml(ispLabel)}</div>
      </div>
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
      <thead>
        <tr>
          <th style="width: 190px;">${escapeHtml(isEn ? 'Monitoring Layer' : '排查层级与分界意义')}</th>
          <th style="width: 135px;">${escapeHtml(isEn ? 'Window Status' : '窗口状态判定')}</th>
          <th>${escapeHtml(isEn ? 'Quantitative Metrics' : '关键量化指标')}</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td><strong>L1 ${escapeHtml(isEn ? 'Outer WAN Link' : '外层公网链路')}</strong><br><span class="note-muted">${escapeHtml(isEn ? 'Isolates venue/ISP WAN quality' : '界定运营商/场馆宽带质量')}</span></td>
          <td><span class="badge ${l1Badge.cls}">${escapeHtml(l1Badge.txt)}</span></td>
          <td>${escapeHtml(
            isEn
              ? `Reachability ${fmtPct(stats.l1UpCount, stats.l1Known)} · Avg RTT ${stats.l1AvgRtt !== null ? stats.l1AvgRtt.toFixed(1) : '-'} ms (Peak ${stats.l1MaxRtt !== null ? stats.l1MaxRtt.toFixed(1) : '-'} ms) · Avg Loss ${stats.l1AvgLoss !== null ? stats.l1AvgLoss.toFixed(1) : '-'}% (Peak ${stats.l1MaxLoss !== null ? stats.l1MaxLoss.toFixed(1) : '-'}%)`
              : `公网在线率 ${fmtPct(stats.l1UpCount, stats.l1Known)} · 平均延迟 ${stats.l1AvgRtt !== null ? stats.l1AvgRtt.toFixed(1) : '-'} ms（峰值 ${stats.l1MaxRtt !== null ? stats.l1MaxRtt.toFixed(1) : '-'} ms）· 平均丢包 ${stats.l1AvgLoss !== null ? stats.l1AvgLoss.toFixed(1) : '-'}%（峰值 ${stats.l1MaxLoss !== null ? stats.l1MaxLoss.toFixed(1) : '-'}%）`
          )}</td>
        </tr>
        <tr>
          <td><strong>L2 ${escapeHtml(isEn ? 'IPsec VPN Tunnel' : 'IPsec 加密隧道')}</strong><br><span class="note-muted">${escapeHtml(isEn ? 'Verifies IKE & Child SA stability' : '界定网关 VPN 握手是否掉线')}</span></td>
          <td><span class="badge ${l2Badge.cls}">${escapeHtml(l2Badge.txt)}</span></td>
          <td>${escapeHtml(
            isEn
              ? `IKE SA Uptime ${fmtPct(stats.ikeUp, stats.n)} · IPsec SA Uptime ${fmtPct(stats.childUp, stats.n)} · Peak 10m Rekeys: ${stats.l2MaxRekeys}`
              : `IKE 一阶段在线率 ${fmtPct(stats.ikeUp, stats.n)} · IPsec 数据隧道在线率 ${fmtPct(stats.childUp, stats.n)} · 10分钟最大重协商次数 ${stats.l2MaxRekeys} 次`
          )}</td>
        </tr>
        <tr>
          <td><strong>L3 ${escapeHtml(isEn ? 'Kernel XFRM / ACL' : '网关内核转发与策略')}</strong><br><span class="note-muted">${escapeHtml(isEn ? 'Proves zero crypto/MTU/ACL drops' : '界定网关加解密与防火墙放行')}</span></td>
          <td><span class="badge ${l3Badge.cls}">${escapeHtml(l3Badge.txt)}</span></td>
          <td>${escapeHtml(
            isEn
              ? `Peak Rx ${stats.peakRxMbps.toFixed(2)} Mbps / Tx ${stats.peakTxMbps.toFixed(2)} Mbps · Total XFRM Errors: ${stats.totalXfrmErr} · ACL Drops: ${stats.totalNftDrop}`
              : `峰值入带宽 ${stats.peakRxMbps.toFixed(2)} Mbps / 出带宽 ${stats.peakTxMbps.toFixed(2)} Mbps · 累计 XFRM 错包 ${stats.totalXfrmErr} 个 · 策略拦截 ${stats.totalNftDrop} 个`
          )}</td>
        </tr>
        <tr>
          <td><strong>L4 ${escapeHtml(isEn ? 'End-to-End LAN Probe' : '端到端内网健康探针')}</strong><br><span class="note-muted">${escapeHtml(isEn ? 'Verifies encrypted inner path' : '实测隧道内部业务可达性与丢包')}</span></td>
          <td><span class="badge ${l4Badge.cls}">${escapeHtml(l4Badge.txt)}</span></td>
          <td>${escapeHtml(
            stats.l4CheckedCount === 0
              ? isEn
                ? 'Probe target not enabled'
                : '未配置内网健康探测目标'
              : isEn
                ? `Reachability ${fmtPct(stats.l4UpCount, stats.l4CheckedCount)} · Avg RTT ${stats.l4AvgRtt !== null ? stats.l4AvgRtt.toFixed(1) : '-'} ms (Max P95 ${stats.l4MaxP95 !== null ? stats.l4MaxP95.toFixed(1) : '-'} ms) · Avg Loss ${stats.l4AvgLoss !== null ? stats.l4AvgLoss.toFixed(1) : '-'}% (Peak ${stats.l4MaxLoss !== null ? stats.l4MaxLoss.toFixed(1) : '-'}%)`
                : `内网可达率 ${fmtPct(stats.l4UpCount, stats.l4CheckedCount)} · 平均延迟 ${stats.l4AvgRtt !== null ? stats.l4AvgRtt.toFixed(1) : '-'} ms（最高 P95 ${stats.l4MaxP95 !== null ? stats.l4MaxP95.toFixed(1) : '-'} ms）· 平均丢包 ${stats.l4AvgLoss !== null ? stats.l4AvgLoss.toFixed(1) : '-'}%（峰值 ${stats.l4MaxLoss !== null ? stats.l4MaxLoss.toFixed(1) : '-'}%）`
          )}</td>
        </tr>
      </tbody>
    </table>

    <h2 class="sec-title">${escapeHtml(isEn ? '2. Synchronized 4-Layer Telemetry Charts' : '二、四层同轴实时监控波形证据')}</h2>
    ${chartsHtml}

    <h2 class="sec-title">${escapeHtml(isEn ? `3. Window Events & Alerts (${events.length})` : `三、统计窗口事件与告警明细（共 ${events.length} 条）`)}</h2>
    <table class="grid-table">
      <thead>
        <tr>
          <th style="width: 145px;">${escapeHtml(isEn ? 'Timestamp' : '时间')}</th>
          <th style="width: 65px;">${escapeHtml(isEn ? 'Severity' : '级别')}</th>
          <th style="width: 115px;">${escapeHtml(isEn ? 'Layer' : '层级')}</th>
          <th style="width: 135px;">${escapeHtml(isEn ? 'Event' : '事件类型')}</th>
          <th style="width: 85px;">${escapeHtml(isEn ? 'Source' : '来源')}</th>
          <th>${escapeHtml(isEn ? 'Description' : '说明')}</th>
        </tr>
      </thead>
      <tbody>
        ${eventsRowsHtml}
      </tbody>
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
        var blob = new Blob([html], { type: 'text/html;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = ${JSON.stringify(reportFilename)};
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
  const safeSite = (input.siteId || 'site').replace(/[^a-zA-Z0-9_-]+/g, '_')
  const d = new Date()
  const pad = (x: number) => String(x).padStart(2, '0')
  const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}`
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `vpn-evidence-${safeSite}-${stamp}.html`
  a.click()
  URL.revokeObjectURL(url)
  return 'downloaded'
}
