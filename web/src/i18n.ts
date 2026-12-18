import { ref } from 'vue'
import type { DiagnosisResult } from './api'

export type Lang = 'zh' | 'en'

function detectInitialLang(): Lang {
  try {
    const saved = localStorage.getItem('ipsecvpn_lang')
    if (saved === 'en' || saved === 'zh') return saved
  } catch {
    // ignore storage errors
  }
  return 'zh'
}

export const lang = ref<Lang>(detectInitialLang())

function syncDocumentTitle(l: Lang) {
  if (typeof document !== 'undefined') {
    document.documentElement.lang = l === 'en' ? 'en' : 'zh-CN'
    document.title = l === 'en' ? 'VPN Gateway Console · event-ipsec-hub' : 'VPN 网关控制台 · event-ipsec-hub'
  }
}
syncDocumentTitle(lang.value)

export function setLang(next: Lang) {
  lang.value = next
  try {
    localStorage.setItem('ipsecvpn_lang', next)
  } catch {
    // ignore
  }
  syncDocumentTitle(next)
}

export function toggleLang() {
  setLang(lang.value === 'zh' ? 'en' : 'zh')
}

type Pair = readonly [string, string]
const pick = (table: Record<string, Pair>, key: string, fallback = key): string => {
  const entry = table[key]
  return entry ? entry[lang.value === 'en' ? 1 : 0] : fallback
}

const dict: Record<string, Pair> = {
  // Nav & Chrome
  brandTitle: ['VPN 网关', 'VPN Gateway'],
  consoleTitle: ['VPN 网关控制台', 'VPN Gateway Console'],
  loading: ['加载中...', 'Loading...'],
  navGroupGateway: ['网关与配置', 'Gateway'],
  navGroupOps: ['监控与高可用', 'Monitoring & HA'],
  navGroupSystem: ['系统管理', 'System'],
  navDashboard: ['概览', 'Overview'],
  navConfig: ['VPN 通道', 'VPN Tunnels'],
  navDiagnostics: ['链路监控', 'Link Monitor'],
  navEvents: ['事件日志', 'Event Log'],
  navExport: ['配置导出', 'Config Export'],
  navFailover: ['主备切换', 'Failover'],
  navAlerts: ['告警管理', 'Alerts'],
  navSecurity: ['系统设置', 'Settings'],
  roleAdmin: ['管理员', 'Admin'],
  roleReadonly: ['只读', 'Read-only'],
  mustChangePass: ['请前往「系统设置」修改初始密码', 'Please change the initial password in Settings.'],
  demoEnv: ['演示环境', 'Demo Mode'],
  logout: ['退出', 'Sign Out'],
  username: ['账号', 'Username'],
  password: ['密码', 'Password'],
  totpLabel: ['动态验证码（未开启可留空）', '2FA Code (leave blank if disabled)'],
  totpPlaceholder: ['6 位数字', '6-digit code'],
  loginBtn: ['登录', 'Sign In'],

  // Dashboard
  seedDemo: ['生成示例监控数据', 'Load Demo Telemetry'],
  refresh: ['刷新', 'Refresh'],
  notActivated: ['未启用', 'Inactive'],
  savedConfigsCount: ['已保存 {n} 份配置', '{n} saved profile(s)'],
  failoverState: ['主备状态', 'Failover Status'],
  gatewayPrimary: ['主网关', 'Primary'],
  gatewayBackup: ['备网关', 'Backup'],
  pathPrimary: ['主路', 'Primary'],
  pathBackup: ['备路', 'Backup'],
  agentService: ['网关服务', 'Gateway Agent'],
  agentOnline: ['运行中', 'Running'],
  agentOffline: ['未连接', 'Disconnected'],
  tunnelList: ['VPN 通道列表', 'VPN Tunnels'],
  noTunnelData: ['暂无通道监控数据。', 'No tunnel telemetry available yet.'],
  colPeerSite: ['对端站点', 'Peer Site'],
  colOuterLink: ['外层链路', 'WAN Link'],
  colTunnelState: ['隧道状态', 'Tunnel'],
  colBandwidth: ['实时带宽', 'Throughput'],
  colLanProbe: ['内网探针', 'LAN Probe'],
  colAction: ['操作', 'Action'],
  stateDown: ['中断', 'Down'],
  stateConnected: ['已连通', 'Up'],
  stateDisconnected: ['未连接', 'Down'],
  stateUnreachable: ['不通', 'Unreachable'],
  stateUnchecked: ['未检测', 'Unchecked'],
  lossPrefix: ['丢包', 'Loss'],
  errCountPrefix: ['异常计数', 'Drops'],
  viewMonitor: ['查看监控', 'Monitor'],
  btnReconnect: ['重连', 'Reconnect'],
  btnRekey: ['重协商', 'Rekey'],
  msgReconnectDone: ['已向站点 {site} 下发隧道重连指令。', 'Reconnect triggered for site {site}.'],
  msgRekeyDone: ['已向站点 {site} 下发 IPsec SA 重协商指令。', 'IPsec SA rekey triggered for site {site}.'],
  autoRefreshOff: ['自动刷新：关闭', 'Auto-Refresh: Off'],
  autoRefresh15s: ['自动刷新：15 秒', 'Auto-Refresh: 15s'],
  autoRefresh30s: ['自动刷新：30 秒', 'Auto-Refresh: 30s'],
  autoRefresh60s: ['自动刷新：60 秒', 'Auto-Refresh: 60s'],
  liveUpdating: ['实时刷新中', 'Live'],
  tabTunnels: ['通道列表', 'Tunnels'],
  tabPsk: ['预共享密钥 (PSK)', 'Pre-Shared Keys'],
  tabYamlRev: ['YAML 与版本', 'YAML & Revisions'],
  editGatewayBtn: ['编辑网关参数', 'Gateway Settings'],
  newTunnelBtn: ['+ 新建通道', '+ New Tunnel'],
  editTunnelBtn: ['编辑', 'Edit'],
  drawerNewTunnel: ['新建 VPN 通道', 'New VPN Tunnel'],
  drawerEditTunnel: ['编辑 VPN 通道', 'Edit VPN Tunnel'],
  btnDone: ['完成', 'Done'],
  colPskStatus: ['密钥状态', 'PSK'],
  pskConfigured: ['已配置', 'Configured'],
  pskUnconfigured: ['未配置', 'Missing'],
  colSelectorMode: ['协商模式', 'Selector Mode'],
  colLanCidrs: ['对端网段', 'Peer CIDRs'],
  noTunnelsHint: ['暂无通道，点击「+ 新建通道」或「载入示例配置」开始配置。', 'No tunnels yet. Click "+ New Tunnel" or "Load Sample" to get started.'],
  recentEvents: ['近期事件', 'Recent Events'],
  colTime: ['时间', 'Time'],
  colType: ['类型', 'Category'],
  colSite: ['站点', 'Site'],
  colSource: ['来源', 'Source'],
  colContent: ['内容', 'Message'],
  noEvents: ['暂无事件记录。', 'No events recorded.'],

  // Diagnostics & Charts
  sitePlaceholder: ['对端站点 ID', 'Peer Site ID'],
  range15m: ['近 15 分钟', 'Last 15m'],
  range1h: ['近 1 小时', 'Last 1h'],
  range6h: ['近 6 小时', 'Last 6h'],
  range24h: ['近 24 小时', 'Last 24h'],
  range7d: ['近 7 天', 'Last 7d'],
  colEvent: ['事件', 'Event'],
  colLevel: ['级别', 'Severity'],
  colDetail: ['说明', 'Description'],
  sevCritical: ['严重', 'Critical'],
  sevWarning: ['告警', 'Warning'],
  sevInfo: ['通知', 'Info'],
  windowEventSummary: ['当前时间段共记录 {n} 条事件', '{n} event(s) in this time range'],
  openEventsPage: ['前往事件日志检索', 'Search in Event Log'],
  viewAllEvents: ['查看全部', 'View All'],
  allTime: ['全部时间', 'All Time'],
  startTime: ['开始时间', 'Start Time'],
  endTime: ['结束时间', 'End Time'],
  allSites: ['全部站点', 'All Sites'],
  allLevels: ['全部级别', 'All Severities'],
  allLayers: ['全部层级', 'All Layers'],
  layerL1: ['L1 公网链路', 'L1 WAN Link'],
  layerL2: ['L2 IPsec 隧道', 'L2 IPsec Tunnel'],
  layerL3: ['L3 转发/策略', 'L3 Forwarding / ACL'],
  layerL4: ['L4 内网探针', 'L4 LAN Probe'],
  layerOps: ['配置操作', 'Config Ops'],
  layerAlert: ['告警通知', 'Alert'],
  colLayer: ['层级', 'Layer'],
  keywordPh: ['搜索事件类型、说明或诊断码...', 'Search category, message, or code...'],
  btnSearch: ['查询', 'Search'],
  btnReset: ['重置', 'Reset'],
  btnExportCsv: ['导出 CSV', 'Export CSV'],
  pageSummary: ['共 {total} 条 · 第 {page} / {pages} 页', '{total} total · Page {page} / {pages}'],
  perPage: ['每页 {n} 条', '{n} / page'],
  prevPage: ['上一页', 'Prev'],
  nextPage: ['下一页', 'Next'],
  noMatchedEvents: ['当前筛选条件下无匹配事件。', 'No events matched your filters.'],
  chartL1Title: ['外层公网延迟与丢包', 'WAN Latency & Packet Loss'],
  chartL2Title: ['IKE / IPsec 隧道状态', 'IKE / IPsec Tunnel State'],
  chartL3Title: ['通道带宽与异常计数', 'Tunnel Throughput & Drops'],
  chartL4Title: ['内网端到端探针', 'End-to-End LAN Probe'],
  axisLoss: ['丢包 (%)', 'Loss (%)'],
  axisBw: ['带宽 (Mbps)', 'Rate (Mbps)'],
  axisErrs: ['异常数', 'Drops'],
  seriesOuterRtt: ['外层延迟 (ms)', 'WAN RTT (ms)'],
  seriesOuterLoss: ['外层丢包 (%)', 'WAN Loss (%)'],
  seriesRxBw: ['入带宽 (Mbps)', 'Rx (Mbps)'],
  seriesTxBw: ['出带宽 (Mbps)', 'Tx (Mbps)'],
  seriesDropErr: ['XFRM 错误 / 策略拦截', 'XFRM Errors / ACL Drops'],
  seriesUdpRtt: ['内网延迟 (ms)', 'LAN RTT (ms)'],
  seriesUdpP95: ['内网峰值 P95 (ms)', 'LAN P95 (ms)'],
  seriesUdpLoss: ['内网丢包 (%)', 'LAN Loss (%)'],
  stOnline: ['在线', 'Up'],
  stOffline: ['断开', 'Down'],
  stUnknown: ['未知', 'Unknown'],
  hoverOuter: ['外层', 'WAN'],
  hoverBw: ['带宽', 'Rate'],
  hoverProbe: ['探针', 'Probe'],
  outageAreaLabel: ['中断', 'Outage'],
  diagBackupLockedBanner: [
    '当前处于「备路锁定」状态，本端 XFRM 隧道口已关闭，监控采集已暂停。请前往主备切换页回切主路后恢复。',
    'Failover is in Backup Locked mode with local XFRM interfaces down; telemetry sampling is paused until failback.'
  ],
  openFailoverBtn: ['前往主备切换', 'Open Failover'],
  btnPingTest: ['连通性测试', 'Ping Test'],
  pingDrawerTitle: ['在线内网连通性测试', 'Inner Tunnel Connectivity Test'],
  pingTargetLabel: ['目标内网 IP（对端隧道口或内网主机）', 'Target IPv4 (Peer tunnel IP or LAN host)'],
  pingTargetPh: ['如 169.254.201.2 或 192.168.10.2', 'e.g. 169.254.201.2 or 192.168.10.2'],
  pingCountLabel: ['探测包数', 'Packets'],
  pingPacketsFmt: ['{n} 个探测包', '{n} packets'],
  btnRunPing: ['开始测试', 'Run Ping'],
  pingRunning: ['探测中...', 'Pinging...'],
  pingPass: ['可达', 'Reachable'],
  pingFail: ['不可达', 'Unreachable'],
  pingAvgRtt: ['平均延迟', 'Avg RTT'],
  pingLossRate: ['丢包率', 'Packet Loss'],
  pingSrcIface: ['本端源 IP / 隧道口', 'Source IP / XFRM'],
  pingRawOutput: ['原始测试输出', 'Raw Ping Output'],
  clickToCopy: ['点击复制', 'Click to copy'],
  tabRoutesAcl: ['生效路由与策略', 'Routes & ACL Policy'],
  staticRoutesTitle: ['静态路由与黑洞防泄漏表', 'Static Routes & Blackhole Guards'],
  colDstCidr: ['目的网段', 'Destination CIDR'],
  colNextHopIface: ['下一跳隧道口', 'Next-Hop Interface'],
  colTunnelIp: ['本端隧道探测 IP', 'Local Tunnel IP'],
  colPriority: ['路由优先级', 'Metric'],
  colFallback: ['防泄漏保护', 'Leak Guard'],
  blackholeGuardFmt: ['黑洞路由 (Metric 32760)', 'Blackhole (Metric 32760)'],
  aclRulesTitle: ['站点互通转发策略 (nftables FORWARD)', 'Site-to-Site ACL Policy (nftables FORWARD)'],
  colSrcSide: ['源站点 / 网段', 'Source Site / CIDRs'],
  colDstSide: ['目标站点 / 网段', 'Target Site / CIDRs'],
  colAclAction: ['动作', 'Action'],
  aclAccept: ['放行 (ACCEPT)', 'ACCEPT'],
  aclAllCidrs: ['全部站点网段', 'All site CIDRs'],
  aclDefaultIsolateNote: [
    '单站点或未列出的站点之间默认隔离丢弃；仅放行上表明确配对的网段互访。',
    'In single-site mode or for unlisted pairs, inter-site forwarding is dropped by default; only paired rules above are allowed.'
  ],
  btnExportReport: ['导出定责报告', 'Export Evidence Report'],
  msgReportOpened: ['已打开定责报告页面，可直接点击「打印 / 另存为 PDF」或下载 HTML 存档。', 'Evidence report opened. Use Print / Save as PDF or Download HTML.'],
  msgReportDownloaded: ['已下载定责报告 HTML 文件，双击打开即可查看或另存为 PDF。', 'Evidence report HTML downloaded. Open it in a browser to view or save as PDF.'],
  reportNoSamples: ['当前时间窗口暂无监控数据，无法生成定责报告。', 'No telemetry samples in this window to export.'],

  // SitesConfigView
  loadExample: ['载入示例配置', 'Load Sample'],
  savedConfigs: ['已保存配置：', 'Saved Profiles:'],
  currentTag: ['当前', 'Active'],
  noSavedConfigs: ['暂无已保存配置', 'No saved profiles'],
  rolePrefixPrimary: ['角色：主网关', 'Role: Primary'],
  rolePrefixBackup: ['角色：备网关', 'Role: Backup'],
  cfgId: ['配置 ID', 'Profile ID'],
  cfgName: ['配置名称', 'Profile Name'],
  cfgPurpose: ['用途说明', 'Description'],
  cfgPurposePh: ['选填', 'Optional'],
  hubId: ['本端网关标识', 'Local Gateway ID'],
  hubPublicIp: ['本端公网 IP', 'Local Public IP'],
  hubIpUnset: ['未设置公网 IP', 'Public IP unset'],
  hubIkeId: ['本端 IKE 标识', 'Local IKE Identity'],
  hubIkeIdPh: ['留空默认使用本端公网 IP', 'Blank = use local public IP'],
  ikeTypeAddress: ['IPv4 地址', 'IPv4 Address'],
  ikeTypeFqdn: ['FQDN', 'FQDN'],
  ikeTypeUserFqdn: ['USER_FQDN', 'USER_FQDN'],
  ikeFqdnPh: ['如 hub-primary.example', 'e.g. hub-primary.example'],
  peerIkeFqdnPh: ['如 ob-venue-1.example', 'e.g. ob-venue-1.example'],
  exportPeerBtn: ['导出配置', 'Export Config'],
  ikeEncAlg: ['IKE 加密算法', 'IKE Encryption'],
  ikeAuthAlg: ['IKE 认证 / PRF 算法', 'IKE Integrity / PRF'],
  ikeDhGroup: ['IKE DH 分组', 'IKE DH Group'],
  espEncAlg: ['IPsec 加密算法', 'IPsec Encryption'],
  espAuthAlg: ['IPsec 认证算法', 'IPsec Integrity'],
  espPfsGroup: ['IPsec PFS 分组', 'IPsec PFS Group'],
  aeadBuiltin: ['AEAD (GCM 内置)', 'AEAD (built into GCM)'],
  viewChartBtn: ['查看波形', 'View Charts'],
  focusedEventWindow: ['已定位至事件时间窗：{time}（前后 30 分钟）', 'Focused on event window: {time} (±30m)'],
  backToLiveWindow: ['返回实时窗口', 'Back to Live Window'],
  hubProvider: ['线路提供商', 'Provider'],
  hubLocation: ['所在地域', 'Region'],
  hubCountry: ['国家/地区码', 'Country Code'],
  peerSitesTitle: ['对端站点与隧道列表', 'Peer Sites & Tunnels'],
  unnamed: ['未命名', 'Untitled'],
  dualIspShow: ['高级网络设置（默认自动分配，一般无需修改）', 'Advanced Network Settings (auto-configured)'],
  dualIspHide: ['收起高级网络设置', 'Hide Advanced Network Settings'],
  deleteBtn: ['删除', 'Remove'],
  siteId: ['站点 ID', 'Site ID'],
  siteName: ['站点名称', 'Display Name'],
  siteRole: ['站点角色', 'Role'],
  roleVenue: ['赛场 / 机房 (venue)', 'Venue / Server Room (venue)'],
  roleOb: ['演播室 / OB (ob)', 'Broadcast / OB (ob)'],
  roleOther: ['其他 (other)', 'Other (other)'],
  peerPublicIp: ['对端公网 IP', 'Peer Public IP'],
  peerIkeId: ['对端 IKE 标识（选填）', 'Peer IKE ID (Optional)'],
  peerIkeIdPh: ['留空默认使用对端公网 IP（NAT 后可填 FQDN）', 'Blank = use peer public IP (FQDN if behind NAT)'],
  peerLanCidrs: ['对端内网网段（逗号分隔）', 'Peer LAN CIDRs (comma-separated)'],
  peerVendor: ['对端设备厂商', 'Peer Device Vendor'],
  vendorHillstone: ['山石网科 (Hillstone)', 'Hillstone'],
  vendorHuawei: ['华为 (Huawei)', 'Huawei'],
  vendorFortinet: ['飞塔 (Fortinet)', 'Fortinet'],
  vendorCisco: ['思科 (Cisco)', 'Cisco'],
  vendorCloud: ['云 VPN 网关 (Cloud VPN)', 'Cloud VPN Gateway'],
  vendorGeneric: ['通用设备 (Generic)', 'Generic'],
  selectorMode: ['协商模式', 'Traffic Selector Mode'],
  modeRouteBased: ['路由型 (0.0.0.0/0)', 'Route-Based (0.0.0.0/0)'],
  modeExact: ['策略型 (精确网段)', 'Policy-Based (Exact CIDRs)'],
  modePerPair: ['多子网拆分 (per_pair)', 'Per-Subnet Split (per_pair)'],
  modeHintRouteBased: [
    '推荐：隧道本身不限网段（0.0.0.0/0），靠路由与隧道口（如山石 tunnel 口）引流，增删内网网段无需重建隧道。',
    'Recommended: negotiates 0.0.0.0/0 and steers traffic via routing/tunnel interface (e.g. Hillstone tunnel if). Adding/removing subnets never tears down the tunnel.'
  ],
  modeHintExact: [
    '策略型：按「本端网段 ↔ 对端网段」精确协商感兴趣流，适合不支持路由型隧道口的传统防火墙。',
    'Policy-based: negotiates exact local ↔ peer CIDR selectors in one Child SA. Use for legacy firewalls without route-based tunnel interfaces.'
  ],
  modeHintPerPair: [
    '多子网拆分：每对「源网段 ↔ 目的网段」各建一条独立 Child SA，适合要求逐对拆分感兴趣流的山石 / 思科 / 云网关。',
    'Per-pair split: creates one separate Child SA per source/dest CIDR pair. Use when peer firewalls (some Hillstone/Cisco/Cloud VPN) require 1-to-1 proxy IDs.'
  ],
  ifIdAndPrio: ['XFRM 通道号 (if_id) / 路由优先级', 'XFRM if_id / Route Priority'],
  localWanIf: ['本端出口网卡', 'Local Egress Interface'],
  ispLabel: ['运营商标识', 'ISP Label'],
  secretPath: ['密钥文件路径', 'PSK File Path'],
  localSourceIp: ['本端源 IP（双线可选）', 'Local Source IP (Dual-ISP)'],
  egressGateway: ['出口下一跳网关', 'Egress Next-Hop Gateway'],
  routeTablePrio: ['策略路由表号 / 优先级', 'Route Table / Rule Priority'],
  trafficPolicyTitle: ['站点互通策略', 'Site-to-Site Access Policy'],
  addRule: ['+ 添加互通规则', '+ Add Pair'],
  trafficPolicyHint: ['仅放行下列站点间流量，未配置站点默认隔离。', 'Only listed site pairs can communicate; unlisted sites stay isolated.'],
  singleSitePolicyHint: [
    '当前为单站点联调模式，无需配置站点互通规则，可直接保存并应用测试握手与连通性；添加第 2 个站点时会自动配对双向互通。',
    'Single-site staging mode: no inter-site rule needed yet. Save & Apply now to verify handshake and reachability; adding a 2nd site auto-pairs both.'
  ],
  selectSrcSite: ['选择源站点', 'Select source site'],
  selectDstSite: ['选择目标站点', 'Select target site'],
  srcCidrsPh: ['源端网段（留空放行全部）', 'Source CIDRs (empty = all)'],
  dstCidrsPh: ['目标网段（留空放行全部）', 'Target CIDRs (empty = all)'],
  secParamsTitle: ['IKE / IPsec 安全参数', 'IKE / IPsec Security Parameters'],
  ikeVersionLabel: ['IKE 协议版本', 'IKE Version'],
  ikeVer2Opt: ['IKEv2（推荐，新版防火墙 / strongSwan）', 'IKEv2 (Recommended)'],
  ikeVer1Opt: ['IKEv1 主模式（兼容旧版山石 Web 界面）', 'IKEv1 Main Mode (Legacy Firewall Web UI)'],
  ikeLifetime: ['IKE SA 生存时间 (秒)', 'IKE SA Lifetime (s)'],
  ipsecLifetime: ['IPsec SA 生存时间 (秒)', 'IPsec SA Lifetime (s)'],
  ipsecLifetimeKb: ['IPsec SA 生存大小 (KB)', 'IPsec SA Traffic (KB)'],
  dpdInterval: ['DPD 探测间隔 (秒)', 'DPD Interval (s)'],
  startAction: ['启动策略', 'Start Action'],
  startActive: ['主动建立 (start)', 'Initiate (start)'],
  startTrap: ['按需触发 (trap)', 'On-Demand (trap)'],
  startNone: ['被动等待 (none)', 'Passive (none)'],
  dpdAction: ['DPD 超时动作', 'DPD Action'],
  dpdRestart: ['自动重连 (restart)', 'Reconnect (restart)'],
  dpdClear: ['清除会话 (clear)', 'Clear (clear)'],
  closeAction: ['对端断线动作', 'Close Action'],
  closeStart: ['自动重连 (start)', 'Reconnect (start)'],
  closeNone: ['保持断开 (none)', 'Stay Down (none)'],
  changeNotePh: ['变更备注（选填）', 'Change note (optional)'],
  btnValidate: ['校验配置', 'Validate'],
  btnSave: ['保存配置', 'Save Profile'],
  btnSaveDraft: ['仅保存', 'Save Draft'],
  btnSaveAndApply: ['保存并应用', 'Save & Apply'],
  btnRender: ['预览生成文件', 'Preview Files'],
  btnDryRun: ['预检差异', 'Dry-Run Diff'],
  btnApply: ['应用生效', 'Apply Live'],
  probeTargetLabel: ['内网健康探测 IP（选填）', 'Health Probe Peer IP (Optional)'],
  probeTargetPh: ['如 169.254.201.2 或 192.168.141.1', 'e.g. 169.254.201.2 or 192.168.141.1'],
  probeTargetHint: ['填对端隧道口 IP 或内网服务器 IP，开启第 4 层连通性与延迟监控。', 'Peer tunnel IP or LAN host IP for Layer-4 end-to-end ICMP monitoring.'],
  tunnelLocalCidrLabel: ['本端隧道探测 IP /30（选填）', 'Local Tunnel Probe IP /30 (Optional)'],
  tunnelLocalCidrPh: ['如 169.254.201.1/30（配合对端 tunnel 口 .2）', 'e.g. 169.254.201.1/30 (peer tunnel uses .2)'],
  tunnelLocalCidrHint: [
    '配合上方探测 IP 使用：给本端 XFRM 隧道口分配点对点 /30 地址（如 .1/30），对端山石 tunnel 口配 .2/30，确保探测回包 100% 走加密隧道。',
    'Assigns a point-to-point /30 IP to the local XFRM interface so ICMP probes return symmetrically through the tunnel.'
  ],
  currentClientIpLabel: ['当前管理访问 IP：', 'Current client IP: '],
  onlineTunnelsLabel: ['在线隧道', 'Online Tunnels'],
  avgOuterRttLabel: ['平均外层延迟', 'Avg WAN Latency'],
  switchThemeTitle: ['切换浅色 / 深色主题', 'Toggle Light / Dark theme'],
  unsavedChangesBanner: ['当前有尚未下发到网关的配置修改，请点击右上角「保存并应用」使其生效。', 'You have configuration changes not yet applied. Click "Save & Apply" in the top right.'],
  execOutputTitle: ['执行结果', 'Execution Output'],
  btnClear: ['清空', 'Clear'],
  msgSavedAndApplied: ['配置 {id} 已保存并下发生效。', 'Profile {id} saved and applied live.'],
  btnDiagLogs: ['诊断日志', 'Logs & SA'],
  diagDrawerTitle: ['隧道实时诊断', 'Live Tunnel Diagnostics'],
  ikePhase1: ['一阶段 (IKE)', 'Phase 1 (IKE)'],
  ipsecPhase2: ['二阶段 (IPsec)', 'Phase 2 (IPsec)'],
  saDetailsTitle: ['当前 SA 状态 (swanctl --list-sas)', 'Active SA Status (swanctl --list-sas)'],
  strongswanLogTitle: ['strongSwan 协商日志（最近 45 条）', 'strongSwan Negotiation Logs (Last 45 Lines)'],
  copyLogsBtn: ['复制日志', 'Copy Logs'],
  statePending: ['等待采集', 'Pending'],
  triggerOnDown: ['断开即触发', 'On Down'],
  yamlSourceTitle: ['YAML 配置源码', 'YAML Source'],
  syncToForm: ['同步到可视化表单', 'Sync to Visual Form'],
  yamlPh: ['在此粘贴或编辑 YAML 配置...', 'Paste or edit YAML configuration...'],
  pskTitle: ['预共享密钥 (PSK)', 'Pre-Shared Key (PSK)'],
  pskHint: [
    '密钥直接保存在服务器受保护文件（仅 root 可读，不入库）；管理员可在此直接生成、查看和复制（查看将记入审计日志）。',
    'Keys are stored in root-protected host files (never in SQLite). Admins can generate, reveal, and copy keys here (reads are audited).'
  ],
  pskHexLabel: ['64 位十六进制密钥（明文）', '64-Char Hex PSK'],
  pskHexPh: ['点击右侧随机生成，或粘贴 64 位小写十六进制密钥', 'Click Generate or paste a 64-char lowercase hex key'],
  btnRandomGen: ['随机生成', 'Generate'],
  btnWritePsk: ['写入密钥', 'Save Key'],
  btnShowPsk: ['查看密钥', 'Reveal'],
  btnHidePsk: ['隐藏', 'Hide'],
  btnCopyPsk: ['复制密钥', 'Copy'],
  colPskKey: ['密钥内容', 'Pre-Shared Key'],
  pskDrawerHint: [
    '新建通道已自动生成 64 位随机密钥；点「写入密钥」或点击页面下方「保存配置」时会自动写入服务器。',
    'A random 64-char hex key is pre-generated for new tunnels. Click Save Key now, or Save Profile to write it automatically.'
  ],
  execOutput: ['执行结果', 'Output'],
  noOutput: ['暂无输出。', 'No output yet.'],
  revHistory: ['历史版本', 'Revision History'],
  colOperator: ['操作人', 'Operator'],
  colDigest: ['摘要', 'SHA-256'],
  colNote: ['备注', 'Note'],
  noHistory: ['暂无历史记录。', 'No revisions yet.'],
  msgLoadedExample: ['已载入多场馆示例配置，修改参数后可点击保存。', 'Loaded multi-site sample profile. Edit fields and click Save.'],
  msgSyncedForm: ['已从 YAML 同步到可视化表单。', 'Synced YAML into visual form.'],
  msgValidated: ['配置校验通过。', 'Validation passed.'],
  msgSaved: ['配置 {id} 已保存。', 'Profile {id} saved.'],
  msgNeedSavePreview: ['请先保存配置后再预览生成结果。', 'Save the profile before previewing rendered files.'],
  msgNeedSaveApply: ['请先保存配置后再执行预检或生效。', 'Save the profile before running dry-run or apply.'],
  msgApplied: ['配置已下发生效。', 'Profile applied.'],
  msgDryRunDone: ['变更预检完成，未修改运行状态。', 'Dry-run completed with no host changes.'],
  msgPskWritten: ['站点 {site} 的预共享密钥已写入主机。', 'PSK written for site {site}.'],

  // PeerExportView
  profileSet: ['配置集', 'Profile'],
  includePskPlain: ['包含预共享密钥明文', 'Include plaintext PSK'],
  includePskHint: ['取消勾选则隐藏为 <SEND_SEPARATELY>，导出操作记入日志', 'Uncheck to redact as <SEND_SEPARATELY>; export is audited'],
  btnGenerateCfg: ['生成配置', 'Generate'],
  btnCopy: ['复制内容', 'Copy'],
  btnCopied: ['已复制', 'Copied'],
  btnDownload: ['下载文件', 'Download'],

  // FailoverView
  switchState: ['切换状态', 'Failover Mode'],
  backupLockHint: ['锁定备路后不会自动回切，需主路稳定 180 秒并人工确认。', 'When locked on backup, automatic failback is disabled until 180s primary stability + manual confirmation.'],
  currentRoutePath: ['当前路由路径', 'Active Path'],
  consecFail: ['连续探测失败：{n} 次', 'Consecutive probe failures: {n}'],
  localGatewayRole: ['本端网关角色', 'Gateway Role'],
  setPrimaryBtn: ['设为主网关', 'Set as Primary'],
  setBackupBtn: ['设为备网关', 'Set as Backup'],
  switchOps: ['切换操作', 'Failover Controls'],
  switchNotePh: ['切换备注', 'Operation note'],
  gateCheckbox: ['同步关闭本端 XFRM 通道（防止对端路由自动回切）', 'Bring local XFRM interfaces down on switch (prevents auto-preemption)'],
  btnSwitchBackup: ['切换至备路', 'Switch to Backup'],
  forceFailbackCb: ['强制回切（跳过 180 秒观察期）', 'Force failback (skip 180s hold window)'],
  btnFailback: ['确认回切主路', 'Confirm Failback'],
  switchHistory: ['切换记录', 'Failover History'],
  colDetails: ['详情', 'Details'],
  msgSwitchedBackup: ['已切换至备路并锁定。', 'Switched to backup and locked.'],
  msgFailbackDone: ['已回切至主路。', 'Failed back to primary.'],
  msgRoleBackup: ['本端角色已设为备网关。', 'Gateway role set to Backup.'],
  msgRolePrimary: ['本端角色已设为主网关。', 'Gateway role set to Primary.'],
  alreadyBackupLocked: ['已在备路锁定中', 'Already Locked'],
  alreadyPrimaryActive: ['已在主路运行中', 'Already Primary'],
  switchReasonLabel: ['切换原因备注', 'Switch Reason Note'],
  confirmSwitchTitle: ['确认切换至备路并锁定？', 'Confirm Switch to Backup?'],
  confirmSwitchGateWarn: [
    '当前已勾选「同步关闭本端 XFRM 通道」。若这是单机测试网关且暂无另一台备用 VPS，关闭通道口会立即中断所有隧道流量，需手动点「确认回切主路」才恢复。',
    'Sync XFRM shutdown is checked. On a standalone gateway without a secondary VPS online, this immediately drops tunnel traffic until manual failback.'
  ],
  confirmSwitchSoftWarn: [
    '确认后将本机主备状态锁定为「备路锁定」，锁定期间不会自动回切主路，需等待 180 秒或勾选强制回切才能恢复。',
    'Locks failover state to Backup Locked; automatic failback remains disabled until 180s primary stability and manual confirmation.'
  ],
  btnConfirmSwitch: ['确认锁定备路', 'Confirm Lock'],
  btnCancel: ['取消', 'Cancel'],
  haGuideToggleShow: ['查看双机热备 + 山石防火墙配置说明', 'Show Dual-Hub HA & Hillstone Setup Guide'],
  haGuideToggleHide: ['收起双机热备配置说明', 'Hide Dual-Hub HA Setup Guide'],
  haGuideText1: [
    '1. 双网关怎么搭配：主网关（A）可选用腾讯云官方 VPN 网关或一台主用云服务器跑 ipsecvpn，备网关（B）在另一台独立云主机部署 ipsecvpn；两边使用各自公网 IP 与互不重叠的 /30 隧道口地址（例如主网关配 169.254.201.0/30，备网关配 169.254.202.0/30），对端网段与互通策略保持一致。',
    '1. Dual-Hub Architecture: Primary A can be a managed Cloud VPN Gateway (e.g. Tencent Cloud VPN) or a primary cloud server running ipsecvpn, while Backup B runs ipsecvpn on an independent host with separate /30 tunnel subnets (e.g. .201.0/30 vs .202.0/30) and matching peer CIDRs/policies.'
  ],
  haGuideText2: [
    '2. 对端山石防火墙热备：在山石侧同时建两条隧道与两条静态路由——tunnel1 连主机 A（路由优先级 10，绑定探测主口 .1），tunnel2 连备机 B（优先级 20）。平时双隧道同时连通，流量优先走主线。',
    '2. Peer Firewall Hot Standby: Create two tunnels and two static routes on Hillstone—tunnel1 to Primary A (Metric 10, NQA track .1) and tunnel2 to Backup B (Metric 20). Both tunnels remain UP simultaneously.'
  ],
  haGuideText3: [
    '3. 角色标签与切换操作：右上角「设为主网关 / 设为备网关」是本台机器的身份标记。主线异常时在主机点「切换至备路」并拉 down 本端 XFRM 口，可强制让山石切流向备机，并锁定防止来回闪断震荡。',
    '3. Role Tag & Shutdown Gate: Primary/Backup Gateway labels which host you are viewing. Locking backup on A brings its XFRM interface down so peer routing shifts cleanly to B without flapping.'
  ],
  failoverSingleNodeTip: [
    '单机提示：若当前仅部署了 1 台网关服务器，请勿点击「切换至备路」（勾选关闭本端 XFRM 通道后会主动断开唯一隧道）。本页仅用于双网关主备切换或演练。',
    'Standalone Notice: If only 1 gateway server is deployed, do not click "Switch to Backup" (shutting down local XFRM interfaces drops your only tunnel). Use this page for dual-gateway HA failover or drills.'
  ],
  confirmForceFailbackTitle: ['尚未完成 180 秒自动观察期，是否立即强制回切主路？', '180s Observation Period Not Completed — Force Failback Now?'],
  confirmForceFailbackDesc: [
    '锁定备路后，系统默认等待主路连续稳定 180 秒才允许常规回切。如果你已确认主线路恢复正常、需要现在立刻重新启用本机通道，请直接点击下方按钮立即回切。',
    'After locking backup, normal failback waits for 180s of continuous primary health checks. If you have confirmed the primary path is healthy and want to restore this gateway immediately, click Force Failback Now below.'
  ],
  confirmForceUnhealthyDesc: [
    '当前尚未检测到主路健康恢复。仅在已人工确认主链路正常、需要应急恢复本机通道时使用强制回切。',
    'Primary health has not been verified yet. Force failback only if you have manually confirmed the primary link is ready.'
  ],
  btnForceFailbackNow: ['立即强制回切主路', 'Force Failback Now'],
  errSwitchBackupUnhealthy: ['备路当前不健康，系统已拒绝切换至备路。', 'Backup path is unhealthy; switch to backup was rejected.'],
  historyForcedTag: ['强制回切', 'Forced'],
  historyOperatorFmt: ['操作人：{op}', 'By: {op}'],
  peerCardTitle: ['双机联动（对端网关）', 'Dual-Hub Linking (Peer Gateway)'],
  peerStatusNotConfigured: ['未配置双机联动', 'Not configured'],
  peerStatusChecking: ['检测对端连接中...', 'Checking peer gateway...'],
  peerStatusOffline: ['已联动 · 离线', 'Linked · Offline'],
  peerTakeoverReady: ['可安全接管', 'Takeover Ready'],
  peerTakeoverNotReady: ['暂不可接管', 'Not Ready'],
  peerUnreachable: ['无法连接对端', 'Unreachable'],
  peerOnlineTunnelsFmt: ['对端隧道：{online} / {total} 在线', 'Peer Tunnels: {online} / {total} Up'],
  peerLatencyFmt: ['探测延迟：{ms} ms', 'RTT: {ms} ms'],
  peerProfileFmt: ['生效配置：{id}', 'Profile: {id}'],
  btnRefreshPeer: ['刷新状态', 'Refresh Peer'],
  btnOpenPeerSetup: ['配置双机配对', 'Configure Pairing'],
  btnHidePeerSetup: ['收起配对设置', 'Hide Pairing Settings'],
  peerEnableCb: ['启用双机联动（另一台装有 ipsecvpn 的主/备云主机）', 'Enable dual-hub linking (pair with another primary/backup ipsecvpn host)'],
  peerNameLabel: ['对端网关备注名称', 'Peer Gateway Name'],
  peerNamePh: ['如 备网关-阿里云', 'e.g. Backup-Alibaba'],
  peerUrlLabel: ['对端控制台地址 (HTTPS)', 'Peer Console URL (HTTPS)'],
  peerUrlPh: ['如 https://<对端公网或内网IP>:18443', 'e.g. https://<PEER_IP>:18443'],
  peerTokenLabel: ['共享配对密钥（两台服务器填同一串，至少 32 位）', 'Shared Pairing Token (same secret on both hubs, min 32 chars)'],
  peerTokenPhKeep: ['已配置密钥（留空保持不变，或输入新密钥覆盖）', 'Token configured (leave blank to keep, or enter new token)'],
  peerTokenPhNew: ['点击右侧随机生成，或粘贴另一台机器生成的密钥', 'Generate a random token or paste the token from the peer hub'],
  btnCopyToken: ['复制', 'Copy'],
  peerAllowInsecureCb: ['信任自签名 HTTPS 证书（未填固定指纹时直连 IP 需勾选）', 'Allow self-signed HTTPS certificate (required for direct-IP hubs without pinned fingerprint)'],
  peerPinnedLabel: ['对端证书 SHA-256 指纹固定（选填，防中间人攻击）', 'Peer TLS Cert SHA-256 Pin (Optional)'],
  peerPinnedPh: ['留空自动信任自签证书，或粘贴 64 位 SHA-256 指纹', 'Blank = rely on above TLS option, or paste 64-char hex SHA-256'],
  peerLocalCertLabel: ['本机证书指纹（可复制给对端固定）：', 'Local Cert Fingerprint (copy to peer for pinning):'],
  btnPinObservedCert: ['一键填入当前观测到的对端指纹', 'Use Observed Peer Fingerprint'],
  peerAllowlistTip: [
    '提示：若对端在「系统设置」里开启了访问来源 IP 白名单，请把本机公网（或同 VPC 内网）IP 加入对端白名单。',
    'Tip: If the peer enables an IP allowlist in Settings, add this hub IP to the peer allowlist.'
  ],
  btnSaveAndTestPeer: ['保存并测试连接', 'Save & Test Connection'],
  msgPeerSavedOnline: ['双机联动配置已保存，且已成功连上对端网关！', 'Pairing saved and connected to peer gateway.'],
  msgPeerSavedWarn: ['配置已保存，但暂未连上对端：{err}', 'Pairing saved, but peer check failed: {err}'],
  msgTokenGenerated: ['已生成 64 位随机配对密钥，请点击复制并在对端服务器填入同一串密钥。', 'Generated 64-char pairing token. Copy and paste this exact token on the peer hub.'],
  peerSyncTitle: ['主 → 备配置一键同步', 'Primary → Backup Config Sync'],
  peerSyncHint: [
    '将本机站点、网段、安全参数与互通策略同步给备机，同时自动保留备机自己的公网 IP、CVM 源 IP 与 /30 隧道口地址。',
    'Syncs sites, CIDRs, security parameters, and traffic policies while preserving Backup hub IP, CVM private source IP, and /30 tunnel CIDRs.'
  ],
  peerSyncPskCb: ['同步站点预共享密钥 (PSK)', 'Sync Site Pre-Shared Keys (PSK)'],
  peerSyncApplyCb: ['同步后立即在备机应用生效（不勾选则仅保存草稿，可去备机核对后再点应用）', 'Apply live on Backup immediately (leave unchecked to save draft on Backup first)'],
  btnSyncToPeer: ['一键同步配置到备网关', 'Sync Profile to Backup'],
  peerSyncing: ['同步中...', 'Syncing...'],
  msgPeerSyncSuccess: ['配置已同步至备网关：更新 {sites} 个站点（已保留备机公网 IP {ip}），同步 {psks} 个密钥。', 'Synced {sites} site(s) to Backup (preserved hub IP {ip}, {psks} PSK(s) synced).'],
  peerSyncAppliedTag: ['并已在备机应用生效', 'Applied live on Backup'],
  peerSyncDraftTag: ['已保存为备机草稿', 'Saved on Backup'],
  confirmPeerNotReadyTitle: ['对端备网关尚未就绪，系统已拦截本次切换以防断网！', 'Backup Gateway Not Ready — Switch Blocked to Prevent Outage'],
  confirmPeerNotReadyOffline: ['无法连接对端备网关（{err}），无法确认备机是否能正常接管流量。', 'Peer backup gateway is unreachable ({err}); takeover readiness cannot be verified.'],
  confirmPeerNotReadyTunnels: [
    '对端备网关虽在线，但隧道状态为 {online}/{total} 在线（或备机本身处于锁定/Agent 离线），此时关闭本机通道可能导致业务全断。',
    'Peer backup gateway reports {online}/{total} tunnels up (or agent/failover unready). Shutting down local XFRM now could drop traffic.'
  ],
  btnRefreshAndRetryPeer: ['重新检查备机状态', 'Recheck Peer Status'],
  btnForceSwitchUnverified: ['我已知晓风险，仍要强制切换', 'Force Switch Anyway'],
  peerStripTitle: ['双机联动', 'Dual-Hub Link'],
  peerManageBtn: ['联动管理', 'Manage Link'],
  autoFoTitle: ['断线与劣化超时自动切备（防傻等重连 / 防卡死）', 'Auto-Failover on Outage & Soft Degradation'],
  autoFoOnPill: ['自动切备已开启（超 {sec} 秒切换）', 'Auto-Failover On ({sec}s timeout)'],
  autoFoOffPill: ['自动切备未开启（仅手动）', 'Auto-Failover Off (Manual)'],
  autoFoEnableCb: ['主网关断线或持续严重劣化超过等待时间仍未恢复时，自动切换并锁定至备网关', 'Automatically switch & lock to backup when primary stays down or severely degraded beyond timeout'],
  autoFoIntervalLabel: ['健康检测周期 (秒, 5-60)', 'Check Interval (s, 5-60)'],
  autoFoThresholdLabel: ['连续异常次数 (2-20)', 'Consecutive Threshold (2-20)'],
  autoFoDegradeCb: ['启用软故障切换（隧道虽未断，但高丢包 / 高延迟 / 高抖动持续超标且备机明显更优时也切备）', 'Also trigger on soft degradation (high loss / latency / jitter while tunnel stays up, only if backup is cleaner)'],
  autoFoMaxLossLabel: ['丢包率上限 (%, 5-80)', 'Max Loss (%, 5-80)'],
  autoFoMaxRttLabel: ['延迟上限 (ms, 50-2000)', 'Max RTT (ms, 50-2000)'],
  autoFoMaxJitterLabel: ['抖动上限 (ms, 15-500)', 'Max Jitter (ms, 15-500)'],
  autoFoApplyGateCb: ['自动切备时同步关闭本端 XFRM 通道（推荐，让山石立刻切流并防震荡）', 'Bring local XFRM interfaces down on auto-failover (recommended to prevent flapping)'],
  autoFoPreviewFmt: ['当前策略：主路断线超过约 {sec} 秒仍未恢复，实时确认备网关在线健康即自动切备并告警；不会自动回切。', 'Policy: after ~{sec}s of continuous primary failure with a healthy backup peer, auto-lock backup and alert Feishu (manual failback required).'],
  autoFoPreviewSoftFmt: [
    '软故障保护：当主路持续丢包 ≥ {loss}% 或延迟 ≥ {rtt}ms 或抖动 ≥ {jitter}ms 满 {sec} 秒，系统会对比备机质量，仅在备机明显更稳更干净时才自动切备（避免越切越差）。',
    'Soft-degradation guard: if loss >= {loss}%, RTT >= {rtt}ms, or jitter >= {jitter}ms persists for ~{sec}s, switches only when backup quality is meaningfully cleaner.'
  ],
  autoFoHillstoneNote: [
    '提示：若主网关整台服务器死机/断电，需配合山石防火墙上的双隧道静态路由（tunnel1 优先级 10 + NQA 探测主口，tunnel2 优先级 20 连备机）实现无盲区自动切换。',
    'Note: To also cover total Primary VM power loss, configure dual static routes on Hillstone (tunnel1 Metric 10 + NQA track, tunnel2 Metric 20 to Backup).'
  ],
  btnSaveAutoFo: ['保存自动切备策略', 'Save Auto-Failover Policy'],
  msgAutoFoSaved: ['超时自动切备策略已保存。', 'Auto-failover policy saved.'],

  // AlertsView
  feishuTitle: ['飞书通知', 'Feishu Webhook'],
  feishuEnabledCb: ['启用飞书自动告警推送', 'Enable automatic Feishu alerts'],
  feishuNotConfigured: ['未配置', 'Not Configured'],
  btnSaveChannel: ['保存通道配置', 'Save Channel'],
  msgChannelSaved: ['飞书告警通道配置已保存（密钥仅写入主机受保护文件）。', 'Feishu alert channel saved (credentials stored in root-protected file).'],
  feishuLeaveBlankHint: ['已配置通道，留空则沿用原地址/密钥', 'Channel configured; leave blank to keep existing URL/secret'],
  webhookUrl: ['Webhook 地址（仅支持 open.feishu.cn）', 'Webhook URL (open.feishu.cn only)'],
  signSecret: ['签名密钥（可选）', 'Signing Secret (optional)'],
  signSecretPh: ['机器人安全设置中的加签密钥', 'Bot security signing secret'],
  btnSendTest: ['发送测试消息', 'Send Test'],
  alertRulesTitle: ['告警策略', 'Alert Policies'],
  colEnabled: ['启用', 'On'],
  colRuleName: ['策略名称', 'Policy'],
  colMetric: ['监控指标', 'Metric'],
  colThreshold: ['阈值', 'Threshold'],
  colCooldown: ['冷却(秒)', 'Cooldown (s)'],
  btnSaveShort: ['保存', 'Save'],
  alertHistoryTitle: ['告警记录', 'Alert History'],
  colStatus: ['状态', 'Status'],
  colRule: ['策略', 'Policy'],
  colDiagCode: ['诊断码', 'Diagnosis'],
  colDelivery: ['通知状态', 'Delivery'],
  deliveredOk: ['已送达', 'Delivered'],
  notConfigured: ['未配置通道', 'No channel configured'],
  noAlertHistory: ['暂无告警记录。', 'No alert records.'],
  noTelemetry: ['当前时间窗口暂无监控采样数据。配置并应用通道后，采集服务会每 15 秒自动上报。', 'No telemetry samples in the selected window yet. Once channels are applied, the agent reports every 15s.'],
  collectErrTitle: ['采集暂停', 'Collector paused'],
  msgRuleSaved: ['策略 {name} 已保存。', 'Policy {name} saved.'],
  msgFeishuSent: ['飞书测试消息已发送。', 'Test Feishu message sent.'],

  // SecurityAuditView
  exportSignoff: ['导出上线核对单', 'Export Sign-off Checklist'],
  accessControl: ['访问控制', 'Access Control'],
  allowlistLabel: ['管理来源 IP / 网段白名单（每行一条，留空不限制）', 'Allowed Management IPs / CIDRs (one per line, blank = unrestricted)'],
  expireTimeLabel: ['控制台自动停用时间', 'Console Auto-Disable Time'],
  retentionLabel: ['监控数据保留天数 (1-90)', 'Telemetry Retention Days (1-90)'],
  btnSaveSettings: ['保存设置', 'Save Settings'],
  accountSecurity: ['账号安全', 'Account Security'],
  currentPass: ['当前密码', 'Current Password'],
  newPass: ['新密码（不少于 8 位）', 'New Password (min 8 chars)'],
  btnChangePass: ['修改密码', 'Update Password'],
  btnSetupTotp: ['配置两步验证', 'Setup 2FA (TOTP)'],
  totpScanHint: ['使用手机身份验证器扫码绑定（Google / Microsoft Authenticator 等）', 'Scan this QR code with your Authenticator app (Google / Microsoft / 1Password)'],
  totpManualFallback: ['无法扫码时可手动输入密钥：', 'Or enter the key manually:'],
  btnCopySecret: ['复制密钥', 'Copy Key'],
  totpCodePh: ['6 位动态码', '6-digit code'],
  btnEnableTotp: ['验证并开启', 'Verify & Enable'],
  auditLogTitle: ['操作日志', 'Audit Log'],
  colSourceIp: ['来源 IP', 'Source IP'],
  colTarget: ['对象', 'Target'],
  colResult: ['结果', 'Result'],
  resPass: ['成功', 'Pass'],
  resFail: ['失败', 'Fail'],
  msgSecuritySaved: ['访问控制配置已保存。', 'Access control settings saved.'],
  msgPassUpdated: ['密码已修改。', 'Password updated.'],
  msgTotpEnabled: ['两步验证已开启。', '2FA enabled.']
}

export function t(key: string, params?: Record<string, string | number>): string {
  const entry = dict[key]
  let out = entry ? entry[lang.value === 'en' ? 1 : 0] : key
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      out = out.replaceAll(`{${k}}`, String(v))
    }
  }
  return out
}

const causeMap: Record<string, Pair> = {
  VPN_HEALTHY_APP_SUSPECT: ['链路正常', 'Healthy'],
  ISP_OUTER_DEGRADED: ['公网线路异常', 'WAN Degraded'],
  IPSEC_SA_EVENT: ['隧道协商异常', 'Tunnel Event'],
  TUNNEL_BLACKHOLE_OR_ASYMMETRIC: ['路由/黑洞异常', 'Routing / Blackhole'],
  TUNNEL_LATENCY_JITTER_DEGRADED: ['隧道高延迟 / 抖动', 'Tunnel Latency / Jitter'],
  XFRM_CRYPTO_OR_MTU_DROP: ['加解密 / MTU 异常', 'XFRM / MTU Drop'],
  ACL_POLICY_DROP: ['策略拦截', 'ACL Dropped'],
  OBSERVATION_UNVERIFIED: ['未检测', 'Unverified']
}

const failoverModeMap: Record<string, Pair> = {
  PRIMARY_ACTIVE: ['主路运行', 'Primary Active'],
  BACKUP_LOCKED: ['备路锁定', 'Backup Locked'],
  PRIMARY_RECOVERY_READY: ['待人工回切', 'Ready for Failback'],
  FAILBACK_READY: ['待人工回切', 'Ready for Failback'],
  MANUAL_STOP: ['人工接管', 'Manual Hold']
}

const alertStatusMap: Record<string, Pair> = {
  FIRING: ['告警中', 'Firing'],
  RECOVERED: ['已恢复', 'Recovered'],
  DATA_UNAVAILABLE: ['数据不可用', 'No Data']
}

const sourceMap: Record<string, Pair> = {
  self_hosted_hub: ['自建网关', 'Local Gateway'],
  cloud_backup_vpn: ['云端备线', 'Backup Gateway'],
  web_console: ['控制台', 'Console']
}

const eventCategoryMap: Record<string, Pair> = {
  IKE_UP: ['IKE 上线', 'IKE Up'],
  IKE_DOWN: ['IKE 断开', 'IKE Down'],
  CHILD_UP: ['IPsec 上线', 'IPsec Up'],
  CHILD_DOWN: ['IPsec 断开', 'IPsec Down'],
  IKE_REKEY: ['IKE 重协商', 'IKE Rekey'],
  CHILD_REKEY: ['IPsec 重协商', 'IPsec Rekey'],
  CONFIG_APPLY: ['下发配置', 'Config Applied'],
  TUNNEL_RECONNECT: ['手动重连', 'Manual Reconnect'],
  TUNNEL_REKEY: ['手动重协商', 'Manual Rekey'],
  ISP_LOSS_SPIKE: ['外网丢包升高', 'WAN Loss Spike'],
  UDP_BLACKHOLE: ['内网黑洞丢包', 'UDP Probe Blackhole'],
  ACL_DROP: ['策略拦截', 'ACL Drop'],
  FAILOVER_GATE_LOCKED: ['切备关闭通道', 'Gate Locked'],
  FAILOVER_GATE_UNLOCKED: ['回切开启通道', 'Gate Unlocked'],
  AUTO_FAILOVER_TO_BACKUP: ['超时自动切备', 'Auto Failover'],
  ALERT_BOTH_UNHEALTHY: ['双路异常接管', 'Both Paths Down'],
  MANUAL_STOP: ['双路异常接管', 'Manual Hold']
}

const alertRuleNameMap: Record<string, Pair> = {
  IpsecIkeDown: ['IKE 认证会话断开', 'IKE Session Down'],
  IpsecChildDown: ['IPsec 数据隧道断开', 'IPsec Tunnel Down'],
  IpsecPathDown: ['内网健康探测不通', 'LAN Health Probe Down'],
  LanProbeDown: ['内网健康探测不通', 'LAN Health Probe Down'],
  IpsecOuterIspDegraded: ['外层公网丢包过高', 'High WAN Packet Loss'],
  OuterWanLossHigh: ['外层公网丢包过高', 'High WAN Packet Loss'],
  IpsecUdpLossHigh: ['内网探针丢包过高', 'High LAN Probe Loss'],
  LanProbeLossHigh: ['内网探针丢包过高', 'High LAN Probe Loss'],
  IpsecXfrmErrorSpike: ['加解密 / MTU 异常突增', 'XFRM Crypto/MTU Error Spike'],
  XfrmErrorSpike: ['加解密 / MTU 异常突增', 'XFRM Crypto/MTU Error Spike'],
  IpsecFrequentRekey: ['隧道频繁重协商抖动', 'Frequent Tunnel Rekeys'],
  FrequentRekeys: ['隧道频繁重协商抖动', 'Frequent Tunnel Rekeys'],
  AutoFailoverToBackup: ['超时自动切换至备路', 'Auto-Failover to Backup'],
  BothPathsUnhealthy: ['主备双路异常人工接管', 'Both Paths Unhealthy']
}

const failoverEventMap: Record<string, Pair> = {
  MANUAL_SWITCH_TO_BACKUP: ['手动切换至备路', 'Manual Switch to Backup'],
  MANUAL_FAILBACK_TO_PRIMARY: ['人工确认回切主路', 'Manual Failback to Primary'],
  AUTO_SWITCH_TO_BACKUP: ['自动切换至备路', 'Auto Switch to Backup'],
  AUTO_FAILOVER_TO_BACKUP: ['超时自动切换至备路', 'Auto Failover to Backup'],
  PRIMARY_RECOVERY_READY: ['主路观察期达标', 'Primary Ready for Failback'],
  HUB_ROLE_UPDATED: ['修改网关主备角色', 'Hub Role Updated'],
  ALERT_BOTH_UNHEALTHY: ['主备双路异常', 'Both Paths Unhealthy'],
  MANUAL_STOP: ['双路异常人工接管', 'Manual Hold']
}

const layerKeyMap: Record<string, string> = {
  L1: 'layerL1',
  L1_OUTER: 'layerL1',
  L2: 'layerL2',
  L2_IPSEC: 'layerL2',
  L3: 'layerL3',
  L3_KERNEL: 'layerL3',
  L3_XFRM: 'layerL3',
  L4: 'layerL4',
  L4_UDP: 'layerL4',
  FAILOVER: 'navFailover',
  OPS: 'layerOps',
  ALERT: 'layerAlert'
}

export interface AlertMetricMeta {
  label: string
  unit: string
  isPercent: boolean
  isBinaryState: boolean
}

const alertMetricMap: Record<string, { label: Pair; unit: Pair; isPercent: boolean; isBinaryState: boolean }> = {
  l2_ike_state: { label: ['一阶段 IKE 状态', 'Phase 1 IKE State'], unit: ['', ''], isPercent: false, isBinaryState: true },
  l2_child_state: { label: ['二阶段 IPsec 状态', 'Phase 2 IPsec State'], unit: ['', ''], isPercent: false, isBinaryState: true },
  l4_udp_state: { label: ['内网探测可达性', 'LAN Probe Reachability'], unit: ['', ''], isPercent: false, isBinaryState: true },
  l1_outer_loss: { label: ['外层公网丢包率', 'Outer WAN Packet Loss'], unit: ['%', '%'], isPercent: true, isBinaryState: false },
  l4_udp_loss: { label: ['内网探测丢包率', 'LAN Probe Packet Loss'], unit: ['%', '%'], isPercent: true, isBinaryState: false },
  l3_xfrm_err_delta: { label: ['加解密异常增量', 'XFRM Errors / Interval'], unit: ['次/周期', 'errs'], isPercent: false, isBinaryState: false },
  l2_rekeys_10m: { label: ['10 分钟重协商次数', 'Rekeys in 10 min'], unit: ['次', 'times'], isPercent: false, isBinaryState: false }
}

export const causeLabel = (code: string) => pick(causeMap, code)
export const causeSummary = (diag?: DiagnosisResult | null) =>
  !diag ? '' : (lang.value === 'en' ? diag.summary_en : diag.summary_zh) || causeLabel(diag.code)
export const failoverModeLabel = (mode: string) => pick(failoverModeMap, mode, mode || '-')
export const alertStatusLabel = (st: string) => pick(alertStatusMap, st)
export const sourceLabel = (src: string) => pick(sourceMap, src, src || '-')
export const alertRuleNameLabel = (name: string) => pick(alertRuleNameMap, name)
export const failoverEventLabel = (ev: string) => pick(failoverEventMap, ev, ev || '-')
export const layerLabel = (layer: string) => (layerKeyMap[layer] ? t(layerKeyMap[layer]) : layer || '-')

export function eventCategoryLabel(cat: string): string {
  if (eventCategoryMap[cat]) return pick(eventCategoryMap, cat)
  const isEn = lang.value === 'en'
  if (cat.startsWith('FIRING_')) return `${isEn ? 'Alert' : '告警'} · ${alertRuleNameLabel(cat.slice(7))}`
  if (cat.startsWith('RECOVERED_')) return `${isEn ? 'Recovered' : '恢复'} · ${alertRuleNameLabel(cat.slice(10))}`
  return cat
}

export function alertMetricMeta(metric: string): AlertMetricMeta {
  const m = alertMetricMap[metric]
  if (!m) return { label: metric, unit: '', isPercent: false, isBinaryState: false }
  const i = lang.value === 'en' ? 1 : 0
  return { label: m.label[i], unit: m.unit[i], isPercent: m.isPercent, isBinaryState: m.isBinaryState }
}
