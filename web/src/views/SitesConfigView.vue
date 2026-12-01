<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { Copy, Eye, Plus, RefreshCw, SlidersHorizontal, X } from 'lucide-vue-next'
import { api, fmtDateTime } from '../api'
import { lang, t } from '../i18n'
import { copyToClipboard, toast } from '../toast'
import StatusDot from '../components/StatusDot.vue'

const emit = defineEmits<{ (e: 'navigate', tab: string, site?: string): void }>()

type IkeIdType = 'address' | 'fqdn' | 'user_fqdn'

interface SiteForm {
  id: string
  display_name: string
  role: string
  country: string
  location_label: string
  public_endpoint: string
  ike_id_type: IkeIdType
  ike_id_value: string
  lan_cidrs_text: string
  vendor: string
  model: string
  os_version: string
  if_id: number
  secret_ref: string
  selector_mode: string
  route_priority: number
  outer_interface: string
  isp_label: string
  show_advanced: boolean
  source_ip: string
  gateway: string
  route_table: string
  policy_priority: string
  tunnel_local_cidr?: string
  probe_target?: string
  psk_draft?: string
}

interface PairForm {
  a: string
  b: string
  a_cidrs_text: string
  b_cidrs_text: string
}

const subTab = ref<'tunnels' | 'routes' | 'psk' | 'yaml'>('tunnels')
const profiles = ref<any[]>([])
const secretsMeta = ref<any[]>([])
const selectedId = ref('')
const yamlText = ref('')
const hubRole = ref('primary')
const note = ref('')
const output = ref('')
const errMsg = ref('')
const infoMsg = ref('')
const revisions = ref<any[]>([])

// Drawer state: edit single tunnel or gateway basics
const editingSiteIdx = ref<number | null>(null)
const isNewSite = ref(false)
const gatewayDrawerOpen = ref(false)

const form = ref({
  event_id: 'vpn-gateway',
  event_name: '',
  event_purpose: '',
  hub_id: 'hub-primary',
  hub_public_ip: '',
  hub_ike_type: 'address' as IkeIdType,
  hub_ike_value: '',
  hub_provider: 'VPS',
  hub_location: '',
  hub_country: '',
  ike_version: 2,
  ike_enc: 'aes256',
  ike_hash: 'sha256',
  ike_dh: 'modp2048',
  esp_enc: 'aes256',
  esp_hash: 'sha256',
  esp_dh: 'modp2048',
  dpd_delay: 30,
  start_action: 'start',
  dpd_action: 'restart',
  close_action: 'start',
  ike_lifetime: 86400,
  child_lifetime: 14400,
  child_lifetime_kb: 4096000
})

const hostNet = ref<{ public_ip: string; default_interface: string; default_ip: string; interfaces: { name: string; ip: string }[] }>({
  public_ip: '',
  default_interface: 'eth0',
  default_ip: '',
  interfaces: []
})

const sites = ref<SiteForm[]>([])
const pairs = ref<PairForm[]>([])

const secretSite = ref('')
const secretRef = ref('')
const secretPSK = ref('')
const revealedPSKs = ref<Record<string, string>>({})
const copiedTag = ref('')
const revealingSite = ref('')
const savedBaselineYAML = ref('')
const hasUnappliedChanges = ref(false)
const applyingBusy = ref(false)

const isFormDirty = computed(() => {
  if (hasUnappliedChanges.value) return true
  if (sites.value.length === 0) return false
  if (!savedBaselineYAML.value) return true
  return buildYAMLFromForm() !== savedBaselineYAML.value
})

const siteIDs = computed(() => sites.value.map((s) => s.id).filter(Boolean))
const espIsGCM = computed(() => form.value.esp_enc.endsWith('gcm16'))
const editingSite = computed(() => (editingSiteIdx.value !== null ? sites.value[editingSiteIdx.value] ?? null : null))
const secretBySite = computed(() => {
  const m = new Map<string, any>()
  for (const s of secretsMeta.value) m.set(s.site_id, s)
  return m
})

function xfrmNameFromIfID(ifID: number): string {
  const n = Math.max(1, Number(ifID) || 201) >>> 0
  return `ivp${n.toString(16).padStart(8, '0')}`
}

const staticRoutesPreview = computed(() => {
  const rows: Array<{ siteId: string; cidr: string; iface: string; tunnelIP: string; metric: number }> = []
  for (const s of sites.value) {
    const iface = xfrmNameFromIfID(s.if_id)
    const metric = Number(s.route_priority) || 10
    const cidrs = splitCIDRs(s.lan_cidrs_text)
    for (const c of cidrs) {
      rows.push({
        siteId: s.id || '-',
        cidr: c,
        iface,
        tunnelIP: (s.tunnel_local_cidr || '').trim() || '-',
        metric
      })
    }
  }
  return rows
})

const aclRulesPreview = computed(() =>
  pairs.value
    .filter((pr) => pr.a && pr.b)
    .map((pr) => ({
      a: pr.a,
      b: pr.b,
      aCidrs: splitCIDRs(pr.a_cidrs_text),
      bCidrs: splitCIDRs(pr.b_cidrs_text)
    }))
)
const availableInterfaces = computed(() => {
  const list = [...(hostNet.value.interfaces || [])]
  const cur = editingSite.value?.outer_interface?.trim()
  if (cur && !list.some((i) => i.name === cur)) {
    list.push({ name: cur, ip: '' })
  }
  if (list.length === 0) {
    list.push({ name: hostNet.value.default_interface || 'eth0', ip: hostNet.value.default_ip || '' })
  }
  return list
})

const ipv4RE = /^(\d{1,3}\.){3}\d{1,3}$/

function parseIdentityField(raw: string | undefined, fallbackIP: string): { type: IkeIdType; value: string } {
  const s = (raw || '').trim()
  if (!s) return { type: 'address', value: '' }
  if (s.startsWith('@')) return { type: 'fqdn', value: s.slice(1) }
  if (s.includes('@')) return { type: 'user_fqdn', value: s }
  if (ipv4RE.test(s)) {
    return { type: 'address', value: s === fallbackIP ? '' : s }
  }
  return { type: 'fqdn', value: s }
}

function formatIdentityValue(type: IkeIdType, value: string, fallbackIP: string): string {
  const v = (value || '').trim()
  if (type === 'fqdn') {
    if (!v) return fallbackIP
    return v.startsWith('@') ? v : `@${v}`
  }
  if (type === 'user_fqdn') return v || fallbackIP
  return v || fallbackIP
}

function buildProposals() {
  const f = form.value
  const ikeProp = f.ike_enc.endsWith('gcm16')
    ? `${f.ike_enc}-prf${f.ike_hash}-${f.ike_dh}`
    : `${f.ike_enc}-${f.ike_hash}-prf${f.ike_hash}-${f.ike_dh}`
  const espProp = f.esp_enc.endsWith('gcm16')
    ? `${f.esp_enc}-${f.esp_dh}`
    : `${f.esp_enc}-${f.esp_hash}-${f.esp_dh}`
  return { ikeProp, espProp }
}

function parseProposalIntoForm(ikeProp?: string, espProp?: string) {
  if (ikeProp) {
    const parts = ikeProp.split('-')
    if (parts.length >= 3) {
      form.value.ike_enc = parts[0]
      form.value.ike_dh = parts[parts.length - 1]
      const prf = parts.find((p) => p.startsWith('prfsha'))
      if (prf) form.value.ike_hash = prf.replace(/^prf/, '')
    }
  }
  if (espProp) {
    const parts = espProp.split('-')
    if (parts.length >= 2) {
      form.value.esp_enc = parts[0]
      form.value.esp_dh = parts[parts.length - 1]
      const hash = parts.find((p) => p.startsWith('sha'))
      if (hash) form.value.esp_hash = hash
    }
  }
}

function q(v: string): string {
  const s = (v ?? '').trim()
  if (!s) return '""'
  if (/^[A-Za-z0-9._/-]+$/.test(s) && !/^(true|false|yes|no|on|off|null|~)$/i.test(s)) {
    return s
  }
  return JSON.stringify(s)
}

function splitCIDRs(text: string): string[] {
  return (text || '')
    .split(/[\s,，]+/)
    .map((x) => x.trim())
    .filter(Boolean)
}

function buildYAMLFromForm(): string {
  const f = form.value
  const { ikeProp, espProp } = buildProposals()
  const lines: string[] = [
    'schema_version: "2.0"',
    'event:',
    `  id: ${q(f.event_id)}`,
    `  name: ${q(f.event_name)}`
  ]
  if (f.event_purpose.trim()) lines.push(`  purpose: ${q(f.event_purpose)}`)

  const hubIke = formatIdentityValue(f.hub_ike_type, f.hub_ike_value, f.hub_public_ip)
  lines.push(
    '',
    'hub:',
    `  id: ${q(f.hub_id)}`,
    '  platform: ubuntu-24.04',
    `  public_endpoint: ${q(f.hub_public_ip)}`
  )
  if (hubIke && hubIke !== f.hub_public_ip.trim()) lines.push(`  ike_identity: ${q(hubIke)}`)
  lines.push(
    `  provider_label: ${q(f.hub_provider || 'VPS')}`,
    `  location_label: ${q(f.hub_location || 'Primary')}`
  )
  if (f.hub_country.trim()) lines.push(`  country: ${q(f.hub_country)}`)

  lines.push('', 'sites:')
  for (const s of sites.value) {
    const peerIke = formatIdentityValue(s.ike_id_type, s.ike_id_value, s.public_endpoint)
    lines.push(
      `  - id: ${q(s.id)}`,
      `    display_name: ${q(s.display_name || s.id)}`
    )
    if (s.role) lines.push(`    role: ${q(s.role)}`)
    if (s.country.trim()) lines.push(`    country: ${q(s.country)}`)
    if (s.location_label.trim()) lines.push(`    location_label: ${q(s.location_label)}`)
    lines.push(
      `    public_endpoint: ${q(s.public_endpoint)}`,
      `    ike_identity: ${q(peerIke)}`,
      '    lan_cidrs:'
    )
    for (const c of splitCIDRs(s.lan_cidrs_text)) {
      lines.push(`      - ${q(c)}`)
    }
    lines.push('    firewall:', `      vendor: ${q(s.vendor || 'Hillstone')}`)
    if (s.model.trim()) lines.push(`      model: ${q(s.model)}`)
    if (s.os_version.trim()) lines.push(`      os_version: ${q(s.os_version)}`)
  }

  lines.push(
    '',
    'security:',
    `  ike_version: ${Number(f.ike_version) === 1 ? 1 : 2}`,
    `  ike_proposal: ${q(ikeProp)}`,
    `  esp_proposal: ${q(espProp)}`,
    `  ike_lifetime_seconds: ${Number(f.ike_lifetime) || 86400}`,
    `  child_lifetime_seconds: ${Number(f.child_lifetime) || 14400}`,
    `  child_lifetime_kb: ${Math.max(0, Number(f.child_lifetime_kb) || 0)}`,
    `  dpd_delay_seconds: ${Number(f.dpd_delay) || 30}`,
    `  start_action: ${q(f.start_action || 'start')}`,
    `  dpd_action: ${q(f.dpd_action || 'restart')}`,
    `  close_action: ${q(f.close_action || 'start')}`
  )

  lines.push('', 'site_links:')
  for (const s of sites.value) {
    const refPath = s.secret_ref.trim() || `file:/etc/ipsecvpn/secrets/${s.id}.psk`
    lines.push(
      `  - site_id: ${q(s.id)}`,
      `    secret_ref: ${q(refPath)}`,
      `    if_id: ${Number(s.if_id) || 201}`,
      `    selector_mode: ${q(s.selector_mode || 'route_based')}`,
      `    route_priority: ${Number(s.route_priority) || 10}`
    )
    if ((s.tunnel_local_cidr || '').trim()) {
      lines.push(`    tunnel_local_cidr: ${q(s.tunnel_local_cidr!)}`)
    }
    lines.push(
      '    outer_path:',
      `      interface: ${q(s.outer_interface || 'eth0')}`,
      `      isp_label: ${q(s.isp_label || 'ISP-A')}`
    )
    if (s.source_ip.trim()) lines.push(`      source_ip: ${q(s.source_ip)}`)
    if (s.gateway.trim()) lines.push(`      gateway: ${q(s.gateway)}`)
    if (s.route_table.trim() && Number(s.route_table) > 0) lines.push(`      route_table: ${Number(s.route_table)}`)
    if (s.policy_priority.trim() && Number(s.policy_priority) > 0) lines.push(`      policy_priority: ${Number(s.policy_priority)}`)
  }

  const validPairs = pairs.value.filter((pr) => pr.a && pr.b)
  if (!validPairs.length) {
    lines.push('', 'traffic_policy:', '  allowed_site_pairs: []')
  } else {
    lines.push('', 'traffic_policy:', '  allowed_site_pairs:')
    for (const pr of validPairs) {
      lines.push(`    - a: ${q(pr.a)}`, `      b: ${q(pr.b)}`)
      const ac = splitCIDRs(pr.a_cidrs_text)
      if (ac.length) {
        lines.push('      a_cidrs:')
        for (const c of ac) lines.push(`        - ${q(c)}`)
      }
      const bc = splitCIDRs(pr.b_cidrs_text)
      if (bc.length) {
        lines.push('      b_cidrs:')
        for (const c of bc) lines.push(`        - ${q(c)}`)
      }
    }
  }

  lines.push('', 'backup:', '  enabled: false')
  const probes = sites.value
    .filter((s) => s.id.trim() && (s.probe_target || '').trim())
    .map((s) => ({ site_id: s.id.trim(), target: (s.probe_target || '').trim() }))
  if (probes.length) {
    lines.push('', 'monitoring:', '  enabled: true', '  probes:')
    for (const pr of probes) {
      lines.push(
        `    - site_id: ${q(pr.site_id)}`,
        '      protocol: icmp',
        `      target: ${q(pr.target)}`,
        '      path: primary'
      )
    }
  }
  lines.push('')
  return lines.join('\n')
}

function hydrateFormFromProfile(p: any) {
  if (!p) return
  const hubIke = parseIdentityField(p.hub?.ike_identity, p.hub?.public_endpoint || '')
  form.value = {
    event_id: p.event?.id || '',
    event_name: p.event?.name || '',
    event_purpose: p.event?.purpose || '',
    hub_id: p.hub?.id || 'hub-vps-primary',
    hub_public_ip: p.hub?.public_endpoint || '',
    hub_ike_type: hubIke.type,
    hub_ike_value: hubIke.value,
    hub_provider: p.hub?.provider_label || 'VPS',
    hub_location: p.hub?.location_label || '',
    hub_country: p.hub?.country || '',
    ike_version: p.security?.ike_version === 1 ? 1 : 2,
    ike_enc: 'aes256',
    ike_hash: 'sha256',
    ike_dh: 'modp2048',
    esp_enc: 'aes256',
    esp_hash: 'sha256',
    esp_dh: 'modp2048',
    dpd_delay: p.security?.dpd_delay_seconds ?? 30,
    start_action: p.security?.start_action || 'start',
    dpd_action: p.security?.dpd_action || 'restart',
    close_action: p.security?.close_action || 'start',
    ike_lifetime: p.security?.ike_lifetime_seconds ?? 86400,
    child_lifetime: p.security?.child_lifetime_seconds ?? 14400,
    child_lifetime_kb: p.security?.child_lifetime_kb ?? 4096000
  }
  parseProposalIntoForm(p.security?.ike_proposal, p.security?.esp_proposal)

  const linkBySite = new Map<string, any>()
  for (const sl of p.site_links || []) {
    if (!linkBySite.has(sl.site_id)) linkBySite.set(sl.site_id, sl)
  }
  const probeBySite = new Map<string, string>()
  for (const pr of p.monitoring?.probes || []) {
    if ((!pr.path || pr.path === 'primary') && pr.site_id && pr.target) {
      probeBySite.set(pr.site_id, pr.target)
    }
  }

  sites.value = (p.sites || []).map((st: any, idx: number) => {
    const sl = linkBySite.get(st.id) || {}
    const op = sl.outer_path || {}
    const hasAdv = Boolean(op.source_ip || op.gateway || op.route_table || op.policy_priority)
    const peerIke = parseIdentityField(st.ike_identity, st.public_endpoint || '')
    return {
      id: st.id || `site-${idx + 1}`,
      display_name: st.display_name || '',
      role: st.role === 'server' ? 'venue' : (st.role || 'venue'),
      country: st.country || '',
      location_label: st.location_label || '',
      public_endpoint: st.public_endpoint || '',
      ike_id_type: peerIke.type,
      ike_id_value: peerIke.value,
      lan_cidrs_text: (st.lan_cidrs || []).join(', '),
      vendor: st.firewall?.vendor || 'Hillstone',
      model: st.firewall?.model || '',
      os_version: st.firewall?.os_version || '',
      if_id: sl.if_id || 201 + idx,
      secret_ref: sl.secret_ref || `file:/etc/ipsecvpn/secrets/${st.id}.psk`,
      selector_mode: sl.selector_mode || 'route_based',
      route_priority: sl.route_priority ?? 10,
      outer_interface: op.interface || 'eth0',
      isp_label: op.isp_label || 'ISP-A',
      show_advanced: hasAdv,
      source_ip: op.source_ip || '',
      gateway: op.gateway || '',
      route_table: op.route_table ? String(op.route_table) : '',
      policy_priority: op.policy_priority ? String(op.policy_priority) : '',
      tunnel_local_cidr: sl.tunnel_local_cidr || '',
      probe_target: probeBySite.get(st.id) || ''
    }
  })

  pairs.value = (p.traffic_policy?.allowed_site_pairs || []).map((pr: any) => ({
    a: pr.a || '',
    b: pr.b || '',
    a_cidrs_text: (pr.a_cidrs || []).join(', '),
    b_cidrs_text: (pr.b_cidrs || []).join(', ')
  }))

  if (sites.value.length && !secretSite.value) {
    secretSite.value = sites.value[0].id
    secretRef.value = sites.value[0].secret_ref
  }
}

function initBlankForm() {
  selectedId.value = ''
  revisions.value = []
  editingSiteIdx.value = null
  const pubIP = hostNet.value.public_ip || hostNet.value.default_ip || ''
  form.value = {
    event_id: 'vpn-gateway',
    event_name: lang.value === 'en' ? 'VPN Gateway' : '主控 VPN 网关',
    event_purpose: '',
    hub_id: 'hub-primary',
    hub_public_ip: pubIP,
    hub_ike_type: 'address',
    hub_ike_value: '',
    hub_provider: 'VPS',
    hub_location: '',
    hub_country: '',
    ike_version: 2,
    ike_enc: 'aes256',
    ike_hash: 'sha256',
    ike_dh: 'modp2048',
    esp_enc: 'aes256',
    esp_hash: 'sha256',
    esp_dh: 'modp2048',
    dpd_delay: 30,
    start_action: 'start',
    dpd_action: 'restart',
    close_action: 'start',
    ike_lifetime: 86400,
    child_lifetime: 14400,
    child_lifetime_kb: 4096000
  }
  sites.value = []
  pairs.value = []
  yamlText.value = ''
  secretSite.value = ''
  secretRef.value = ''
}

function loadExampleTemplate() {
  selectedId.value = ''
  revisions.value = []
  editingSiteIdx.value = null
  const isEn = lang.value === 'en'
  const defIface = hostNet.value.default_interface || 'eth0'
  const pubIP = hostNet.value.public_ip || '198.51.100.10'
  form.value = {
    event_id: 'esports-multi-ob-hillstone',
    event_name: isEn ? 'Multi-OB Event Hub (Route-Based)' : '多场馆赛事互联（路由型）',
    event_purpose: isEn
      ? 'Connect isolated OB studios to central match servers via self-hosted VPN gateway'
      : '多演播室经自建 VPN 网关接入比赛服务器，演播室之间默认隔离',
    hub_id: 'hub-vps-primary',
    hub_public_ip: pubIP,
    hub_ike_type: 'address',
    hub_ike_value: '',
    hub_provider: 'VPS-Primary',
    hub_location: 'Hong-Kong',
    hub_country: 'CN-HK',
    ike_version: 2,
    ike_enc: 'aes256',
    ike_hash: 'sha256',
    ike_dh: 'modp2048',
    esp_enc: 'aes256',
    esp_hash: 'sha256',
    esp_dh: 'modp2048',
    dpd_delay: 30,
    start_action: 'start',
    dpd_action: 'restart',
    close_action: 'start',
    ike_lifetime: 86400,
    child_lifetime: 14400,
    child_lifetime_kb: 4096000
  }
  sites.value = [
    {
      id: 'server-core',
      display_name: isEn ? 'Match Venue / Server Room' : '赛场主服务器机房',
      role: 'venue',
      country: 'CN',
      location_label: 'Shanghai-IDC',
      public_endpoint: '203.0.113.10',
      ike_id_type: 'address',
      ike_id_value: '',
      lan_cidrs_text: '10.100.10.0/24, 10.100.20.0/24',
      vendor: 'Hillstone',
      model: 'SG-6000-E3960',
      os_version: 'StoneOS 5.5R10',
      if_id: 201,
      secret_ref: 'file:/etc/ipsecvpn/secrets/server-core.psk',
      selector_mode: 'route_based',
      route_priority: 10,
      outer_interface: defIface,
      isp_label: 'BGP-ISP-A',
      show_advanced: false,
      source_ip: '',
      gateway: '',
      route_table: '',
      policy_priority: ''
    },
    {
      id: 'ob-venue-1',
      display_name: isEn ? 'OB Studio 1' : '演播室 OB-1',
      role: 'ob',
      country: 'CN',
      location_label: 'Beijing-Studio',
      public_endpoint: '203.0.113.21',
      ike_id_type: 'address',
      ike_id_value: '',
      lan_cidrs_text: '10.101.10.0/24',
      vendor: 'Hillstone',
      model: 'SG-6000-E1700',
      os_version: 'StoneOS 5.5R10',
      if_id: 202,
      secret_ref: 'file:/etc/ipsecvpn/secrets/ob-venue-1.psk',
      selector_mode: 'route_based',
      route_priority: 10,
      outer_interface: defIface,
      isp_label: 'BGP-ISP-A',
      show_advanced: false,
      source_ip: '',
      gateway: '',
      route_table: '',
      policy_priority: ''
    },
    {
      id: 'ob-venue-2',
      display_name: isEn ? 'OB Studio 2' : '演播室 OB-2',
      role: 'ob',
      country: 'JP',
      location_label: 'Tokyo-Studio',
      public_endpoint: '203.0.113.22',
      ike_id_type: 'address',
      ike_id_value: '',
      lan_cidrs_text: '10.102.10.0/24',
      vendor: 'Hillstone',
      model: 'SG-6000-E1700',
      os_version: 'StoneOS 5.5R10',
      if_id: 203,
      secret_ref: 'file:/etc/ipsecvpn/secrets/ob-venue-2.psk',
      selector_mode: 'per_pair',
      route_priority: 10,
      outer_interface: defIface,
      isp_label: 'BGP-ISP-A',
      show_advanced: false,
      source_ip: '',
      gateway: '',
      route_table: '',
      policy_priority: ''
    }
  ]
  pairs.value = [
    { a: 'ob-venue-1', b: 'server-core', a_cidrs_text: '10.101.10.0/24', b_cidrs_text: '10.100.10.0/24, 10.100.20.0/24' },
    { a: 'ob-venue-2', b: 'server-core', a_cidrs_text: '10.102.10.0/24', b_cidrs_text: '10.100.10.0/24' }
  ]
  yamlText.value = buildYAMLFromForm()
  secretSite.value = 'ob-venue-1'
  secretRef.value = 'file:/etc/ipsecvpn/secrets/ob-venue-1.psk'
  infoMsg.value = t('msgLoadedExample')
}

function selectorModeLabel(mode: string): string {
  if (mode === 'route_based') return t('modeRouteBased')
  if (mode === 'per_pair') return t('modePerPair')
  return t('modeExact')
}

function selectorModeHint(mode: string): string {
  if (mode === 'route_based') return t('modeHintRouteBased')
  if (mode === 'per_pair') return t('modeHintPerPair')
  return t('modeHintExact')
}

function siteRoleLabel(role: string): string {
  if (role === 'venue' || role === 'server') return t('roleVenue')
  if (role === 'ob') return t('roleOb')
  return t('roleOther')
}

function generateHex64(): string {
  const bytes = new Uint8Array(32)
  crypto.getRandomValues(bytes)
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('')
}

async function copyText(val: string, tag: string) {
  if (!val) return
  if (await copyToClipboard(val)) {
    copiedTag.value = tag
    toast.success(t('btnCopied'))
    setTimeout(() => {
      if (copiedTag.value === tag) copiedTag.value = ''
    }, 1600)
  }
}

function onEditSiteIdInput() {
  const s = editingSite.value
  if (!s) return
  const cleanId = s.id.trim()
  if (!cleanId) return
  if (!s.secret_ref || /^file:\/etc\/ipsecvpn\/secrets\/[A-Za-z0-9_.-]+\.psk$/.test(s.secret_ref)) {
    if (isNewSite.value || !secretBySite.value.has(cleanId)) {
      s.secret_ref = `file:/etc/ipsecvpn/secrets/${cleanId}.psk`
    }
  }
}

function openNewSiteDrawer() {
  const nextIdx = sites.value.length + 1
  const nextIfID = sites.value.reduce((mx, s) => Math.max(mx, Number(s.if_id) || 200), 200) + 1
  const id = `site-${nextIdx}`
  const defIface = hostNet.value.default_interface || 'eth0'
  const natSource =
    hostNet.value.default_ip && form.value.hub_public_ip && hostNet.value.default_ip !== form.value.hub_public_ip
      ? hostNet.value.default_ip
      : ''
  sites.value.push({
    id,
    display_name: lang.value === 'en' ? `Peer Site ${nextIdx}` : `对端站点 ${nextIdx}`,
    role: nextIdx === 1 ? 'venue' : 'ob',
    country: 'CN',
    location_label: '',
    public_endpoint: '',
    ike_id_type: 'address',
    ike_id_value: '',
    lan_cidrs_text: '',
    vendor: 'Hillstone',
    model: '',
    os_version: '',
    if_id: nextIfID,
    secret_ref: `file:/etc/ipsecvpn/secrets/${id}.psk`,
    selector_mode: 'route_based',
    route_priority: 10,
    outer_interface: defIface,
    isp_label: 'ISP-A',
    show_advanced: Boolean(natSource),
    source_ip: natSource,
    gateway: '',
    route_table: '',
    policy_priority: '',
    probe_target: '',
    psk_draft: generateHex64()
  })
  isNewSite.value = true
  editingSiteIdx.value = sites.value.length - 1
}

function syncPairsWithSites() {
  const validIDs = new Set(sites.value.map((s) => s.id.trim()).filter(Boolean))
  pairs.value = pairs.value.filter((pr) => validIDs.has(pr.a) && validIDs.has(pr.b) && pr.a !== pr.b)
  if (sites.value.length === 2 && pairs.value.length === 0) {
    const a = sites.value[0].id.trim()
    const b = sites.value[1].id.trim()
    if (a && b && a !== b) {
      pairs.value.push({ a, b, a_cidrs_text: '', b_cidrs_text: '' })
    }
  }
}

function openEditSiteDrawer(idx: number) {
  isNewSite.value = false
  const s = sites.value[idx]
  if (s && !s.psk_draft && revealedPSKs.value[s.id]) {
    s.psk_draft = revealedPSKs.value[s.id]
  }
  editingSiteIdx.value = idx
}

let drawerBackdropDown = false

function closeDrawers() {
  drawerBackdropDown = false
  editingSiteIdx.value = null
  gatewayDrawerOpen.value = false
  syncPairsWithSites()
}

function onDrawerBackdropMouseDown() {
  drawerBackdropDown = true
}

function onDrawerBackdropClick() {
  if (drawerBackdropDown) closeDrawers()
  drawerBackdropDown = false
}

function onKeyDown(ev: KeyboardEvent) {
  if (ev.key === 'Escape') closeDrawers()
}

function removeSite(idx: number) {
  if (editingSiteIdx.value === idx) editingSiteIdx.value = null
  sites.value.splice(idx, 1)
  syncPairsWithSites()
}

function addPair() {
  const ids = siteIDs.value
  pairs.value.push({ a: ids[1] || ids[0] || '', b: ids[0] || '', a_cidrs_text: '', b_cidrs_text: '' })
}

function removePair(idx: number) {
  pairs.value.splice(idx, 1)
}

function openPSKForSite(siteId: string) {
  secretSite.value = siteId
  onSecretSiteChange()
  subTab.value = 'psk'
  if (secretBySite.value.has(siteId) && !revealedPSKs.value[siteId]) {
    const hit = sites.value.find((s) => s.id === siteId)
    void revealSitePSK(siteId, hit?.secret_ref || secretRef.value)
  }
}

function onSecretSiteChange() {
  const hit = sites.value.find((s) => s.id === secretSite.value)
  if (hit && hit.secret_ref) {
    secretRef.value = hit.secret_ref
  } else if (secretSite.value) {
    secretRef.value = `file:/etc/ipsecvpn/secrets/${secretSite.value}.psk`
  }
  if (revealedPSKs.value[secretSite.value]) {
    secretPSK.value = revealedPSKs.value[secretSite.value]
  } else if (hit?.psk_draft) {
    secretPSK.value = hit.psk_draft
  }
}

function switchSubTab(tab: 'tunnels' | 'routes' | 'psk' | 'yaml') {
  if (tab === 'yaml' && subTab.value !== 'yaml' && sites.value.length > 0) {
    yamlText.value = buildYAMLFromForm()
  }
  subTab.value = tab
}

async function syncYAMLToForm() {
  errMsg.value = ''
  infoMsg.value = ''
  try {
    const res = await api('/api/v1/profiles/validate', {
      method: 'POST',
      body: JSON.stringify({ yaml_content: yamlText.value })
    })
    if (res.profile) {
      hydrateFormFromProfile(res.profile)
      subTab.value = 'tunnels'
      infoMsg.value = t('msgSyncedForm')
    }
  } catch (e: any) {
    errMsg.value = e.message
  }
}

async function loadProfiles() {
  const [res, net] = await Promise.all([
    api('/api/v1/profiles'),
    api('/api/v1/system/host-network').catch(() => null)
  ])
  if (net) hostNet.value = net
  profiles.value = res.profiles || []
  secretsMeta.value = res.secrets_meta || []
  if (profiles.value.length) {
    const target = profiles.value.find((p) => p.id === selectedId.value) || profiles.value[0]
    await selectProfile(target)
  } else if (sites.value.length === 0) {
    initBlankForm()
  }
}

async function selectProfile(p: any) {
  selectedId.value = p.id
  yamlText.value = p.yaml_content
  hubRole.value = p.hub_role || 'primary'
  const [revs, parsed] = await Promise.all([
    api(`/api/v1/profiles/${encodeURIComponent(p.id)}/revisions`),
    api('/api/v1/profiles/validate', {
      method: 'POST',
      body: JSON.stringify({ yaml_content: p.yaml_content })
    }).catch(() => null)
  ])
  revisions.value = revs.revisions || []
  if (parsed?.profile) {
    hydrateFormFromProfile(parsed.profile)
    savedBaselineYAML.value = buildYAMLFromForm()
  }
}

function currentYAML(): string {
  if (subTab.value !== 'yaml') yamlText.value = buildYAMLFromForm()
  return yamlText.value
}

async function validateYAML() {
  errMsg.value = ''
  infoMsg.value = ''
  try {
    const res = await api('/api/v1/profiles/validate', {
      method: 'POST',
      body: JSON.stringify({ yaml_content: currentYAML() })
    })
    output.value = JSON.stringify({ status: res.status, event: res.event, backup: res.backup }, null, 2)
    infoMsg.value = t('msgValidated')
  } catch (e: any) {
    errMsg.value = e.message
  }
}

async function saveProfile(activate = true): Promise<string | null> {
  errMsg.value = ''
  infoMsg.value = ''
  syncPairsWithSites()
  try {
    // Capture pending drawer PSKs before loadProfiles() re-hydrates form
    const pendingSecrets = sites.value
      .filter((s) => s.id && s.psk_draft && s.psk_draft.trim() && (!secretBySite.value.has(s.id) || revealedPSKs.value[s.id] !== s.psk_draft.trim()))
      .map((s) => ({
        site_id: s.id.trim(),
        secret_ref: s.secret_ref.trim() || `file:/etc/ipsecvpn/secrets/${s.id.trim()}.psk`,
        psk_hex: s.psk_draft!.trim()
      }))

    const bodyYAML = currentYAML()
    const res = await api('/api/v1/profiles', {
      method: 'POST',
      body: JSON.stringify({
        yaml_content: bodyYAML,
        hub_role: hubRole.value,
        note: note.value || 'Console update',
        activate
      })
    })
    selectedId.value = res.id
    for (const sec of pendingSecrets) {
      await api('/api/v1/secrets', {
        method: 'POST',
        body: JSON.stringify(sec)
      })
      revealedPSKs.value[sec.site_id] = sec.psk_hex
    }
    output.value = JSON.stringify(res, null, 2)
    infoMsg.value = t('msgSaved', { id: res.id })
    toast.success(t('msgSaved', { id: res.id }))
    note.value = ''
    hasUnappliedChanges.value = true
    await loadProfiles()
    return res.id
  } catch (e: any) {
    errMsg.value = e.message
    toast.error(e.message)
    return null
  }
}

async function saveAndApply(confirmed: boolean) {
  if (applyingBusy.value) return
  applyingBusy.value = true
  try {
    const pid = await saveProfile(true)
    if (!pid) return
    const res = await api(`/api/v1/profiles/${encodeURIComponent(pid)}/apply`, {
      method: 'POST',
      body: JSON.stringify({ confirmed, maintenance: true })
    })
    output.value = JSON.stringify(res, null, 2)
    if (confirmed) {
      hasUnappliedChanges.value = false
      savedBaselineYAML.value = buildYAMLFromForm()
      infoMsg.value = t('msgSavedAndApplied', { id: pid })
      toast.success(t('msgSavedAndApplied', { id: pid }))
    } else {
      infoMsg.value = t('msgDryRunDone')
      toast.info(t('msgDryRunDone'))
    }
  } catch (e: any) {
    errMsg.value = e.message
    toast.error(e.message)
  } finally {
    applyingBusy.value = false
  }
}

async function renderPreview() {
  if (!selectedId.value) {
    errMsg.value = t('msgNeedSavePreview')
    return
  }
  errMsg.value = ''
  try {
    const res = await api(`/api/v1/profiles/${encodeURIComponent(selectedId.value)}/render`)
    output.value = `=== swanctl.conf ===\n${res.files['swanctl.conf'].preview}\n=== ipsecvpn.nft ===\n${res.files['ipsecvpn.nft'].preview}`
  } catch (e: any) {
    errMsg.value = e.message
  }
}

async function applyProfile(confirmed: boolean) {
  if (!selectedId.value) {
    errMsg.value = t('msgNeedSaveApply')
    return
  }
  errMsg.value = ''
  infoMsg.value = ''
  try {
    const res = await api(`/api/v1/profiles/${encodeURIComponent(selectedId.value)}/apply`, {
      method: 'POST',
      body: JSON.stringify({ confirmed, maintenance: true })
    })
    output.value = JSON.stringify(res, null, 2)
    if (confirmed) {
      hasUnappliedChanges.value = false
      savedBaselineYAML.value = buildYAMLFromForm()
    }
    infoMsg.value = confirmed ? t('msgApplied') : t('msgDryRunDone')
  } catch (e: any) {
    errMsg.value = e.message
  }
}

function randomHex64() {
  secretPSK.value = generateHex64()
}

async function writeSitePSK(siteId: string, refPath: string, pskHex: string) {
  errMsg.value = ''
  infoMsg.value = ''
  try {
    const cleanRef = (refPath || '').trim() || `file:/etc/ipsecvpn/secrets/${siteId}.psk`
    const cleanPSK = (pskHex || '').trim()
    const res = await api('/api/v1/secrets', {
      method: 'POST',
      body: JSON.stringify({
        site_id: siteId,
        secret_ref: cleanRef,
        psk_hex: cleanPSK
      })
    })
    revealedPSKs.value[siteId] = cleanPSK
    output.value = JSON.stringify(res, null, 2)
    infoMsg.value = t('msgPskWritten', { site: siteId })
    const resP = await api('/api/v1/profiles')
    secretsMeta.value = resP.secrets_meta || []
  } catch (e: any) {
    errMsg.value = e.message
  }
}

async function saveSecret() {
  await writeSitePSK(secretSite.value, secretRef.value, secretPSK.value)
}

async function revealSitePSK(siteId: string, refPath?: string): Promise<string> {
  errMsg.value = ''
  revealingSite.value = siteId
  try {
    const res = await api('/api/v1/secrets/reveal', {
      method: 'POST',
      body: JSON.stringify({
        site_id: siteId,
        secret_ref: refPath || ''
      })
    })
    if (res.psk_hex) {
      revealedPSKs.value[siteId] = res.psk_hex
      if (secretSite.value === siteId) secretPSK.value = res.psk_hex
      if (editingSite.value && editingSite.value.id === siteId) editingSite.value.psk_draft = res.psk_hex
      return res.psk_hex
    }
    return ''
  } catch (e: any) {
    errMsg.value = e.message
    return ''
  } finally {
    revealingSite.value = ''
  }
}

function hideSitePSK(siteId: string) {
  delete revealedPSKs.value[siteId]
}

async function copySitePSK(siteId: string, refPath?: string) {
  let key = revealedPSKs.value[siteId]
  if (!key) {
    key = await revealSitePSK(siteId, refPath)
  }
  if (key) {
    await copyText(key, `row-${siteId}`)
  }
}

onMounted(() => {
  loadProfiles()
  window.addEventListener('keydown', onKeyDown)
})

onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKeyDown)
})
</script>

<template>
  <div>
    <!-- Top Header & Sub-tabs -->
    <div class="page-header">
      <h2 class="page-title">{{ t('navConfig') }}</h2>
      <div class="row" style="gap: 8px;">
        <select v-model="hubRole" class="select" style="width: 150px;">
          <option value="primary">{{ t('rolePrefixPrimary') }}</option>
          <option value="backup">{{ t('rolePrefixBackup') }}</option>
        </select>
        <button class="btn btn-secondary" @click="loadExampleTemplate">{{ t('loadExample') }}</button>
        <template v-if="subTab === 'tunnels'">
          <button class="btn btn-secondary" :disabled="applyingBusy || !sites.length" @click="saveProfile(true)">
            {{ t('btnSaveDraft') }}
          </button>
          <button class="btn btn-secondary" :disabled="applyingBusy || !sites.length" @click="saveAndApply(false)">
            {{ t('btnDryRun') }}
          </button>
          <button class="btn btn-ok" :disabled="applyingBusy || !sites.length" @click="saveAndApply(true)">
            {{ t('btnSaveAndApply') }}
          </button>
        </template>
      </div>
    </div>

    <div class="tabs-bar">
      <button class="tab-btn" :class="{ active: subTab === 'tunnels' }" @click="switchSubTab('tunnels')">{{ t('tabTunnels') }}</button>
      <button class="tab-btn" :class="{ active: subTab === 'routes' }" @click="switchSubTab('routes')">{{ t('tabRoutesAcl') }}</button>
      <button class="tab-btn" :class="{ active: subTab === 'psk' }" @click="switchSubTab('psk')">{{ t('tabPsk') }}</button>
      <button class="tab-btn" :class="{ active: subTab === 'yaml' }" @click="switchSubTab('yaml')">{{ t('tabYamlRev') }}</button>
    </div>

    <div v-if="errMsg" class="alert-banner alert-critical">{{ errMsg }}</div>
    <div v-if="infoMsg" class="alert-banner alert-ok">{{ infoMsg }}</div>
    <div v-if="isFormDirty && subTab === 'tunnels'" class="alert-banner alert-warn">
      <span>{{ t('unsavedChangesBanner') }}</span>
    </div>

    <!-- Saved profile switcher bar -->
    <div class="card" style="padding: 12px 16px;">
      <div class="row">
        <span class="muted" style="font-size: 13px;">{{ t('savedConfigs') }}</span>
        <button
          v-for="p in profiles"
          :key="p.id"
          class="btn btn-sm"
          :class="selectedId === p.id ? '' : 'btn-secondary'"
          @click="selectProfile(p)"
        >
          {{ p.id }} <span v-if="p.active">· {{ t('currentTag') }}</span>
        </button>
        <span v-if="!profiles.length" class="muted">{{ t('noSavedConfigs') }}</span>
      </div>
    </div>

    <!-- SUB-TAB 1: Tunnels Table + Policy + Crypto + Slide-over Drawer -->
    <template v-if="subTab === 'tunnels'">
      <!-- Compact Local Gateway Summary Bar -->
      <div class="card" style="padding: 13px 16px;">
        <div class="row">
          <div>
            <strong>{{ form.event_id || t('unnamed') }}</strong>
            <span class="muted" style="margin-left: 8px;">{{ form.event_name }}</span>
          </div>
          <span
            v-if="form.hub_public_ip"
            class="code-chip"
            style="cursor: pointer;"
            :title="t('clickToCopy')"
            @click="copyText(form.hub_public_ip, 'hub-ip')"
          >{{ form.hub_public_ip }}</span>
          <span v-else class="pill pill-warn">{{ t('hubIpUnset') }}</span>
          <span class="muted">
            {{ form.hub_id }}
            <template v-if="form.hub_location || form.hub_provider"> · {{ [form.hub_location, form.hub_provider].filter(Boolean).join(' / ') }}</template>
            <template v-if="form.hub_ike_value"> · IKE {{ form.hub_ike_type.toUpperCase() }}: {{ form.hub_ike_value }}</template>
          </span>
          <div class="spacer"></div>
          <button class="btn btn-secondary btn-sm" @click="gatewayDrawerOpen = true">
            <SlidersHorizontal :size="13" />
            <span>{{ t('editGatewayBtn') }}</span>
          </button>
        </div>
      </div>

      <!-- VPN Tunnels Table -->
      <div class="card card-flush">
        <div class="card-header">
          <h3>{{ t('peerSitesTitle') }} ({{ sites.length }})</h3>
          <button class="btn btn-sm" @click="openNewSiteDrawer">
            <Plus :size="13" />
            <span>{{ t('newTunnelBtn').replace(/^\+\s*/, '') }}</span>
          </button>
        </div>

        <table v-if="sites.length" class="table">
          <thead>
            <tr>
              <th>{{ t('colPeerSite') }}</th>
              <th>{{ t('peerPublicIp') }}</th>
              <th>{{ t('colLanCidrs') }}</th>
              <th>{{ t('peerVendor') }} / {{ t('colSelectorMode') }}</th>
              <th>{{ t('colPskStatus') }}</th>
              <th>{{ t('colAction') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(s, idx) in sites" :key="idx">
              <td>
                <strong>{{ s.id || t('unnamed') }}</strong>
                <div class="muted" style="font-size: 12px;">{{ s.display_name }} · {{ siteRoleLabel(s.role) }}</div>
              </td>
              <td>
                <span
                  v-if="s.public_endpoint"
                  class="code-chip"
                  style="cursor: pointer;"
                  :title="t('clickToCopy')"
                  @click="copyText(s.public_endpoint, `peer-ip-${s.id}`)"
                >{{ s.public_endpoint }}</span>
                <span v-else class="muted">-</span>
                <div v-if="s.ike_id_value" class="muted" style="font-size: 11.5px;">{{ s.ike_id_type.toUpperCase() }}: {{ s.ike_id_value }}</div>
              </td>
              <td>
                <div class="row" style="gap: 4px;">
                  <span
                    v-for="c in splitCIDRs(s.lan_cidrs_text)"
                    :key="c"
                    class="code-chip"
                    style="cursor: pointer;"
                    :title="t('clickToCopy')"
                    @click="copyText(c, `cidr-${s.id}-${c}`)"
                  >{{ c }}</span>
                  <span v-if="!splitCIDRs(s.lan_cidrs_text).length" class="muted">-</span>
                </div>
              </td>
              <td>
                <div>{{ s.vendor }}</div>
                <div class="muted" style="font-size: 12px;">{{ selectorModeLabel(s.selector_mode) }}</div>
              </td>
              <td>
                <button class="btn btn-ghost" style="padding: 3px 6px;" @click="openPSKForSite(s.id)">
                  <StatusDot
                    :state="secretBySite.has(s.id) ? 'ok' : 'warn'"
                    :label="secretBySite.has(s.id) ? t('pskConfigured') : t('pskUnconfigured')"
                  />
                </button>
              </td>
              <td>
                <div class="row" style="gap: 2px;">
                  <button class="btn btn-ghost" @click="openEditSiteDrawer(idx)">{{ t('editTunnelBtn') }}</button>
                  <button v-if="selectedId" class="btn btn-ghost" @click="emit('navigate', 'export', s.id)">{{ t('exportPeerBtn') }}</button>
                  <button class="btn btn-ghost" style="color: var(--danger-fg);" @click="removeSite(idx)">{{ t('deleteBtn') }}</button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
        <div v-else class="muted" style="padding: 22px 20px;">{{ t('noTunnelsHint') }}</div>
      </div>

      <!-- Traffic Policy + IKE/IPsec Crypto Params -->
      <div class="grid-2">
        <div class="card">
          <div class="row" style="margin-bottom: 10px;">
            <h3 style="margin: 0;">{{ t('trafficPolicyTitle') }}</h3>
            <div class="spacer"></div>
            <button class="btn btn-secondary btn-sm" :disabled="sites.length < 2" @click="addPair">{{ t('addRule') }}</button>
          </div>
          <div class="muted" style="margin-bottom: 10px;">
            {{ sites.length === 1 ? t('singleSitePolicyHint') : t('trafficPolicyHint') }}
          </div>
          <div v-for="(pr, idx) in pairs" :key="idx" class="sub-card" style="padding: 10px; margin-bottom: 8px;">
            <div class="row" style="margin-bottom: 8px;">
              <select v-model="pr.a" class="select" style="flex: 1;">
                <option value="">{{ t('selectSrcSite') }}</option>
                <option v-for="id in siteIDs" :key="id" :value="id">{{ id }}</option>
              </select>
              <span class="muted">↔</span>
              <select v-model="pr.b" class="select" style="flex: 1;">
                <option value="">{{ t('selectDstSite') }}</option>
                <option v-for="id in siteIDs" :key="id" :value="id">{{ id }}</option>
              </select>
              <button class="btn btn-danger btn-sm" @click="removePair(idx)">{{ t('deleteBtn') }}</button>
            </div>
            <div class="grid-2-tight">
              <input v-model="pr.a_cidrs_text" class="input" :placeholder="t('srcCidrsPh')" />
              <input v-model="pr.b_cidrs_text" class="input" :placeholder="t('dstCidrsPh')" />
            </div>
          </div>
        </div>

        <div class="card">
          <h3>{{ t('secParamsTitle') }}</h3>
          <div class="field" style="margin-bottom: 12px;">
            <label>{{ t('ikeVersionLabel') }}</label>
            <select
              v-model.number="form.ike_version"
              class="select"
              @change="() => { if (form.ike_version === 1 && form.ike_enc.endsWith('gcm16')) form.ike_enc = 'aes256' }"
            >
              <option :value="2">{{ t('ikeVer2Opt') }}</option>
              <option :value="1">{{ t('ikeVer1Opt') }}</option>
            </select>
          </div>
          <div class="grid-3">
            <div class="field">
              <label>{{ t('ikeEncAlg') }}</label>
              <select v-model="form.ike_enc" class="select">
                <option value="aes256">AES-256-CBC</option>
                <option value="aes128">AES-128-CBC</option>
                <option v-if="form.ike_version !== 1" value="aes256gcm16">AES-256-GCM</option>
                <option v-if="form.ike_version !== 1" value="aes128gcm16">AES-128-GCM</option>
              </select>
            </div>
            <div class="field">
              <label>{{ t('ikeAuthAlg') }}</label>
              <select v-model="form.ike_hash" class="select">
                <option value="sha256">SHA-256</option>
                <option value="sha384">SHA-384</option>
                <option value="sha512">SHA-512</option>
              </select>
            </div>
            <div class="field">
              <label>{{ t('ikeDhGroup') }}</label>
              <select v-model="form.ike_dh" class="select">
                <option value="modp2048">Group 14 (2048)</option>
                <option value="modp3072">Group 15 (3072)</option>
                <option value="modp4096">Group 16 (4096)</option>
                <option value="ecp256">Group 19 (P-256)</option>
                <option value="ecp384">Group 20 (P-384)</option>
              </select>
            </div>
            <div class="field">
              <label>{{ t('espEncAlg') }}</label>
              <select v-model="form.esp_enc" class="select">
                <option value="aes256">AES-256-CBC</option>
                <option value="aes128">AES-128-CBC</option>
                <option value="aes256gcm16">AES-256-GCM</option>
                <option value="aes128gcm16">AES-128-GCM</option>
              </select>
            </div>
            <div class="field">
              <label>{{ t('espAuthAlg') }}</label>
              <select v-if="!espIsGCM" v-model="form.esp_hash" class="select">
                <option value="sha256">SHA-256</option>
                <option value="sha384">SHA-384</option>
                <option value="sha512">SHA-512</option>
              </select>
              <input v-else class="input" :value="t('aeadBuiltin')" disabled />
            </div>
            <div class="field">
              <label>{{ t('espPfsGroup') }}</label>
              <select v-model="form.esp_dh" class="select">
                <option value="modp2048">Group 14 (2048)</option>
                <option value="modp3072">Group 15 (3072)</option>
                <option value="modp4096">Group 16 (4096)</option>
                <option value="ecp256">Group 19 (P-256)</option>
                <option value="ecp384">Group 20 (P-384)</option>
              </select>
            </div>
          </div>

          <div class="grid-4" style="margin-top: 6px; padding-top: 10px; border-top: 1px solid var(--border);">
            <div class="field">
              <label>{{ t('ikeLifetime') }}</label>
              <input v-model.number="form.ike_lifetime" type="number" class="input" />
            </div>
            <div class="field">
              <label>{{ t('ipsecLifetime') }}</label>
              <input v-model.number="form.child_lifetime" type="number" class="input" />
            </div>
            <div class="field">
              <label>{{ t('ipsecLifetimeKb') }}</label>
              <input v-model.number="form.child_lifetime_kb" type="number" min="0" class="input" placeholder="4096000" />
            </div>
            <div class="field">
              <label>{{ t('dpdInterval') }}</label>
              <input v-model.number="form.dpd_delay" type="number" class="input" />
            </div>
          </div>

          <div class="grid-3">
            <div class="field">
              <label>{{ t('startAction') }}</label>
              <select v-model="form.start_action" class="select">
                <option value="start">{{ t('startActive') }}</option>
                <option value="trap">{{ t('startTrap') }}</option>
                <option value="none">{{ t('startNone') }}</option>
              </select>
            </div>
            <div class="field">
              <label>{{ t('dpdAction') }}</label>
              <select v-model="form.dpd_action" class="select">
                <option value="restart">{{ t('dpdRestart') }}</option>
                <option value="clear">{{ t('dpdClear') }}</option>
              </select>
            </div>
            <div class="field">
              <label>{{ t('closeAction') }}</label>
              <select v-model="form.close_action" class="select">
                <option value="start">{{ t('closeStart') }}</option>
                <option value="none">{{ t('closeNone') }}</option>
              </select>
            </div>
          </div>
        </div>
      </div>

      <!-- Execution / Dry-Run Output (shown only when present) -->
      <div v-if="output" class="card">
        <div class="row" style="margin-bottom: 8px;">
          <strong style="font-size: 13px;">{{ t('execOutputTitle') }}</strong>
          <div class="spacer"></div>
          <button class="btn btn-ghost btn-sm" @click="output = ''">{{ t('btnClear') }}</button>
        </div>
        <div class="code-block" style="max-height: 240px;">{{ output }}</div>
      </div>
    </template>

    <!-- SUB-TAB 2: Effective Routes & ACL Policy -->
    <template v-else-if="subTab === 'routes'">
      <div class="card card-flush">
        <div class="card-header">
          <h3>{{ t('staticRoutesTitle') }}</h3>
        </div>
        <table v-if="staticRoutesPreview.length" class="table">
          <thead>
            <tr>
              <th>{{ t('colSite') }}</th>
              <th>{{ t('colDstCidr') }}</th>
              <th>{{ t('colNextHopIface') }}</th>
              <th>{{ t('colTunnelIp') }}</th>
              <th>{{ t('colPriority') }}</th>
              <th>{{ t('colFallback') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(r, idx) in staticRoutesPreview" :key="`${r.siteId}-${r.cidr}-${idx}`">
              <td><strong>{{ r.siteId }}</strong></td>
              <td>
                <span class="code-chip" style="cursor: pointer;" :title="t('clickToCopy')" @click="copyText(r.cidr, `rt-${idx}`)">{{ r.cidr }}</span>
              </td>
              <td><code>{{ r.iface }}</code></td>
              <td><code>{{ r.tunnelIP }}</code></td>
              <td>{{ r.metric }}</td>
              <td class="muted">{{ t('blackholeGuardFmt') }}</td>
            </tr>
          </tbody>
        </table>
        <div v-else class="muted" style="padding: 20px;">{{ t('noTunnelsHint') }}</div>
      </div>

      <div class="card card-flush">
        <div class="card-header">
          <h3>{{ t('aclRulesTitle') }}</h3>
        </div>
        <table v-if="aclRulesPreview.length" class="table">
          <thead>
            <tr>
              <th>{{ t('colSrcSide') }}</th>
              <th>{{ t('colDstSide') }}</th>
              <th>{{ t('colAclAction') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(r, idx) in aclRulesPreview" :key="`${r.a}-${r.b}-${idx}`">
              <td>
                <strong>{{ r.a }}</strong>
                <span class="muted" style="margin-left: 6px; font-size: 12px;">
                  {{ r.aCidrs.length ? r.aCidrs.join(', ') : t('aclAllCidrs') }}
                </span>
              </td>
              <td>
                <strong>{{ r.b }}</strong>
                <span class="muted" style="margin-left: 6px; font-size: 12px;">
                  {{ r.bCidrs.length ? r.bCidrs.join(', ') : t('aclAllCidrs') }}
                </span>
              </td>
              <td><span class="pill pill-ok">{{ t('aclAccept') }}</span></td>
            </tr>
          </tbody>
        </table>
        <div class="muted" style="padding: 16px 20px; font-size: 12.5px;">{{ t('aclDefaultIsolateNote') }}</div>
      </div>
    </template>

    <!-- SUB-TAB 3: PSK Management -->
    <template v-else-if="subTab === 'psk'">
      <div class="grid-2">
        <div class="card">
          <h3>{{ t('pskTitle') }}</h3>
          <div class="muted" style="margin-bottom: 12px;">{{ t('pskHint') }}</div>
          <div class="grid-2">
            <div class="field">
              <label>{{ t('colSite') }}</label>
              <select v-if="siteIDs.length" v-model="secretSite" class="select" @change="onSecretSiteChange">
                <option v-for="id in siteIDs" :key="id" :value="id">{{ id }}</option>
              </select>
              <input v-else v-model="secretSite" class="input" placeholder="ob-venue-1" />
            </div>
            <div class="field">
              <label>{{ t('secretPath') }}</label>
              <input v-model="secretRef" class="input" />
            </div>
          </div>
          <div class="field">
            <label>{{ t('pskHexLabel') }}</label>
            <div class="row" style="margin-bottom: 8px;">
              <input
                v-model="secretPSK"
                class="input"
                style="flex: 1; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px;"
                type="text"
                :placeholder="t('pskHexPh')"
              />
            </div>
            <div class="row">
              <button class="btn btn-secondary" @click="randomHex64">{{ t('btnRandomGen') }}</button>
              <button class="btn btn-secondary" :disabled="!secretPSK" @click="copyText(secretPSK, 'psk-input')">
                {{ copiedTag === 'psk-input' ? t('btnCopied') : t('btnCopyPsk') }}
              </button>
              <button class="btn" @click="saveSecret">{{ t('btnWritePsk') }}</button>
            </div>
          </div>
        </div>

        <div class="card">
          <h3>{{ t('colPskStatus') }}</h3>
          <table v-if="sites.length" class="table">
            <thead>
              <tr>
                <th>{{ t('colSite') }}</th>
                <th>{{ t('colPskStatus') }}</th>
                <th>{{ t('colPskKey') }}</th>
                <th>{{ t('colAction') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="s in sites" :key="s.id">
                <td><strong>{{ s.id }}</strong></td>
                <td>
                  <span class="pill" :class="secretBySite.has(s.id) ? 'pill-ok' : 'pill-warn'">
                    {{ secretBySite.has(s.id) ? t('pskConfigured') : t('pskUnconfigured') }}
                  </span>
                </td>
                <td style="max-width: 260px;">
                  <code v-if="revealedPSKs[s.id]" style="word-break: break-all; font-size: 11.5px;">{{ revealedPSKs[s.id] }}</code>
                  <code v-else-if="secretBySite.has(s.id)" class="muted">SHA256: {{ secretBySite.get(s.id)?.sha256?.slice(0, 12) }}…</code>
                  <span v-else class="muted">-</span>
                </td>
                <td>
                  <div v-if="secretBySite.has(s.id)" class="row" style="gap: 6px;">
                    <button
                      v-if="!revealedPSKs[s.id]"
                      class="btn btn-secondary btn-sm"
                      :disabled="revealingSite === s.id"
                      @click="revealSitePSK(s.id, s.secret_ref)"
                    >
                      {{ t('btnShowPsk') }}
                    </button>
                    <button v-else class="btn btn-secondary btn-sm" @click="hideSitePSK(s.id)">
                      {{ t('btnHidePsk') }}
                    </button>
                    <button class="btn btn-secondary btn-sm" @click="copySitePSK(s.id, s.secret_ref)">
                      {{ copiedTag === `row-${s.id}` ? t('btnCopied') : t('btnCopyPsk') }}
                    </button>
                  </div>
                  <span v-else class="muted">-</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </template>

    <!-- SUB-TAB 3: Raw YAML, Render Output & Revision History -->
    <template v-else-if="subTab === 'yaml'">
      <div class="grid-2">
        <div class="card">
          <div class="row" style="margin-bottom: 10px;">
            <h3 style="margin: 0;">{{ t('yamlSourceTitle') }}</h3>
            <div class="spacer"></div>
            <button class="btn btn-secondary btn-sm" @click="syncYAMLToForm">{{ t('syncToForm') }}</button>
          </div>
          <div class="field">
            <textarea v-model="yamlText" class="textarea" rows="18" :placeholder="t('yamlPh')"></textarea>
          </div>
          <div class="row" style="margin-bottom: 10px;">
            <input v-model="note" class="input" style="flex: 1;" :placeholder="t('changeNotePh')" />
          </div>
          <div class="row">
            <button class="btn btn-secondary" @click="validateYAML">{{ t('btnValidate') }}</button>
            <button class="btn" @click="saveProfile(true)">{{ t('btnSave') }}</button>
            <button class="btn btn-secondary" @click="renderPreview">{{ t('btnRender') }}</button>
            <button class="btn btn-secondary" @click="applyProfile(false)">{{ t('btnDryRun') }}</button>
            <button class="btn btn-ok" @click="applyProfile(true)">{{ t('btnApply') }}</button>
          </div>
        </div>

        <div>
          <div class="card">
            <h3>{{ t('execOutput') }}</h3>
            <div class="code-block" style="max-height: 290px;">{{ output || t('noOutput') }}</div>
          </div>

          <div class="card">
            <h3>{{ t('revHistory') }}</h3>
            <table v-if="revisions.length" class="table">
              <thead>
                <tr>
                  <th>{{ t('colTime') }}</th>
                  <th>{{ t('colOperator') }}</th>
                  <th>{{ t('colDigest') }}</th>
                  <th>{{ t('colNote') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="r in revisions" :key="r.id">
                  <td>{{ fmtDateTime(r.created_at) }}</td>
                  <td>{{ r.operator }}</td>
                  <td><code>{{ r.sha256.slice(0, 12) }}</code></td>
                  <td>{{ r.note }}</td>
                </tr>
              </tbody>
            </table>
            <div v-else class="muted">{{ t('noHistory') }}</div>
          </div>
        </div>
      </div>
    </template>

    <!-- Slide-Over Drawer: Edit/Create Tunnel -->
    <div v-if="editingSite" class="drawer-backdrop" @mousedown.self="onDrawerBackdropMouseDown" @click.self="onDrawerBackdropClick">
      <div class="drawer-panel" @mousedown="drawerBackdropDown = false">
        <div class="drawer-header">
          <h3>{{ isNewSite ? t('drawerNewTunnel') : `${t('drawerEditTunnel')} · ${editingSite.id}` }}</h3>
          <button class="btn btn-secondary btn-icon" @click="closeDrawers"><X :size="15" /></button>
        </div>
        <div class="drawer-body">
          <div v-if="errMsg" class="alert-banner alert-critical">{{ errMsg }}</div>
          <div v-if="infoMsg" class="alert-banner alert-ok">{{ infoMsg }}</div>
          <div class="grid-2">
            <div class="field">
              <label>{{ t('siteId') }}</label>
              <input v-model="editingSite.id" class="input" placeholder="ob-venue-1" @input="onEditSiteIdInput" />
            </div>
            <div class="field">
              <label>{{ t('siteName') }}</label>
              <input v-model="editingSite.display_name" class="input" />
            </div>
            <div class="field">
              <label>{{ t('siteRole') }}</label>
              <select v-model="editingSite.role" class="select">
                <option value="venue">{{ t('roleVenue') }}</option>
                <option value="ob">{{ t('roleOb') }}</option>
                <option value="other">{{ t('roleOther') }}</option>
              </select>
            </div>
            <div class="field">
              <label>{{ t('peerVendor') }}</label>
              <select v-model="editingSite.vendor" class="select">
                <option value="Hillstone">{{ t('vendorHillstone') }}</option>
                <option value="Huawei">{{ t('vendorHuawei') }}</option>
                <option value="Fortinet">{{ t('vendorFortinet') }}</option>
                <option value="Cisco">{{ t('vendorCisco') }}</option>
                <option value="CloudVPN">{{ t('vendorCloud') }}</option>
                <option value="Generic">{{ t('vendorGeneric') }}</option>
              </select>
            </div>
          </div>

          <div class="field">
            <label>{{ t('peerPublicIp') }}</label>
            <input v-model="editingSite.public_endpoint" class="input" placeholder="203.0.113.21" />
          </div>

          <div class="field">
            <label>{{ t('peerIkeId') }}</label>
            <div class="input-combo">
              <select v-model="editingSite.ike_id_type" class="select">
                <option value="address">{{ t('ikeTypeAddress') }}</option>
                <option value="fqdn">{{ t('ikeTypeFqdn') }}</option>
                <option v-if="editingSite.ike_id_type === 'user_fqdn'" value="user_fqdn">{{ t('ikeTypeUserFqdn') }}</option>
              </select>
              <input
                v-model="editingSite.ike_id_value"
                class="input"
                :placeholder="editingSite.ike_id_type === 'address' ? t('peerIkeIdPh') : t('peerIkeFqdnPh')"
              />
            </div>
          </div>

          <div class="field">
            <label>{{ t('peerLanCidrs') }}</label>
            <input v-model="editingSite.lan_cidrs_text" class="input" placeholder="10.101.10.0/24" />
          </div>

          <div class="grid-2">
            <div class="field">
              <label>{{ t('probeTargetLabel') }}</label>
              <input v-model="editingSite.probe_target" class="input" :placeholder="t('probeTargetPh')" />
              <div class="muted" style="font-size: 11.5px; margin-top: 4px;">{{ t('probeTargetHint') }}</div>
            </div>
            <div class="field">
              <label>{{ t('tunnelLocalCidrLabel') }}</label>
              <input v-model="editingSite.tunnel_local_cidr" class="input" :placeholder="t('tunnelLocalCidrPh')" />
              <div class="muted" style="font-size: 11.5px; margin-top: 4px;">{{ t('tunnelLocalCidrHint') }}</div>
            </div>
          </div>

          <div class="field">
            <label>{{ t('selectorMode') }}</label>
            <select v-model="editingSite.selector_mode" class="select">
              <option value="route_based">{{ t('modeRouteBased') }}</option>
              <option value="exact">{{ t('modeExact') }}</option>
              <option value="per_pair">{{ t('modePerPair') }}</option>
            </select>
          </div>

          <div class="hint-box">
            {{ selectorModeHint(editingSite.selector_mode) }}
          </div>

          <div class="sub-card">
            <div class="row" style="margin-bottom: 8px;">
              <strong style="font-size: 13px;">{{ t('pskTitle') }}</strong>
              <StatusDot
                :state="secretBySite.has(editingSite.id) ? 'ok' : 'warn'"
                :label="secretBySite.has(editingSite.id) ? t('pskConfigured') : t('pskUnconfigured')"
              />
              <div class="spacer"></div>
              <button
                v-if="secretBySite.has(editingSite.id)"
                class="btn btn-secondary btn-sm"
                :disabled="revealingSite === editingSite.id"
                @click="revealSitePSK(editingSite.id, editingSite.secret_ref)"
              >
                <Eye :size="13" />
                <span>{{ t('btnShowPsk') }}</span>
              </button>
            </div>
            <div class="field" style="margin-bottom: 8px;">
              <input
                v-model="editingSite.psk_draft"
                class="input"
                type="text"
                style="font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px;"
                :placeholder="t('pskHexPh')"
              />
            </div>
            <div class="row" style="margin-bottom: 6px;">
              <button class="btn btn-secondary btn-sm" @click="editingSite.psk_draft = generateHex64()">
                <RefreshCw :size="12" />
                <span>{{ t('btnRandomGen') }}</span>
              </button>
              <button
                class="btn btn-secondary btn-sm"
                :disabled="!editingSite.psk_draft"
                @click="copyText(editingSite.psk_draft || '', 'drawer-psk')"
              >
                <Copy :size="12" />
                <span>{{ copiedTag === 'drawer-psk' ? t('btnCopied') : t('btnCopyPsk') }}</span>
              </button>
              <button
                class="btn btn-sm"
                :disabled="!editingSite.psk_draft || !editingSite.id"
                @click="writeSitePSK(editingSite.id, editingSite.secret_ref, editingSite.psk_draft || '')"
              >
                {{ t('btnWritePsk') }}
              </button>
            </div>
            <div class="muted" style="font-size: 11.5px;">{{ t('pskDrawerHint') }}</div>
          </div>

          <div style="margin-top: 12px;">
            <button class="btn btn-secondary btn-sm" @click="editingSite.show_advanced = !editingSite.show_advanced">
              {{ editingSite.show_advanced ? t('dualIspHide') : t('dualIspShow') }}
            </button>
          </div>

          <div v-if="editingSite.show_advanced" style="margin-top: 12px; padding-top: 12px; border-top: 1px dashed var(--border);">
            <div class="grid-2">
              <div class="field">
                <label>{{ t('localWanIf') }}</label>
                <select v-model="editingSite.outer_interface" class="select">
                  <option v-for="iface in availableInterfaces" :key="iface.name" :value="iface.name">
                    {{ iface.ip ? `${iface.name} (${iface.ip})` : iface.name }}
                  </option>
                </select>
              </div>
              <div class="field">
                <label>{{ t('ispLabel') }}</label>
                <input v-model="editingSite.isp_label" class="input" placeholder="ISP-A" />
              </div>
              <div class="field">
                <label>{{ t('ifIdAndPrio') }}</label>
                <div class="grid-2-tight">
                  <input v-model.number="editingSite.if_id" type="number" class="input" />
                  <input v-model.number="editingSite.route_priority" type="number" class="input" />
                </div>
              </div>
              <div class="field">
                <label>{{ t('secretPath') }}</label>
                <input v-model="editingSite.secret_ref" class="input" />
              </div>
            </div>
            <div class="grid-2">
              <div class="field">
                <label>{{ t('localSourceIp') }}</label>
                <input v-model="editingSite.source_ip" class="input" placeholder="198.51.100.10" />
              </div>
              <div class="field">
                <label>{{ t('egressGateway') }}</label>
                <input v-model="editingSite.gateway" class="input" placeholder="198.51.100.1" />
              </div>
            </div>
            <div class="field">
              <label>{{ t('routeTablePrio') }}</label>
              <div class="grid-2-tight">
                <input v-model="editingSite.route_table" class="input" placeholder="101" />
                <input v-model="editingSite.policy_priority" class="input" placeholder="1001" />
              </div>
            </div>
          </div>
        </div>
        <div class="drawer-footer">
          <button class="btn" @click="closeDrawers">{{ t('btnDone') }}</button>
        </div>
      </div>
    </div>

    <!-- Slide-Over Drawer: Edit Gateway Basics -->
    <div v-if="gatewayDrawerOpen" class="drawer-backdrop" @mousedown.self="onDrawerBackdropMouseDown" @click.self="onDrawerBackdropClick">
      <div class="drawer-panel" @mousedown="drawerBackdropDown = false">
        <div class="drawer-header">
          <h3>{{ t('drawerEditGateway') }}</h3>
          <button class="btn btn-secondary btn-icon" @click="closeDrawers"><X :size="15" /></button>
        </div>
        <div class="drawer-body">
          <div v-if="errMsg" class="alert-banner alert-critical">{{ errMsg }}</div>
          <div v-if="infoMsg" class="alert-banner alert-ok">{{ infoMsg }}</div>
          <div class="grid-2">
            <div class="field">
              <label>{{ t('cfgId') }}</label>
              <input v-model="form.event_id" class="input" placeholder="esports-2026" />
            </div>
            <div class="field">
              <label>{{ t('cfgName') }}</label>
              <input v-model="form.event_name" class="input" />
            </div>
          </div>
          <div class="field">
            <label>{{ t('cfgPurpose') }}</label>
            <input v-model="form.event_purpose" class="input" :placeholder="t('cfgPurposePh')" />
          </div>
          <div class="grid-2">
            <div class="field">
              <label>{{ t('hubId') }}</label>
              <input v-model="form.hub_id" class="input" />
            </div>
            <div class="field">
              <label>{{ t('hubPublicIp') }}</label>
              <input v-model="form.hub_public_ip" class="input" placeholder="198.51.100.10" />
            </div>
          </div>
          <div class="field">
            <label>{{ t('hubIkeId') }}</label>
            <div class="input-combo">
              <select v-model="form.hub_ike_type" class="select">
                <option value="address">{{ t('ikeTypeAddress') }}</option>
                <option value="fqdn">{{ t('ikeTypeFqdn') }}</option>
                <option v-if="form.hub_ike_type === 'user_fqdn'" value="user_fqdn">{{ t('ikeTypeUserFqdn') }}</option>
              </select>
              <input
                v-model="form.hub_ike_value"
                class="input"
                :placeholder="form.hub_ike_type === 'address' ? t('hubIkeIdPh') : t('ikeFqdnPh')"
              />
            </div>
          </div>
          <div class="grid-3">
            <div class="field">
              <label>{{ t('hubProvider') }}</label>
              <input v-model="form.hub_provider" class="input" />
            </div>
            <div class="field">
              <label>{{ t('hubLocation') }}</label>
              <input v-model="form.hub_location" class="input" />
            </div>
            <div class="field">
              <label>{{ t('hubCountry') }}</label>
              <input v-model="form.hub_country" class="input" />
            </div>
          </div>
        </div>
        <div class="drawer-footer">
          <button class="btn" @click="closeDrawers">{{ t('btnDone') }}</button>
        </div>
      </div>
    </div>
  </div>
</template>
