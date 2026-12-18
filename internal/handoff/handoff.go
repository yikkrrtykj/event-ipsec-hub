package handoff

import (
	"fmt"
	"html"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/manifest"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/profile"
)

const PSKPlaceholder = "<SEND_SEPARATELY>"

type parsedAlg struct {
	Proposal   string
	Encryption string
	Integrity  string
	PRF        string
	Group      string
}

func parseProposal(prop string, isIKE bool) parsedAlg {
	parts := strings.Split(prop, "-")
	res := parsedAlg{Proposal: prop}
	if len(parts) < 2 {
		return res
	}
	res.Encryption = parts[0]
	res.Group = parts[len(parts)-1]
	for _, p := range parts[1 : len(parts)-1] {
		if strings.HasPrefix(p, "sha") {
			res.Integrity = p
		} else if isIKE && strings.HasPrefix(p, "prf") {
			res.PRF = p
		}
	}
	return res
}

type wireIdentity struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func resolveIdentity(val string) wireIdentity {
	if strings.HasPrefix(val, "@") {
		return wireIdentity{Type: "ID_FQDN", Value: val[1:]}
	}
	if strings.Contains(val, "@") {
		return wireIdentity{Type: "ID_RFC822_ADDR", Value: val}
	}
	if addr, err := netip.ParseAddr(val); err == nil && addr.Is4() {
		return wireIdentity{Type: "ID_IPV4_ADDR", Value: val}
	}
	return wireIdentity{Type: "ID_FQDN", Value: val}
}

type connView struct {
	Link      manifest.Link
	SiteLink  profile.SiteLink
	IKEAlg    parsedAlg
	ESPAlg    parsedAlg
	Initiator string
}

func (v connView) toMap(p *profile.Profile) map[string]any {
	var ikeInteg, espInteg, prio any
	if v.IKEAlg.Integrity != "" {
		ikeInteg = v.IKEAlg.Integrity
	}
	if v.ESPAlg.Integrity != "" {
		espInteg = v.ESPAlg.Integrity
	}
	if v.SiteLink.RoutePriority != nil {
		prio = *v.SiteLink.RoutePriority
	}
	l := v.Link
	return map[string]any{
		"link_id": l.KeyID(),
		"site_id": l.SiteID,
		"hub": map[string]any{
			"id":              p.Hub.ID,
			"public_endpoint": p.Hub.PublicEndpoint,
			"ike_identity":    p.Hub.EffectiveIKEIdentity(),
		},
		"peer": map[string]any{
			"id":              l.SiteID,
			"public_endpoint": l.Peer,
			"ike_identity":    l.RemoteID,
		},
		"xfrm_if_id":             l.IfID,
		"outer_path":             v.SiteLink.OuterPath,
		"hub_source":             l.Source,
		"hub_local_ts":           l.LocalTS,
		"hub_remote_ts":          l.RemoteTS,
		"peer_local_ts":          l.RemoteTS,
		"peer_remote_ts":         l.LocalTS,
		"selector_mode":          l.SelectorMode,
		"tunnel_local_cidr":      l.TunnelLocalCIDR,
		"primary_route_priority": prio,
		"ike": map[string]any{
			"version":           l.EffectiveIKEVersion(),
			"authentication":    "PSK",
			"psk":               PSKPlaceholder,
			"proposal":          v.IKEAlg.Proposal,
			"encryption":        v.IKEAlg.Encryption,
			"integrity":         ikeInteg,
			"group":             v.IKEAlg.Group,
			"prf":               v.IKEAlg.PRF,
			"lifetime_seconds":  l.IKELifetime,
			"dpd_delay_seconds": l.DPDDelay,
			"start_action":      l.StartAction,
			"dpd_action":        l.DPDAction,
			"close_action":      l.CloseAction,
			"initiator":         v.Initiator,
			"forced_nat_t":      l.EffectiveIKEVersion() == 2,
		},
		"child": map[string]any{
			"mode":              "tunnel",
			"protocol":          "ESP",
			"proposal":          v.ESPAlg.Proposal,
			"encryption":        v.ESPAlg.Encryption,
			"integrity":         espInteg,
			"group":             v.ESPAlg.Group,
			"pfs":               true,
			"lifetime_seconds":  l.ChildLifetime,
			"lifetime_kb":       l.ChildLifetimeKB,
			"hub_rekey_seconds": manifest.ChildRekeySeconds(l.ChildLifetime),
		},
	}
}

func buildConnViews(p *profile.Profile) (*manifest.DeploymentManifest, []connView) {
	m := manifest.BuildManifest(p)
	linkMeta := make(map[string]profile.SiteLink, len(p.SiteLinks))
	for _, sl := range p.SiteLinks {
		linkMeta[sl.KeyID()] = sl
	}
	views := make([]connView, 0, len(m.Links))
	for _, l := range m.Links {
		initiator := "Explicit Hub initiate, or the authorized site peer."
		if l.StartAction != "none" || l.DPDAction == "restart" {
			initiator = "Unattended Hub auto-initiate/reconnect enabled."
		}
		views = append(views, connView{
			Link:      l,
			SiteLink:  linkMeta[l.KeyID()],
			IKEAlg:    parseProposal(l.IKEProposal, true),
			ESPAlg:    parseProposal(l.ESPProposal, false),
			Initiator: initiator,
		})
	}
	return m, views
}

func buildBackupInfo(p *profile.Profile, siteID string) map[string]any {
	readiness := profile.EvaluateBackupReadiness(p)
	if !readiness.Enabled {
		return map[string]any{"enabled": false}
	}
	if readiness.Status == "SKIP" {
		return map[string]any{
			"enabled":   true,
			"status":    "SKIP",
			"readiness": readiness.Readiness,
			"missing":   readiness.Missing,
		}
	}

	support := p.Backup.TransitSupport
	if support == "" {
		support = "unknown"
	}
	uncovered := make(map[string][]string)
	authRemote := profile.AuthorizedRemoteLANsBySite(p)
	for _, bl := range p.Backup.Links {
		var missing []string
		for _, r := range authRemote[bl.SiteID] {
			if !slices.Contains(bl.RemoteCIDRs, r) {
				missing = append(missing, r)
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			uncovered[bl.SiteID] = missing
		}
	}
	var reasons []string
	switch support {
	case "unsupported":
		reasons = append(reasons, "UNSUPPORTED_BACKUP_TRANSIT")
	case "unknown":
		reasons = append(reasons, "UNKNOWN_BACKUP_TRANSIT")
	}
	if len(uncovered) > 0 {
		reasons = append(reasons, "INCOMPLETE_BACKUP_ROUTE_COVERAGE")
	}
	transitStatus := "SKIP"
	reasonCodes := reasons
	if len(reasons) > 0 {
		transitStatus = "STOP"
	} else {
		reasonCodes = []string{"TRANSIT_DECLARED_REQUIRES_PATH_PROOF"}
	}

	siteUplinks := make(map[string][]profile.Uplink, len(p.Sites))
	for _, s := range p.Sites {
		siteUplinks[s.ID] = s.Uplinks
	}
	var filtered []profile.BackupLink
	handoffMap := make(map[string]any)
	for _, bl := range p.Backup.Links {
		if siteID != "" && bl.SiteID != siteID {
			continue
		}
		filtered = append(filtered, bl)
		var localUplink any
		for _, u := range siteUplinks[bl.SiteID] {
			if u.ID == bl.LocalUplinkID {
				localUplink = u
				break
			}
		}
		handoffMap[bl.SiteID] = map[string]any{
			"wan_peer_host_route": bl.PublicEndpoint + "/32",
			"local_uplink":        localUplink,
			"psk":                 PSKPlaceholder,
			"track": map[string]any{
				"status":         "SKIP",
				"path":           "backup",
				"target":         bl.TrackTarget,
				"source":         nil,
				"routing_domain": nil,
				"ttl_seconds":    nil,
			},
		}
	}

	return map[string]any{
		"enabled":        true,
		"type":           p.Backup.Type,
		"provider_label": p.Backup.ProviderLabel,
		"location_label": p.Backup.LocationLabel,
		"country":        p.Backup.Country,
		"status":         readiness.Status,
		"readiness":      readiness.Readiness,
		"links":          filtered,
		"handoff":        handoffMap,
		"feasibility": map[string]any{
			"declared_transit_support": support,
			"transit": map[string]any{
				"status":               transitStatus,
				"reason_codes":         reasonCodes,
				"missing_remote_cidrs": uncovered,
			},
			"data_path": map[string]any{"status": "SKIP", "reason_code": "NO_INDEPENDENT_BACKUP_PATH_PROOF"},
			"cutover":   map[string]any{"status": "STOP", "reason_code": "NO_CUTOVER"},
		},
		"instructions": []string{
			"Use separate outer routes and tunnels for the primary and backup paths.",
			"Confirm the provider parameters and route priorities on both site firewalls.",
			"Preserve source IP and avoid per-packet ECMP across the paths.",
			"Pin each Track probe to its own path. Verify asymmetric failure and failback.",
			"Use a coordinated manual cutover if both sites cannot converge safely.",
		},
	}
}

// BuildPlan produces the read-only JSON topology plan for `ipsecvpn plan`.
func BuildPlan(p *profile.Profile) map[string]any {
	m, views := buildConnViews(p)
	conns := make([]map[string]any, 0, len(views))
	routes := make([]map[string]any, 0)
	outerRoutes := make([]map[string]any, 0, len(views))
	for _, v := range views {
		conns = append(conns, v.toMap(p))
		for _, cidr := range v.Link.RemoteTS {
			routes = append(routes, map[string]any{
				"destination": cidr,
				"xfrm_if_id":  v.Link.IfID,
			})
		}
		outerRoutes = append(outerRoutes, map[string]any{
			"destination": v.Link.Peer + "/32",
			"outer_path":  v.SiteLink.OuterPath,
		})
	}
	resolvedACL := m.ResolvedForwardRules()
	forwardACL := make([]map[string]any, 0, len(resolvedACL))
	for _, r := range resolvedACL {
		forwardACL = append(forwardACL, map[string]any{
			"from_xfrm_if_id":   r.Source.IfID,
			"to_xfrm_if_id":     r.Target.IfID,
			"source_site_id":    r.Source.SiteID,
			"target_site_id":    r.Target.SiteID,
			"source_cidrs":      r.SourceCIDRs,
			"destination_cidrs": r.DestinationCIDRs,
		})
	}
	backup := buildBackupInfo(p, "")
	status := "PASS"
	if s, ok := backup["status"].(string); ok && s != "" {
		status = s
	}
	monConfigured := p.Monitoring != nil && p.Monitoring.Enabled
	return map[string]any{
		"status":         status,
		"schema_version": p.SchemaVersion,
		"event":          p.Event,
		"hub":            p.Hub,
		"checks": []map[string]any{
			{"id": "profile", "status": "PASS", "detail": "Schema and topology validated."},
			{"id": "host_routes", "status": "SKIP", "detail": "Host routes were not inspected."},
			{"id": "site_to_site", "status": "SKIP", "detail": "No live traffic was tested."},
		},
		"connections":  conns,
		"routes":       routes,
		"outer_routes": outerRoutes,
		"forward_acl":  forwardACL,
		"source_nat":   false,
		"backup":       backup,
		"monitoring": map[string]any{
			"configured": monConfigured,
			"status":     "SKIP",
		},
	}
}

func profileDigest(p *profile.Profile) string {
	b, _ := manifest.CanonicalJSON(p.Raw)
	if len(b) == 0 {
		b, _ = manifest.CanonicalJSON(p)
	}
	return manifest.Digest(b)
}

func suggestPeerTunnelCIDR(hubCIDR string) string {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(hubCIDR))
	if err != nil || !pfx.Addr().Is4() {
		return ""
	}
	bits := pfx.Bits()
	a := pfx.Addr().As4()
	if bits == 31 {
		a[3] ^= 1
		return fmt.Sprintf("%s/%d", netip.AddrFrom4(a).String(), bits)
	}
	if bits == 30 {
		base := pfx.Masked().Addr().As4()
		hostOffset := a[3] - base[3]
		if hostOffset == 1 {
			base[3] += 2
			return fmt.Sprintf("%s/%d", netip.AddrFrom4(base).String(), bits)
		}
		if hostOffset == 2 {
			base[3] += 1
			return fmt.Sprintf("%s/%d", netip.AddrFrom4(base).String(), bits)
		}
	}
	return ""
}

type peerContext struct {
	Profile        *profile.Profile
	Site           *profile.Site
	View           connView
	Template       string
	HubWire        wireIdentity
	PeerWire       wireIdentity
	LocalCIDRs     []string
	RemoteCIDRs    []string
	LocalTS        []string
	RemoteTS       []string
	RemoteSiteIDs  []string
	Backup         map[string]any
	PrimaryUplinks []profile.Uplink
	ProfileSHA256  string
	SkipResponse   map[string]any
}

func buildPeerContext(p *profile.Profile, siteID, template string) (*peerContext, error) {
	var site *profile.Site
	for i := range p.Sites {
		if p.Sites[i].ID == siteID {
			site = &p.Sites[i]
			break
		}
	}
	if site == nil {
		return nil, &profile.ProfileError{Detail: "The requested site ID does not exist in the selected profile."}
	}
	backup := buildBackupInfo(p, siteID)
	if s, _ := backup["status"].(string); s == "SKIP" {
		return &peerContext{
			SkipResponse: map[string]any{
				"status":     "SKIP",
				"delivery":   map[string]any{"classification": "NOT_APPLYABLE_CONFIG"},
				"detail":     "Handoff withheld until both sites have complete backup parameters.",
				"backup":     backup,
				"acceptance": map[string]any{"status": "SKIP"},
			},
		}, nil
	}

	_, views := buildConnViews(p)
	var view connView
	for _, v := range views {
		if v.Link.SiteID == siteID {
			view = v
			break
		}
	}
	if template == "" || template == "auto" {
		if strings.EqualFold(site.Firewall.Vendor, "hillstone") {
			template = "hillstone"
		} else {
			template = "generic"
		}
	}

	remoteSet := make(map[string]struct{})
	for _, rule := range profile.AuthorizedPairs(p) {
		if rule.SourceSiteID == siteID {
			remoteSet[rule.TargetSiteID] = struct{}{}
		}
	}

	localCIDRs := view.Link.RemoteTS
	remoteCIDRs := view.Link.LocalTS
	localTS, remoteTS := localCIDRs, remoteCIDRs
	if view.Link.SelectorMode == "route_based" {
		localTS = []string{"0.0.0.0/0"}
		remoteTS = []string{"0.0.0.0/0"}
	}

	var primaryUplinks []profile.Uplink
	for _, u := range site.Uplinks {
		if u.PublicEndpoint == site.PublicEndpoint {
			primaryUplinks = append(primaryUplinks, u)
		}
	}

	return &peerContext{
		Profile:        p,
		Site:           site,
		View:           view,
		Template:       template,
		HubWire:        resolveIdentity(p.Hub.EffectiveIKEIdentity()),
		PeerWire:       resolveIdentity(view.Link.RemoteID),
		LocalCIDRs:     localCIDRs,
		RemoteCIDRs:    remoteCIDRs,
		LocalTS:        localTS,
		RemoteTS:       remoteTS,
		RemoteSiteIDs:  slices.Sorted(maps.Keys(remoteSet)),
		Backup:         backup,
		PrimaryUplinks: primaryUplinks,
		ProfileSHA256:  profileDigest(p),
	}, nil
}

// PeerParameters generates the site-perspective handoff JSON payload.
func PeerParameters(p *profile.Profile, siteID, template string) (map[string]any, error) {
	ctx, err := buildPeerContext(p, siteID, template)
	if err != nil {
		return nil, err
	}
	if ctx.SkipResponse != nil {
		return ctx.SkipResponse, nil
	}
	cm := ctx.View.toMap(p)
	l := ctx.View.Link
	return map[string]any{
		"status":         "PASS",
		"format_version": "2.0",
		"template":       ctx.Template,
		"delivery": map[string]any{
			"classification": "NOT_APPLYABLE_CONFIG",
			"profile_sha256": ctx.ProfileSHA256,
			"revision_utc":   nil,
			"signoff": map[string]any{
				"site_admin":        nil,
				"remote_site_admin": nil,
				"hub_owner":         nil,
				"backup_owner":      nil,
			},
		},
		"event":    p.Event,
		"site":     ctx.Site,
		"firewall": ctx.Site.Firewall,
		"uplinks":  ctx.Site.Uplinks,
		"local": map[string]any{
			"id":              l.SiteID,
			"public_endpoint": l.Peer,
			"ike_identity":    l.RemoteID,
			"id_on_wire":      ctx.PeerWire,
		},
		"remote": map[string]any{
			"id":              p.Hub.ID,
			"public_endpoint": p.Hub.PublicEndpoint,
			"ike_identity":    p.Hub.EffectiveIKEIdentity(),
			"id_on_wire":      ctx.HubWire,
		},
		"outer": map[string]any{
			"site_wan_peer_host_route":           p.Hub.PublicEndpoint + "/32",
			"site_primary_uplinks":               ctx.PrimaryUplinks,
			"hub_egress":                         ctx.View.SiteLink.OuterPath,
			"hub_bind_source":                    l.Source,
			"hub_wan_peer_host_route":            ctx.Site.PublicEndpoint + "/32",
			"hub_xfrm_if_id":                     l.IfID,
			"ike_udp_ports":                      []int{500, 4500},
			"allow_native_esp_only_if_required": true,
			"status":                             "SKIP",
		},
		"ike":               cm["ike"],
		"child":             cm["child"],
		"selector_mode":     l.SelectorMode,
		"tunnel_local_cidr": l.TunnelLocalCIDR,
		"local_ts":          ctx.LocalTS,
		"remote_ts":         ctx.RemoteTS,
		"allowed_traffic": map[string]any{
			"remote_site_id":  strings.Join(ctx.RemoteSiteIDs, ", "),
			"remote_site_ids": ctx.RemoteSiteIDs,
			"local_cidrs":     ctx.LocalCIDRs,
			"remote_cidrs":    ctx.RemoteCIDRs,
			"direction":       "bidirectional",
		},
		"routing": map[string]any{
			"destination_cidrs":      ctx.RemoteCIDRs,
			"primary_route_priority": cm["primary_route_priority"],
			"source_nat":             false,
			"zone_policy": []map[string]any{
				{"from_zone": "LAN", "to_zone": "VPN", "source": ctx.LocalCIDRs, "destination": ctx.RemoteCIDRs},
				{"from_zone": "VPN", "to_zone": "LAN", "source": ctx.RemoteCIDRs, "destination": ctx.LocalCIDRs},
			},
			"nat_exemption": "Exempt both directions before public SNAT; verify original sources.",
		},
		"backup": ctx.Backup,
		"acceptance": map[string]any{
			"status":    "SKIP",
			"ike_child": "SKIP",
			"data_path": "SKIP",
		},
	}, nil
}

// RenderPeerMarkdown renders the human-readable Hillstone/generic Markdown handoff sheet.
func RenderPeerMarkdown(data map[string]any) string {
	if data["status"] == "SKIP" {
		var b strings.Builder
		b.WriteString("# 外部备网关交接暂停\n\n**NOT_APPLYABLE_CONFIG**\n\n**SKIP/INCOMPLETE**。补齐双站资料后再导出对接参数单。\n")
		return b.String()
	}
	template, _ := data["template"].(string)
	title := "厂商中立"
	if template == "hillstone" {
		title = "山石 Hillstone / StoneOS"
	}
	mode, _ := data["selector_mode"].(string)
	site := data["site"].(*profile.Site)
	local := data["local"].(map[string]any)
	remote := data["remote"].(map[string]any)
	ike := data["ike"].(map[string]any)
	child := data["child"].(map[string]any)
	delivery := data["delivery"].(map[string]any)
	localTS := data["local_ts"].([]string)
	remoteTS := data["remote_ts"].([]string)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s IPsec 对接参数单\n\n", title)
	b.WriteString("PASS 表示离线参数单已生成。现场验收为 SKIP。\n\n")
	if template == "hillstone" {
		switch mode {
		case "route_based":
			b.WriteString("当前为 **山石路由型模式（route_based）**：Phase 2 代理 ID 使用 `0.0.0.0/0 <-> 0.0.0.0/0` 并绑定 `tunnel` 接口，通过精确静态路由 + 安全策略（LAN <-> VPN）+ NAT 豁免严格限制仅授权网段互通。\n\n")
		case "per_pair":
			b.WriteString("当前为 **多 CHILD 策略模式（per_pair）**：Hub 侧已按每对 `(local_cidr, remote_cidr)` 拆分为独立 CHILD SA，请在山石侧逐对配置镜像 Proxy ID。\n\n")
		default:
			b.WriteString("当前为 **精确选择器模式（exact）**：需核实设备能否在单个 CHILD SA 内协商列出的全部 CIDR；若不支持单 CHILD 多网段，请切换为 `route_based` 或 `per_pair`。\n\n")
		}
	}
	fmt.Fprintf(&b, "## 对接对象\n\n| 参数 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 本端站点 ID | `%s` |\n", html.EscapeString(site.ID))
	fmt.Fprintf(&b, "| 本端站点名称 | `%s` |\n", html.EscapeString(site.DisplayName))
	fmt.Fprintf(&b, "| 用途 | `%s` |\n", delivery["classification"])
	fmt.Fprintf(&b, "| Profile SHA-256 | `%s` |\n\n", delivery["profile_sha256"])

	fmt.Fprintf(&b, "## IKE 网关与提议（阶段 1）\n\n| 参数 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 本端公网地址 | `%s` |\n", local["public_endpoint"])
	fmt.Fprintf(&b, "| 远端 Hub 公网地址 | `%s` |\n", remote["public_endpoint"])
	fmt.Fprintf(&b, "| 本端 IKE ID | `%s` |\n", local["ike_identity"])
	fmt.Fprintf(&b, "| 远端 IKE ID | `%s` |\n", remote["ike_identity"])
	ver := 2
	if v, ok := ike["version"].(int); ok && v == 1 {
		ver = 1
	}
	fmt.Fprintf(&b, "| 版本 / 认证 | `IKEv%d / PSK` |\n", ver)
	fmt.Fprintf(&b, "| PSK | `%s` |\n", ike["psk"])
	fmt.Fprintf(&b, "| 提议 | `%s` |\n", ike["proposal"])
	fmt.Fprintf(&b, "| 生存期 / DPD | `%vs / %vs` |\n\n", ike["lifetime_seconds"], ike["dpd_delay_seconds"])

	fmt.Fprintf(&b, "## IPsec 隧道与提议（阶段 2）\n\n| 参数 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 提议 | `%s` |\n", child["proposal"])
	fmt.Fprintf(&b, "| 生存期 | `%vs` |\n", child["lifetime_seconds"])
	fmt.Fprintf(&b, "| 本端 Traffic Selectors | `%s` |\n", strings.Join(localTS, ", "))
	fmt.Fprintf(&b, "| 远端 Traffic Selectors | `%s` |\n", strings.Join(remoteTS, ", "))
	fmt.Fprintf(&b, "| 建议 MTU / TCP MSS | `MTU 1400 / TCP MSS 1360` |\n")
	if hubTun, _ := data["tunnel_local_cidr"].(string); hubTun != "" {
		fmt.Fprintf(&b, "| Hub 侧隧道接口 IP | `%s` |\n", hubTun)
		if peerTun := suggestPeerTunnelCIDR(hubTun); peerTun != "" {
			fmt.Fprintf(&b, "| 本端建议 tunnel 接口 IP | `%s`（配置后可供 Hub 内网探活） |\n", peerTun)
		}
	}
	b.WriteString("\n")
	return b.String()
}

var (
	encryNameMap = map[string]string{
		"aes256": "AES-CBC-256", "aes192": "AES-CBC-192", "aes128": "AES-CBC-128",
		"aes256gcm16": "AES-GCM-256", "aes192gcm16": "AES-GCM-192", "aes128gcm16": "AES-GCM-128",
	}
	hashNameMap = map[string]string{
		"": "AEAD", "sha256": "SHA256", "prfsha256": "SHA256",
		"sha384": "SHA384", "prfsha384": "SHA384", "sha512": "SHA512", "prfsha512": "SHA512",
	}
	dhGroupMap = map[string]string{
		"modp2048": "GROUP14", "modp3072": "GROUP15", "modp4096": "GROUP16", "modp6144": "GROUP17",
		"modp8192": "GROUP18", "ecp256": "GROUP19", "ecp384": "GROUP20", "ecp521": "GROUP21",
	}
	idTypeMap = map[string]string{
		"ID_IPV4_ADDR": "ADDRESS", "ID_FQDN": "FQDN", "ID_RFC822_ADDR": "USER_FQDN",
	}
)

func lookupCode(m map[string]string, key string) string {
	if v, ok := m[key]; ok {
		return v
	}
	return strings.ToUpper(key)
}

func tencentIdentityType(w wireIdentity) string {
	if v, ok := idTypeMap[w.Type]; ok {
		return v
	}
	return w.Type
}

func buildSPD(local, remote []string) []StandardSPDEntry {
	spd := make([]StandardSPDEntry, 0, len(local))
	for _, lc := range local {
		spd = append(spd, StandardSPDEntry{LocalCidrBlock: lc, RemoteCidrBlock: slices.Clone(remote)})
	}
	return spd
}

func resolvedPSK(plaintext string) (string, bool) {
	if plaintext != "" {
		return plaintext, false
	}
	return PSKPlaceholder, true
}

type StandardIKESpec struct {
	PropoAuthenAlgorithm string `json:"PropoAuthenAlgorithm"`
	PropoEncryAlgorithm  string `json:"PropoEncryAlgorithm"`
	IKEVersion           string `json:"IKEVersion"`
	ExchangeMode         string `json:"ExchangeMode,omitempty"`
	IKESaLifetimeSeconds int    `json:"IKESaLifetimeSeconds"`
	DhGroupName          string `json:"DhGroupName"`
	LocalIdentity        string `json:"LocalIdentity"`
	LocalFqdnName        string `json:"LocalFqdnName,omitempty"`
	RemoteIdentity       string `json:"RemoteIdentity"`
	RemoteFqdnName       string `json:"RemoteFqdnName,omitempty"`
	LocalAddress         string `json:"LocalAddress"`
	RemoteAddress        string `json:"RemoteAddress"`
}

type StandardIPSECSpec struct {
	PfsDhGroup             string `json:"PfsDhGroup"`
	EncryptAlgorithm       string `json:"EncryptAlgorithm"`
	IntegrityAlgorithm     string `json:"IntegrityAlgorithm"`
	IPSECSaLifetimeSeconds int    `json:"IPSECSaLifetimeSeconds"`
	IPSECSaLifetimeTraffic int    `json:"IPSECSaLifetimeTraffic,omitempty"`
}

type StandardSPDEntry struct {
	LocalCidrBlock  string   `json:"LocalCidrBlock"`
	RemoteCidrBlock []string `json:"RemoteCidrBlock"`
}

type StandardPeerConfig struct {
	IKEOptionsSpecification   StandardIKESpec    `json:"IKEOptionsSpecification"`
	IPSECOptionsSpecification StandardIPSECSpec  `json:"IPSECOptionsSpecification"`
	SecurityPolicyDatabaseSet []StandardSPDEntry `json:"SecurityPolicyDatabaseSet"`
	PreShareKey               string             `json:"PreShareKey"`
}

// RenderStandardJSON generates a clean, compact 4-block standard IPsec JSON handoff
// with deterministic field ordering (gateway perspective: LocalAddress = Hub, RemoteAddress = Peer).
func RenderStandardJSON(p *profile.Profile, siteID string, plaintextPSK string) (*StandardPeerConfig, error) {
	ctx, err := buildPeerContext(p, siteID, "auto")
	if err != nil {
		return nil, err
	}
	if ctx.SkipResponse != nil {
		return nil, &profile.ProfileError{Detail: "Handoff withheld until backup parameters are complete."}
	}
	l := ctx.View.Link
	ikeAlg, espAlg := ctx.View.IKEAlg, ctx.View.ESPAlg
	pskOut, _ := resolvedPSK(plaintextPSK)

	localIDType := tencentIdentityType(ctx.HubWire)
	remoteIDType := tencentIdentityType(ctx.PeerWire)
	var localFQDN, remoteFQDN string
	if localIDType != "ADDRESS" {
		localFQDN = ctx.HubWire.Value
	}
	if remoteIDType != "ADDRESS" {
		remoteFQDN = ctx.PeerWire.Value
	}

	ikeVerStr, exchangeMode := "IKEV2", ""
	if l.EffectiveIKEVersion() == 1 {
		ikeVerStr, exchangeMode = "IKEV1", "MAIN"
	}

	return &StandardPeerConfig{
		IKEOptionsSpecification: StandardIKESpec{
			PropoAuthenAlgorithm: lookupCode(hashNameMap, ikeAlg.Integrity),
			PropoEncryAlgorithm:  lookupCode(encryNameMap, ikeAlg.Encryption),
			IKEVersion:           ikeVerStr,
			ExchangeMode:         exchangeMode,
			IKESaLifetimeSeconds: l.IKELifetime,
			DhGroupName:          lookupCode(dhGroupMap, ikeAlg.Group),
			LocalIdentity:        localIDType,
			LocalFqdnName:        localFQDN,
			RemoteIdentity:       remoteIDType,
			RemoteFqdnName:       remoteFQDN,
			LocalAddress:         p.Hub.PublicEndpoint,
			RemoteAddress:        l.Peer,
		},
		IPSECOptionsSpecification: StandardIPSECSpec{
			PfsDhGroup:             lookupCode(dhGroupMap, espAlg.Group),
			EncryptAlgorithm:       lookupCode(encryNameMap, espAlg.Encryption),
			IntegrityAlgorithm:     lookupCode(hashNameMap, espAlg.Integrity),
			IPSECSaLifetimeSeconds: l.ChildLifetime,
			IPSECSaLifetimeTraffic: l.ChildLifetimeKB,
		},
		SecurityPolicyDatabaseSet: buildSPD(ctx.RemoteTS, ctx.LocalTS),
		PreShareKey:               pskOut,
	}, nil
}

// RenderTencentJSON generates a concise Tencent-Cloud-VPN-Gateway-style JSON handoff
// for external firewall engineers. Pass plaintextPSK="" for the safe redacted default.
func RenderTencentJSON(p *profile.Profile, siteID string, plaintextPSK string) (map[string]any, error) {
	ctx, err := buildPeerContext(p, siteID, "auto")
	if err != nil {
		return nil, err
	}
	if ctx.SkipResponse != nil {
		return ctx.SkipResponse, nil
	}
	l := ctx.View.Link
	ikeAlg, espAlg := ctx.View.IKEAlg, ctx.View.ESPAlg
	pskOut, pskRedacted := resolvedPSK(plaintextPSK)

	spd := make([]map[string]any, 0, len(ctx.LocalTS))
	for _, e := range buildSPD(ctx.LocalTS, ctx.RemoteTS) {
		spd = append(spd, map[string]any{
			"LocalCidrBlock":  e.LocalCidrBlock,
			"RemoteCidrBlock": e.RemoteCidrBlock,
		})
	}
	ikeVerStr := "IKEV2"
	if l.EffectiveIKEVersion() == 1 {
		ikeVerStr = "IKEV1"
	}
	prfAlg := ""
	if ikeAlg.PRF != "" {
		prfAlg = "PRF-HMAC-" + lookupCode(hashNameMap, ikeAlg.PRF)
	}
	var prio any
	if ctx.View.SiteLink.RoutePriority != nil {
		prio = *ctx.View.SiteLink.RoutePriority
	}

	return map[string]any{
		"Meta": map[string]any{
			"Classification": "PEER_HANDOFF_PARAMETERS",
			"EventId":        p.Event.ID,
			"EventName":      p.Event.Name,
			"LocalSiteId":    siteID,
			"RemoteHubId":    p.Hub.ID,
			"SelectorMode":   l.SelectorMode,
			"ProfileSha256":  ctx.ProfileSHA256,
			"PskRedacted":    pskRedacted,
		},
		"IKEOptionsSpecification": map[string]any{
			"IKEVersion":           ikeVerStr,
			"PropoEncryAlgorithm":  lookupCode(encryNameMap, ikeAlg.Encryption),
			"PropoAuthenAlgorithm": lookupCode(hashNameMap, ikeAlg.Integrity),
			"PrfAlgorithm":         prfAlg,
			"DhGroupName":          lookupCode(dhGroupMap, ikeAlg.Group),
			"IKESaLifetimeSeconds": l.IKELifetime,
			"DpdDelaySeconds":      l.DPDDelay,
			"LocalIdentityType":    tencentIdentityType(ctx.PeerWire),
			"LocalIdentity":        ctx.PeerWire.Value,
			"RemoteIdentityType":   tencentIdentityType(ctx.HubWire),
			"RemoteIdentity":       ctx.HubWire.Value,
			"LocalAddress":         l.Peer,
			"RemoteAddress":        p.Hub.PublicEndpoint,
		},
		"IPSECOptionsSpecification": map[string]any{
			"Mode":                   "TUNNEL",
			"Protocol":               "ESP",
			"EncryptAlgorithm":       lookupCode(encryNameMap, espAlg.Encryption),
			"IntegrityAlgorithm":     lookupCode(hashNameMap, espAlg.Integrity),
			"PfsDhGroup":             lookupCode(dhGroupMap, espAlg.Group),
			"IPSECSaLifetimeSeconds": l.ChildLifetime,
			"IPSECSaLifetimeTraffic": l.ChildLifetimeKB,
		},
		"SecurityPolicyDatabaseSet": spd,
		"AuthorizedTrafficAndRouting": map[string]any{
			"LocalLanCidrs":        ctx.LocalCIDRs,
			"RemoteLanCidrs":       ctx.RemoteCIDRs,
			"RoutePriority":        prio,
			"NatExemptionRequired": true,
			"SourceNat":            false,
		},
		"PreShareKey": pskOut,
	}, nil
}

// RenderVendorDraft produces an annotated NOT_APPLYABLE_CONFIG reference CLI snippet
// for partner engineers (supported vendors: "hillstone", "strongswan").
func RenderVendorDraft(p *profile.Profile, siteID, vendor, plaintextPSK string) (string, error) {
	ctx, err := buildPeerContext(p, siteID, "auto")
	if err != nil {
		return "", err
	}
	if ctx.SkipResponse != nil {
		return "# NOT_APPLYABLE_CONFIG: SKIP/INCOMPLETE backup parameters\n", nil
	}
	l := ctx.View.Link
	ver := l.EffectiveIKEVersion()
	ikeAlg, espAlg := ctx.View.IKEAlg, ctx.View.ESPAlg
	ikeEnc := lookupCode(encryNameMap, ikeAlg.Encryption)
	ikeHash := lookupCode(hashNameMap, ikeAlg.Integrity)
	ikeDH := lookupCode(dhGroupMap, ikeAlg.Group)
	espEnc := lookupCode(encryNameMap, espAlg.Encryption)
	espHash := lookupCode(hashNameMap, espAlg.Integrity)
	espDH := lookupCode(dhGroupMap, espAlg.Group)
	psk, _ := resolvedPSK(plaintextPSK)

	switch strings.ToLower(vendor) {
	case "hillstone", "stoneos":
		var b strings.Builder
		b.WriteString("! =====================================================================\n")
		b.WriteString("! NOT_APPLYABLE_CONFIG — Hillstone StoneOS Reference Draft\n")
		fmt.Fprintf(&b, "! Event: %s | Site: %s | Mode: %s\n", p.Event.ID, siteID, l.SelectorMode)
		b.WriteString("! Replace <WAN_IF>, <TUNNEL_IF>, <VR>, <LAN_ZONE>, <VPN_ZONE> on site.\n")
		b.WriteString("! =====================================================================\n\n")
		fmt.Fprintf(&b, "isakmp proposal prop-ike-%s\n", siteID)
		fmt.Fprintf(&b, "  encryption %s\n  hash %s\n  group %s\n  lifetime %d\nexit\n\n",
			strings.ToLower(strings.ReplaceAll(ikeEnc, "AES-CBC-", "aes-")),
			strings.ToLower(ikeHash),
			strings.TrimPrefix(strings.ToLower(ikeDH), "group"),
			l.IKELifetime)
		fmt.Fprintf(&b, "isakmp peer peer-%s\n  version %d\n  interface <WAN_IF>\n  peer %s\n", p.Hub.ID, ver, p.Hub.PublicEndpoint)
		fmt.Fprintf(&b, "  local-id %s %s\n  peer-id %s %s\n  pre-share %s\n",
			strings.ToLower(tencentIdentityType(ctx.PeerWire)), ctx.PeerWire.Value,
			strings.ToLower(tencentIdentityType(ctx.HubWire)), ctx.HubWire.Value, psk)
		fmt.Fprintf(&b, "  isakmp-proposal prop-ike-%s\n  dpd interval %d retry 3\nexit\n\n", siteID, l.DPDDelay)
		fmt.Fprintf(&b, "tunnel ipsec tun-%s auto\n  isakmp-peer peer-%s\n  ipsec-proposal esp-%s-%s-pfs-%s\nexit\n\n",
			p.Hub.ID, p.Hub.ID, strings.ToLower(espEnc), strings.ToLower(espHash), strings.ToLower(espDH))
		b.WriteString("! Static routes via <TUNNEL_IF> (route-based recommended):\n")
		var prio any
		if ctx.View.SiteLink.RoutePriority != nil {
			prio = *ctx.View.SiteLink.RoutePriority
		}
		for _, r := range ctx.RemoteCIDRs {
			fmt.Fprintf(&b, "ip route %s interface <TUNNEL_IF> distance %v\n", r, prio)
		}
		fmt.Fprintf(&b, "\n! Ensure NO-NAT & bidirectional security policy for LAN [%s] <-> Remote [%s]\n",
			strings.Join(ctx.LocalCIDRs, ", "), strings.Join(ctx.RemoteCIDRs, ", "))
		return b.String(), nil

	case "strongswan", "swanctl":
		var b strings.Builder
		b.WriteString("# NOT_APPLYABLE_CONFIG — strongSwan swanctl.conf Reference Draft\n")
		fmt.Fprintf(&b, "connections {\n  to-%s {\n    version = %d\n    local_addrs = %s\n    remote_addrs = %s\n    dpd_delay = %ds\n",
			p.Hub.ID, ver, l.Peer, p.Hub.PublicEndpoint, l.DPDDelay)
		if ver == 1 {
			fmt.Fprintf(&b, "    aggressive = no\n    reauth_time = %ds\n    encap = no\n", l.IKELifetime)
		} else {
			fmt.Fprintf(&b, "    rekey_time = %ds\n    encap = yes\n", l.IKELifetime)
		}
		fmt.Fprintf(&b, "    local { auth = psk; id = %s }\n    remote { auth = psk; id = %s }\n", ctx.PeerWire.Value, ctx.HubWire.Value)
		fmt.Fprintf(&b, "    children {\n      net {\n        local_ts = %s\n        remote_ts = %s\n        life_time = %ds\n        start_action = start\n      }\n    }\n  }\n}\n",
			strings.Join(ctx.LocalCIDRs, ", "), strings.Join(ctx.RemoteCIDRs, ", "), l.ChildLifetime)
		fmt.Fprintf(&b, "secrets {\n  ike-hub {\n    id-1 = %s\n    id-2 = %s\n    secret = %q\n  }\n}\n",
			ctx.PeerWire.Value, ctx.HubWire.Value, psk)
		return b.String(), nil

	default:
		return "", fmt.Errorf("unsupported vendor draft %q (use hillstone or strongswan)", vendor)
	}
}
