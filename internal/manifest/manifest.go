package manifest

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/profile"
)

const (
	Table           = "ipsecvpn"
	RouteProtocol   = "242"
	XFRMMetric      = 40
	BlackholeMetric = 32760
	HubStartAction  = "none"
	HubDPDAction    = "clear"
	DefaultIKEProp  = "aes256-sha256-prfsha256-modp2048"
	DefaultESPProp  = "aes256-sha256-modp2048"
)

// Digest computes lowercase hex SHA-256 of raw bytes.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// CanonicalJSON serializes any JSON-compatible value deterministically with all object keys
// recursively sorted lexicographically, including nested Go structs.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	return json.Marshal(generic)
}

func ChildRekeySeconds(lifetime int) int {
	v := lifetime * 9 / 10
	if v < 1 {
		return 1
	}
	return v
}

type ChildSpec struct {
	Name     string
	LocalTS  []string
	RemoteTS []string
}

type Link struct {
	SiteID         string   `json:"site_id"`
	IfID           uint32   `json:"if_id"`
	WAN            string   `json:"wan"`
	Source         string   `json:"source"`
	Gateway        *string  `json:"gateway"`
	Peer           string   `json:"peer"`
	LocalID        string   `json:"local_id"`
	RemoteID       string   `json:"remote_id"`
	LocalTS         []string `json:"local_ts"`
	RemoteTS        []string `json:"remote_ts"`
	IKEVersion      int      `json:"ike_version,omitempty"`
	IKEProposal     string   `json:"ike_proposal"`
	ESPProposal    string   `json:"esp_proposal"`
	IKELifetime     int      `json:"ike_lifetime"`
	ChildLifetime   int      `json:"child_lifetime"`
	ChildLifetimeKB int      `json:"child_lifetime_kb,omitempty"`
	DPDDelay        int      `json:"dpd_delay"`
	RoutePriority  int      `json:"route_priority"`
	SelectorMode   string   `json:"selector_mode"`
	StartAction    string   `json:"start_action"`
	DPDAction      string   `json:"dpd_action"`
	CloseAction    string   `json:"close_action"`
	RouteTable     *int     `json:"route_table"`
	PolicyPriority  int      `json:"policy_priority"`
	LinkID          string   `json:"link_id"`
	ISPLabel        string   `json:"isp_label"`
	TunnelLocalCIDR string   `json:"tunnel_local_cidr,omitempty"`
}

func (l Link) EffectiveIKEVersion() int {
	if l.IKEVersion == 1 {
		return 1
	}
	return 2
}

func (l Link) SwanctlIKEProposal() string {
	if l.EffectiveIKEVersion() != 1 {
		return l.IKEProposal
	}
	parts := strings.Split(l.IKEProposal, "-")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.HasPrefix(p, "prf") {
			continue
		}
		out = append(out, p)
	}
	return strings.Join(out, "-")
}

func (l Link) tunnelPrefix() (netip.Prefix, bool) {
	if l.TunnelLocalCIDR == "" {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(l.TunnelLocalCIDR)
	return p, err == nil && p.Addr().Is4()
}

func (l Link) TunnelLocalIP() string {
	if p, ok := l.tunnelPrefix(); ok {
		return p.Addr().String()
	}
	return ""
}

func (l Link) TunnelSubnet() string {
	if p, ok := l.tunnelPrefix(); ok {
		return p.Masked().String()
	}
	return ""
}

func (l Link) KeyID() string {
	if l.LinkID != "" {
		return l.LinkID
	}
	return l.SiteID
}

func (l Link) Name() string {
	return fmt.Sprintf("ivp%08x", l.IfID)
}

func (l Link) Child() string {
	return l.Name() + "-child"
}

func (l Link) ChildSpecs() []ChildSpec {
	switch l.SelectorMode {
	case "route_based":
		return []ChildSpec{{
			Name:     l.Child(),
			LocalTS:  []string{"0.0.0.0/0"},
			RemoteTS: []string{"0.0.0.0/0"},
		}}
	case "per_pair":
		specs := make([]ChildSpec, 0, len(l.LocalTS)*len(l.RemoteTS))
		idx := 0
		for _, lc := range l.LocalTS {
			for _, rc := range l.RemoteTS {
				specs = append(specs, ChildSpec{
					Name:     fmt.Sprintf("%s-%d", l.Child(), idx),
					LocalTS:  []string{lc},
					RemoteTS: []string{rc},
				})
				idx++
			}
		}
		return specs
	default:
		return []ChildSpec{{
			Name:     l.Child(),
			LocalTS:  slices.Clone(l.LocalTS),
			RemoteTS: slices.Clone(l.RemoteTS),
		}}
	}
}

func ptrEqual[T comparable](a, b *T) bool {
	return a == b || (a != nil && b != nil && *a == *b)
}

func (l Link) Equal(other Link) bool {
	return l.SiteID == other.SiteID && l.IfID == other.IfID && l.WAN == other.WAN &&
		l.Source == other.Source && l.Peer == other.Peer &&
		l.LocalID == other.LocalID && l.RemoteID == other.RemoteID &&
		l.IKEVersion == other.IKEVersion && l.IKEProposal == other.IKEProposal && l.ESPProposal == other.ESPProposal &&
		l.IKELifetime == other.IKELifetime && l.ChildLifetime == other.ChildLifetime &&
		l.ChildLifetimeKB == other.ChildLifetimeKB && l.DPDDelay == other.DPDDelay &&
		l.RoutePriority == other.RoutePriority && l.SelectorMode == other.SelectorMode &&
		l.StartAction == other.StartAction && l.DPDAction == other.DPDAction && l.CloseAction == other.CloseAction &&
		l.PolicyPriority == other.PolicyPriority && l.LinkID == other.LinkID &&
		l.ISPLabel == other.ISPLabel && l.TunnelLocalCIDR == other.TunnelLocalCIDR &&
		ptrEqual(l.Gateway, other.Gateway) && ptrEqual(l.RouteTable, other.RouteTable) &&
		slices.Equal(l.LocalTS, other.LocalTS) && slices.Equal(l.RemoteTS, other.RemoteTS)
}

type ForwardRule struct {
	SourceSiteID     string
	TargetSiteID     string
	SourceCIDRs      []string
	DestinationCIDRs []string
}

type ResolvedForwardRule struct {
	Source           Link
	Target           Link
	SourceCIDRs      []string
	DestinationCIDRs []string
}

type DeploymentManifest struct {
	EventID      string
	Links        []Link
	ForwardRules []ForwardRule
}

func (m *DeploymentManifest) ResolvedForwardRules() []ResolvedForwardRule {
	if m == nil || len(m.ForwardRules) == 0 {
		return nil
	}
	bySite := make(map[string][]Link)
	for _, l := range m.Links {
		bySite[l.SiteID] = append(bySite[l.SiteID], l)
	}
	seen := make(map[string]struct{}, len(m.ForwardRules))
	var resolved []ResolvedForwardRule
	for _, r := range m.ForwardRules {
		key := r.SourceSiteID + "|" + r.TargetSiteID + "|" + strings.Join(r.SourceCIDRs, ",") + "|" + strings.Join(r.DestinationCIDRs, ",")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		for _, sLink := range bySite[r.SourceSiteID] {
			for _, dLink := range bySite[r.TargetSiteID] {
				resolved = append(resolved, ResolvedForwardRule{
					Source:           sLink,
					Target:           dLink,
					SourceCIDRs:      slices.Clone(r.SourceCIDRs),
					DestinationCIDRs: slices.Clone(r.DestinationCIDRs),
				})
			}
		}
	}
	return resolved
}

func (m *DeploymentManifest) Networks() []string {
	if m == nil {
		return nil
	}
	set := make(map[string]struct{})
	for _, l := range m.Links {
		for _, cidr := range l.RemoteTS {
			set[cidr] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

func (m *DeploymentManifest) Resources() map[string]any {
	links := make([]map[string]any, 0, len(m.Links))
	routes := make([]map[string]any, 0)
	outerRoutes := make([]map[string]any, 0, len(m.Links))

	type symRow struct {
		table    int
		wan      string
		source   string
		gateway  *string
		priority int
	}
	symByTable := make(map[int]symRow)

	for _, l := range m.Links {
		row := map[string]any{
			"site_id":         l.SiteID,
			"if_id":           l.IfID,
			"wan":             l.WAN,
			"source":          l.Source,
			"gateway":         l.Gateway,
			"peer":            l.Peer,
			"local_id":        l.LocalID,
			"remote_id":       l.RemoteID,
			"local_ts":          l.LocalTS,
			"remote_ts":         l.RemoteTS,
			"ike_version":       l.EffectiveIKEVersion(),
			"ike_proposal":      l.IKEProposal,
			"esp_proposal":    l.ESPProposal,
			"ike_lifetime":      l.IKELifetime,
			"child_lifetime":    l.ChildLifetime,
			"child_lifetime_kb": l.ChildLifetimeKB,
			"dpd_delay":         l.DPDDelay,
			"route_priority":  l.RoutePriority,
			"selector_mode":   l.SelectorMode,
			"start_action":    l.StartAction,
			"dpd_action":      l.DPDAction,
			"close_action":    l.CloseAction,
			"route_table":     l.RouteTable,
			"policy_priority": l.PolicyPriority,
			"link_id":         l.LinkID,
			"isp_label":       l.ISPLabel,
			"xfrm_interface":  l.Name(),
			"child":           l.Child(),
		}
		if l.TunnelLocalCIDR != "" {
			row["tunnel_local_cidr"] = l.TunnelLocalCIDR
		}
		links = append(links, row)
		for _, cidr := range l.RemoteTS {
			routes = append(routes, map[string]any{
				"destination": cidr,
				"interface":   l.Name(),
				"table":       "main",
				"metric":      l.RoutePriority,
				"fallback": map[string]any{
					"type":   "blackhole",
					"metric": BlackholeMetric,
				},
			})
		}
		outerRoutes = append(outerRoutes, map[string]any{
			"destination": l.Peer + "/32",
			"interface":   l.WAN,
			"gateway":     l.Gateway,
			"source_ip":   l.Source,
			"route_table": l.RouteTable,
		})
		if l.RouteTable != nil {
			symByTable[*l.RouteTable] = symRow{
				table:    *l.RouteTable,
				wan:      l.WAN,
				source:   l.Source,
				gateway:  l.Gateway,
				priority: l.PolicyPriority,
			}
		}
	}

	symRules := make([]map[string]any, 0, len(symByTable))
	for _, t := range slices.Sorted(maps.Keys(symByTable)) {
		s := symByTable[t]
		symRules = append(symRules, map[string]any{
			"from_source": s.source + "/32",
			"table":       s.table,
			"priority":    s.priority,
			"interface":   s.wan,
			"gateway":     s.gateway,
		})
	}

	resolvedACL := m.ResolvedForwardRules()
	forwardACL := make([]map[string]any, 0, len(resolvedACL))
	for _, r := range resolvedACL {
		forwardACL = append(forwardACL, map[string]any{
			"iif":               r.Source.Name(),
			"oif":               r.Target.Name(),
			"source_cidrs":      r.SourceCIDRs,
			"destination_cidrs": r.DestinationCIDRs,
		})
	}

	return map[string]any{
		"event_id":               m.EventID,
		"links":                  links,
		"routes":                 routes,
		"outer_routes":           outerRoutes,
		"symmetric_return_rules": symRules,
		"forward_acl":            forwardACL,
		"source_nat":             false,
	}
}

func derefOr[T any](p *T, def T) T {
	if p != nil {
		return *p
	}
	return def
}

func strOr(s, def string) string {
	if s != "" {
		return s
	}
	return def
}

// BuildManifest derives a deterministic secret-free DeploymentManifest from a validated Profile.
func BuildManifest(p *profile.Profile) *DeploymentManifest {
	if p == nil {
		return nil
	}
	sites := make(map[string]profile.Site, len(p.Sites))
	for _, s := range p.Sites {
		sites[s.ID] = s
	}
	authLANs := profile.AuthorizedLANs(p)
	authRemoteLANs := profile.AuthorizedRemoteLANsBySite(p)
	hubID := p.Hub.EffectiveIKEIdentity()

	sharedIKEVer := 2
	sharedIKE := DefaultIKEProp
	sharedESP := DefaultESPProp
	sharedIKELife := 28800
	sharedChildLife := 3600
	sharedChildKB := 4096000
	sharedDPDDelay := 30
	sharedStart := HubStartAction
	sharedDPD := HubDPDAction
	sharedClose := "none"
	if s := p.Security; s != nil {
		sharedIKEVer = derefOr(s.IKEVersion, sharedIKEVer)
		sharedIKE = strOr(s.IKEProposal, sharedIKE)
		sharedESP = strOr(s.ESPProposal, sharedESP)
		sharedIKELife = derefOr(s.IKELifetimeSeconds, sharedIKELife)
		sharedChildLife = derefOr(s.ChildLifetimeSeconds, sharedChildLife)
		sharedChildKB = derefOr(s.ChildLifetimeKB, sharedChildKB)
		sharedDPDDelay = derefOr(s.DPDDelaySeconds, sharedDPDDelay)
		sharedStart = strOr(s.StartAction, sharedStart)
		sharedDPD = strOr(s.DPDAction, sharedDPD)
		sharedClose = strOr(s.CloseAction, sharedClose)
	}

	links := make([]Link, 0, len(p.SiteLinks))
	for _, sl := range p.SiteLinks {
		site := sites[sl.SiteID]
		peerAddr := site.PublicEndpoint
		peerIKEID := site.IKEIdentity
		if sl.UplinkID != "" {
			for _, u := range site.Uplinks {
				if u.ID == sl.UplinkID {
					peerAddr = u.PublicEndpoint
					peerIKEID = strOr(u.IKEIdentity, u.PublicEndpoint)
					break
				}
			}
		}

		hubSource := strOr(sl.OuterPath.SourceIP, p.Hub.PublicEndpoint)
		var gw *string
		if sl.OuterPath.Gateway != "" {
			v := sl.OuterPath.Gateway
			gw = &v
		}

		localTS := slices.Clone(authRemoteLANs[site.ID])
		if len(localTS) == 0 {
			if sub := (Link{TunnelLocalCIDR: sl.TunnelLocalCIDR}).TunnelSubnet(); sub != "" {
				localTS = []string{sub}
			} else {
				localTS = []string{hubSource + "/32"}
			}
		}

		links = append(links, Link{
			SiteID:          site.ID,
			IfID:            sl.IfID,
			WAN:             sl.OuterPath.Interface,
			Source:          hubSource,
			Gateway:         gw,
			Peer:            peerAddr,
			LocalID:         hubID,
			RemoteID:        peerIKEID,
			LocalTS:         localTS,
			RemoteTS:        slices.Clone(authLANs[site.ID]),
			IKEVersion:      derefOr(sl.IKEVersion, sharedIKEVer),
			IKEProposal:     strOr(sl.IKEProposal, sharedIKE),
			ESPProposal:     strOr(sl.ESPProposal, sharedESP),
			IKELifetime:     sharedIKELife,
			ChildLifetime:   sharedChildLife,
			ChildLifetimeKB: sharedChildKB,
			DPDDelay:        sharedDPDDelay,
			RoutePriority:   derefOr(sl.RoutePriority, XFRMMetric),
			SelectorMode:    strOr(sl.SelectorMode, "exact"),
			StartAction:     strOr(sl.StartAction, sharedStart),
			DPDAction:       strOr(sl.DPDAction, sharedDPD),
			CloseAction:     strOr(sl.CloseAction, sharedClose),
			RouteTable:      sl.OuterPath.RouteTable,
			PolicyPriority:  derefOr(sl.OuterPath.PolicyPriority, 1000),
			LinkID:          sl.KeyID(),
			ISPLabel:        sl.OuterPath.ISPLabel,
			TunnelLocalCIDR: sl.TunnelLocalCIDR,
		})
	}

	slices.SortFunc(links, func(a, b Link) int {
		return cmp.Or(
			cmp.Compare(a.SiteID, b.SiteID),
			cmp.Compare(a.RoutePriority, b.RoutePriority),
			cmp.Compare(a.IfID, b.IfID),
		)
	})

	pairs := profile.AuthorizedPairs(p)
	rules := make([]ForwardRule, 0, len(pairs))
	seen := make(map[string]struct{}, len(pairs))
	for _, r := range pairs {
		key := r.SourceSiteID + "|" + r.TargetSiteID + "|" + strings.Join(r.SourceCIDRs, ",") + "|" + strings.Join(r.TargetCIDRs, ",")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		rules = append(rules, ForwardRule{
			SourceSiteID:     r.SourceSiteID,
			TargetSiteID:     r.TargetSiteID,
			SourceCIDRs:      slices.Clone(r.SourceCIDRs),
			DestinationCIDRs: slices.Clone(r.TargetCIDRs),
		})
	}

	return &DeploymentManifest{
		EventID:      p.Event.ID,
		Links:        links,
		ForwardRules: rules,
	}
}

type kv struct {
	k string
	v any
}

func pairsToMap(pairs []kv) map[string]any {
	out := make(map[string]any, len(pairs))
	for _, p := range pairs {
		out[p.k] = p.v
	}
	return out
}

func writeSwanctlPairs(b *strings.Builder, indent string, pairs []kv) {
	for _, p := range pairs {
		if list, ok := p.v.([]string); ok {
			fmt.Fprintf(b, "%s%s = %s\n", indent, p.k, strings.Join(list, ", "))
		} else {
			fmt.Fprintf(b, "%s%s = %v\n", indent, p.k, p.v)
		}
	}
}

func linkIKEPairs(l Link) []kv {
	ver := l.EffectiveIKEVersion()
	pairs := []kv{
		{"version", fmt.Sprintf("%d", ver)},
		{"local_addrs", []string{l.Source}},
		{"remote_addrs", []string{l.Peer}},
		{"proposals", []string{l.SwanctlIKEProposal()}},
	}
	if ver == 1 {
		return append(pairs,
			kv{"aggressive", "no"},
			kv{"reauth_time", fmt.Sprintf("%ds", l.IKELifetime)},
			kv{"dpd_delay", fmt.Sprintf("%ds", l.DPDDelay)},
			kv{"mobike", "no"},
			kv{"encap", "no"},
			kv{"unique", "replace"},
		)
	}
	return append(pairs,
		kv{"reauth_time", "0"},
		kv{"rekey_time", fmt.Sprintf("%ds", l.IKELifetime)},
		kv{"dpd_delay", fmt.Sprintf("%ds", l.DPDDelay)},
		kv{"mobike", "no"},
		kv{"encap", "yes"},
	)
}

func childSpecPairs(l Link, spec ChildSpec) []kv {
	pairs := []kv{
		{"mode", "tunnel"},
		{"local_ts", spec.LocalTS},
		{"remote_ts", spec.RemoteTS},
		{"esp_proposals", []string{l.ESPProposal}},
		{"if_id_in", fmt.Sprintf("%d", l.IfID)},
		{"if_id_out", fmt.Sprintf("%d", l.IfID)},
		{"life_time", fmt.Sprintf("%ds", l.ChildLifetime)},
		{"rekey_time", fmt.Sprintf("%ds", ChildRekeySeconds(l.ChildLifetime))},
	}
	if l.ChildLifetimeKB > 0 {
		lifeBytes := uint64(l.ChildLifetimeKB) * 1024
		pairs = append(pairs,
			kv{"life_bytes", fmt.Sprintf("%d", lifeBytes)},
			kv{"rekey_bytes", fmt.Sprintf("%d", max(lifeBytes*9/10, 1))},
		)
	}
	return append(pairs,
		kv{"start_action", l.StartAction},
		kv{"dpd_action", l.DPDAction},
		kv{"close_action", l.CloseAction},
	)
}

// ConnectionSettings returns the strongSwan VICI / swanctl settings map for a link.
func ConnectionSettings(l Link) map[string]any {
	children := make(map[string]any)
	for _, spec := range l.ChildSpecs() {
		children[spec.Name] = pairsToMap(childSpecPairs(l, spec))
	}
	conn := pairsToMap(linkIKEPairs(l))
	conn["local"] = map[string]any{"auth": "psk", "id": l.LocalID}
	conn["remote"] = map[string]any{"auth": "psk", "id": l.RemoteID}
	conn["children"] = children
	return conn
}

// SwanctlConfig renders deterministic swanctl.conf syntax matching the VICI connection settings.
func SwanctlConfig(m *DeploymentManifest, keys map[string][]byte) string {
	var b strings.Builder
	b.WriteString("connections {\n")
	if m != nil {
		for _, l := range m.Links {
			fmt.Fprintf(&b, "    %s {\n", l.Name())
			writeSwanctlPairs(&b, "        ", linkIKEPairs(l))
			fmt.Fprintf(&b, "        local {\n            auth = psk\n            id = %s\n        }\n", l.LocalID)
			fmt.Fprintf(&b, "        remote {\n            auth = psk\n            id = %s\n        }\n", l.RemoteID)
			b.WriteString("        children {\n")
			for _, spec := range l.ChildSpecs() {
				fmt.Fprintf(&b, "            %s {\n", spec.Name)
				writeSwanctlPairs(&b, "                ", childSpecPairs(l, spec))
				b.WriteString("            }\n")
			}
			b.WriteString("        }\n    }\n")
		}
	}
	b.WriteString("}\nsecrets {\n")
	if m != nil && keys != nil {
		for _, l := range m.Links {
			if raw, ok := keys[l.KeyID()]; ok {
				fmt.Fprintf(&b, "    ike-%s {\n        id-1 = %s\n        id-2 = %s\n        secret = 0x%s\n    }\n",
					l.Name(), l.LocalID, l.RemoteID, hex.EncodeToString(raw))
			}
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// NFTConfig renders the project-exclusive nftables table (normal or fail-closed transition guard).
func NFTConfig(m *DeploymentManifest, token string, guarded []string, interfaces []string, handshake *DeploymentManifest) string {
	nameSet := make(map[string]struct{})
	for _, n := range interfaces {
		nameSet[n] = struct{}{}
	}
	netSet := make(map[string]struct{})
	for _, c := range guarded {
		netSet[c] = struct{}{}
	}
	var links []Link
	if m != nil {
		links = m.Links
		for _, l := range links {
			nameSet[l.Name()] = struct{}{}
			for _, c := range l.RemoteTS {
				netSet[c] = struct{}{}
			}
		}
	}
	names := slices.Sorted(maps.Keys(nameSet))
	networks := slices.Sorted(maps.Keys(netSet))

	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s {\n", Table)
	fmt.Fprintf(&b, "    chain owner_%s {\n    }\n", token)
	b.WriteString("    chain forward {\n")
	b.WriteString("        type filter hook forward priority -5; policy accept;\n")
	if m != nil && len(links) > 0 {
		quotedNames := make([]string, 0, len(links))
		for _, l := range links {
			quotedNames = append(quotedNames, fmt.Sprintf("%q", l.Name()))
		}
		slices.Sort(quotedNames)
		ifaceSet := strings.Join(quotedNames, ", ")
		fmt.Fprintf(&b, "        iifname { %s } tcp flags syn / syn,rst tcp option maxseg size set 1360\n", ifaceSet)
		fmt.Fprintf(&b, "        oifname { %s } tcp flags syn / syn,rst tcp option maxseg size set 1360\n", ifaceSet)
	}
	if m != nil {
		for _, r := range m.ResolvedForwardRules() {
			fmt.Fprintf(&b, "        iifname %q oifname %q ip saddr { %s } ip daddr { %s } accept\n",
				r.Source.Name(), r.Target.Name(), strings.Join(r.SourceCIDRs, ", "), strings.Join(r.DestinationCIDRs, ", "))
		}
	}
	for _, name := range names {
		fmt.Fprintf(&b, "        iifname %q drop\n", name)
		fmt.Fprintf(&b, "        oifname %q drop\n", name)
	}
	for _, cidr := range networks {
		fmt.Fprintf(&b, "        ip daddr %s drop\n", cidr)
	}
	b.WriteString("    }\n")

	b.WriteString("    chain output {\n")
	b.WriteString("        type filter hook output priority -5; policy accept;\n")
	for _, l := range links {
		fmt.Fprintf(&b, "        oifname %q ip daddr { %s } accept\n", l.Name(), strings.Join(l.RemoteTS, ", "))
		if sub := l.TunnelSubnet(); sub != "" {
			fmt.Fprintf(&b, "        oifname %q ip daddr %s accept\n", l.Name(), sub)
		}
	}
	for _, cidr := range networks {
		fmt.Fprintf(&b, "        ip daddr %s drop\n", cidr)
	}
	b.WriteString("    }\n")

	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority -5; policy accept;\n")
	handshakeLinks := links
	if handshake != nil {
		handshakeLinks = handshake.Links
	}
	for _, l := range handshakeLinks {
		fmt.Fprintf(&b, "        iifname %q ip saddr %s ip daddr %s udp dport { 500, 4500 } accept\n", l.WAN, l.Peer, l.Source)
		fmt.Fprintf(&b, "        iifname %q ip saddr %s ip daddr %s ip protocol esp accept\n", l.WAN, l.Peer, l.Source)
	}
	for _, l := range links {
		fmt.Fprintf(&b, "        iifname %q ip saddr { %s } ct state established,related accept\n", l.Name(), strings.Join(l.RemoteTS, ", "))
		if sub := l.TunnelSubnet(); sub != "" {
			fmt.Fprintf(&b, "        iifname %q ip saddr %s icmp type { echo-request, echo-reply } accept\n", l.Name(), sub)
		}
	}
	for _, name := range names {
		fmt.Fprintf(&b, "        iifname %q drop\n", name)
	}
	b.WriteString("        udp dport { 500, 4500 } drop\n")
	b.WriteString("        ip protocol esp drop\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String()
}

func ExternalBackup(p *profile.Profile) map[string]any {
	state := profile.EvaluateBackupReadiness(p)
	out := map[string]any{"enabled": state.Enabled}
	if !state.Enabled {
		return out
	}
	out["status"] = "SKIP"
	out["readiness"] = state.Readiness
	if len(state.Missing) > 0 {
		out["missing"] = state.Missing
	}
	out["detail"] = "External backup is managed outside this Hub; no live readiness was evaluated."
	return out
}

// Render produces the offline manifest and secret-free configuration preview.
func Render(p *profile.Profile) (map[string]any, error) {
	m := BuildManifest(p)
	swan := SwanctlConfig(m, nil)
	nft := NFTConfig(m, "preview", nil, nil, nil)
	return map[string]any{
		"status":   "PASS",
		"detail":   "Offline rendering completed. Host and tunnel verification are SKIP.",
		"manifest": m.Resources(),
		"files": map[string]any{
			"swanctl.conf": map[string]any{"sha256": Digest([]byte(swan)), "preview": swan},
			"ipsecvpn.nft": map[string]any{"sha256": Digest([]byte(nft)), "preview": nft},
		},
		"permissions":   "root and an explicitly authorized isolated Ubuntu 24.04 VM for writes",
		"startup_order": []string{"fail_closed_guard", "xfrm_and_routes", "vici", "verified_acl"},
		"backup":        ExternalBackup(p),
		"site_to_site":  map[string]any{"status": "SKIP"},
	}, nil
}

// ResourceDiff compares two manifests and reports link additions, removals, updates, and hashes.
func ResourceDiff(before, target *DeploymentManifest) map[string]any {
	prev := make(map[string]Link)
	if before != nil {
		for _, l := range before.Links {
			prev[l.Name()] = l
		}
	}
	next := make(map[string]Link)
	if target != nil {
		for _, l := range target.Links {
			next[l.Name()] = l
		}
	}
	add := []string{}
	remove := []string{}
	update := []string{}
	for name := range next {
		if _, ok := prev[name]; !ok {
			add = append(add, name)
		}
	}
	for name, oldLink := range prev {
		newLink, ok := next[name]
		if !ok {
			remove = append(remove, name)
		} else if !oldLink.Equal(newLink) {
			update = append(update, name)
		}
	}
	slices.Sort(add)
	slices.Sort(remove)
	slices.Sort(update)

	var prevSHA any
	if before != nil {
		b, _ := CanonicalJSON(before.Resources())
		prevSHA = Digest(b)
	}
	var targetSHA any
	if target != nil {
		b, _ := CanonicalJSON(target.Resources())
		targetSHA = Digest(b)
	}
	return map[string]any{
		"add":             add,
		"remove":          remove,
		"update":          update,
		"previous_sha256": prevSHA,
		"target_sha256":   targetSHA,
	}
}
