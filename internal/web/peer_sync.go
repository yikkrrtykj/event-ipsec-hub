package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/failover"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/manifest"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/profile"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/rpc"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/storage"
)

type peerSyncSecretItem struct {
	SiteID    string `json:"site_id"`
	SecretRef string `json:"secret_ref"`
	PSKHex    string `json:"psk_hex"`
}

func cloneYAMLValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = cloneYAMLValue(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[fmt.Sprint(k)] = cloneYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = cloneYAMLValue(item)
		}
		return out
	default:
		return tv
	}
}

func asYAMLMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asYAMLSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func linkLookupKey(m map[string]any) string {
	sid := stringField(m, "site_id")
	uid := stringField(m, "uplink_id")
	if uid != "" {
		return sid + "|" + uid
	}
	return sid
}

func prefixOverlapsList(pref netip.Prefix, list []netip.Prefix) bool {
	masked := pref.Masked()
	for _, existing := range list {
		if existing.Overlaps(masked) {
			return true
		}
	}
	return false
}

// shiftBackupTunnelCIDR picks a non-overlapping point-to-point subnet on Backup
// for newly added sites so Hub B never collides with Hub A or existing Hub B tunnels.
func shiftBackupTunnelCIDR(srcCIDR string, used []netip.Prefix) (string, netip.Prefix, bool) {
	pref, err := netip.ParsePrefix(srcCIDR)
	if err != nil || !pref.Addr().Is4() {
		return srcCIDR, netip.Prefix{}, false
	}
	bits := pref.Bits()
	addr4 := pref.Addr().As4()
	masked4 := pref.Masked().Addr().As4()
	hostOff := addr4[3] - masked4[3]

	base3 := int(masked4[2])
	deltas := []int{10, 20, 30, 1, 2, 3, 5, 11, 12, 13, 14, 15, 40, 50}
	seenCand := make(map[int]struct{})
	tryOctet := func(c3 int) (string, netip.Prefix, bool) {
		if c3 < 1 || c3 > 250 {
			return "", netip.Prefix{}, false
		}
		if _, tried := seenCand[c3]; tried {
			return "", netip.Prefix{}, false
		}
		seenCand[c3] = struct{}{}
		candAddr := netip.AddrFrom4([4]byte{masked4[0], masked4[1], byte(c3), masked4[3] + hostOff})
		candPref := netip.PrefixFrom(candAddr, bits)
		if prefixOverlapsList(candPref, used) {
			return "", netip.Prefix{}, false
		}
		return candPref.String(), candPref.Masked(), true
	}

	for _, d := range deltas {
		cand3 := ((base3 - 1 + d) % 250) + 1
		if s, p, ok := tryOctet(cand3); ok {
			return s, p, true
		}
	}
	for c3 := 1; c3 <= 250; c3++ {
		if s, p, ok := tryOctet(c3); ok {
			return s, p, true
		}
	}
	return srcCIDR, netip.Prefix{}, false
}

func peerIPv4OfSlash30(hostCIDR string) string {
	pref, err := netip.ParsePrefix(hostCIDR)
	if err != nil || !pref.Addr().Is4() || pref.Bits() != 30 {
		return ""
	}
	base := pref.Masked().Addr().As4()
	cur := pref.Addr().As4()
	if cur[3] == base[3]+1 {
		base[3] += 2
	} else {
		base[3] += 1
	}
	return netip.AddrFrom4(base).String()
}

// MergeSyncedProfileYAML applies site, security, and traffic_policy changes from Primary (sourceYAML)
// onto Backup (targetYAML) while preserving Backup's own hub identity, outer_path NIC/source_ip,
// existing /30 tunnel_local_cidr subnets, and host-specific health probe targets.
func MergeSyncedProfileYAML(sourceYAML, targetYAML string) (string, map[string]any, error) {
	if strings.TrimSpace(targetYAML) == "" {
		return "", nil, errors.New("Backup gateway has no saved profile yet; save its own Gateway Public IP in VPN Tunnels once before syncing.")
	}
	if _, err := profile.ParseProfile([]byte(sourceYAML)); err != nil {
		return "", nil, fmt.Errorf("Invalid source profile YAML: %w", err)
	}
	targetParsed, err := profile.ParseProfile([]byte(targetYAML))
	if err != nil {
		return "", nil, fmt.Errorf("Backup gateway baseline profile is invalid: %w", err)
	}

	var sourceDoc map[string]any
	if err := yaml.Unmarshal([]byte(sourceYAML), &sourceDoc); err != nil {
		return "", nil, fmt.Errorf("Failed to parse source YAML: %w", err)
	}
	var targetDoc map[string]any
	if err := yaml.Unmarshal([]byte(targetYAML), &targetDoc); err != nil {
		return "", nil, fmt.Errorf("Failed to parse target YAML: %w", err)
	}

	targetHub := cloneYAMLValue(targetDoc["hub"])
	targetLinksByKey := make(map[string]map[string]any)
	targetLinksBySite := make(map[string]map[string]any)
	var fallbackOuterPath any
	var usedPrefixes []netip.Prefix

	for _, item := range asYAMLSlice(targetDoc["site_links"]) {
		m := asYAMLMap(item)
		if m == nil {
			continue
		}
		sid := stringField(m, "site_id")
		if fallbackOuterPath == nil && m["outer_path"] != nil {
			fallbackOuterPath = cloneYAMLValue(m["outer_path"])
		}
		k := linkLookupKey(m)
		if _, ok := targetLinksByKey[k]; !ok {
			targetLinksByKey[k] = m
		}
		if _, ok := targetLinksBySite[sid]; !ok {
			targetLinksBySite[sid] = m
		}
		if cidr := stringField(m, "tunnel_local_cidr"); cidr != "" {
			if pref, perr := netip.ParsePrefix(cidr); perr == nil {
				usedPrefixes = append(usedPrefixes, pref.Masked())
			}
		}
	}
	for _, item := range asYAMLSlice(sourceDoc["site_links"]) {
		m := asYAMLMap(item)
		if cidr := stringField(m, "tunnel_local_cidr"); cidr != "" {
			if pref, perr := netip.ParsePrefix(cidr); perr == nil {
				usedPrefixes = append(usedPrefixes, pref.Masked())
			}
		}
	}

	targetProbesBySite := make(map[string]map[string]any)
	if mon := asYAMLMap(targetDoc["monitoring"]); mon != nil {
		for _, item := range asYAMLSlice(mon["probes"]) {
			pm := asYAMLMap(item)
			if pm == nil {
				continue
			}
			sid := stringField(pm, "site_id")
			if sid != "" {
				if _, ok := targetProbesBySite[sid]; !ok {
					targetProbesBySite[sid] = pm
				}
			}
		}
	}

	mergedDoc := cloneYAMLValue(sourceDoc).(map[string]any)
	mergedDoc["hub"] = targetHub

	preservedCIDRs := make(map[string]string)
	shiftedCIDRs := make(map[string]string)
	srcCIDRBySite := make(map[string]string)
	assignedCIDRBySite := make(map[string]string)
	var warnings []string

	sourceLinks := asYAMLSlice(mergedDoc["site_links"])
	newLinks := make([]any, 0, len(sourceLinks))
	for _, item := range sourceLinks {
		sm := asYAMLMap(item)
		if sm == nil {
			continue
		}
		sid := stringField(sm, "site_id")
		k := linkLookupKey(sm)
		tm := targetLinksByKey[k]
		if tm == nil {
			tm = targetLinksBySite[sid]
		}

		if tm != nil && tm["outer_path"] != nil {
			sm["outer_path"] = cloneYAMLValue(tm["outer_path"])
		} else if fallbackOuterPath != nil {
			sm["outer_path"] = cloneYAMLValue(fallbackOuterPath)
		}

		srcCIDR := stringField(sm, "tunnel_local_cidr")
		if srcCIDR != "" && srcCIDRBySite[sid] == "" {
			srcCIDRBySite[sid] = srcCIDR
		}
		if tm != nil {
			if tCIDR := stringField(tm, "tunnel_local_cidr"); tCIDR != "" {
				sm["tunnel_local_cidr"] = tCIDR
				preservedCIDRs[sid] = tCIDR
				assignedCIDRBySite[sid] = tCIDR
			} else if srcCIDR != "" {
				if shifted, pref, ok := shiftBackupTunnelCIDR(srcCIDR, usedPrefixes); ok {
					sm["tunnel_local_cidr"] = shifted
					usedPrefixes = append(usedPrefixes, pref)
					shiftedCIDRs[sid] = shifted
					assignedCIDRBySite[sid] = shifted
					warnings = append(warnings, fmt.Sprintf("Site %s is new on backup: assigned %s as backup /30 tunnel IP.", sid, shifted))
				}
			} else {
				delete(sm, "tunnel_local_cidr")
			}
		} else if srcCIDR != "" {
			if shifted, pref, ok := shiftBackupTunnelCIDR(srcCIDR, usedPrefixes); ok {
				sm["tunnel_local_cidr"] = shifted
				usedPrefixes = append(usedPrefixes, pref)
				shiftedCIDRs[sid] = shifted
				assignedCIDRBySite[sid] = shifted
				warnings = append(warnings, fmt.Sprintf("Site %s is new on backup: assigned %s as backup /30 tunnel IP.", sid, shifted))
			}
		}
		newLinks = append(newLinks, sm)
	}
	mergedDoc["site_links"] = newLinks

	if mon := asYAMLMap(mergedDoc["monitoring"]); mon != nil {
		if probes := asYAMLSlice(mon["probes"]); len(probes) > 0 {
			for _, item := range probes {
				pm := asYAMLMap(item)
				if pm == nil {
					continue
				}
				sid := stringField(pm, "site_id")
				if tp := targetProbesBySite[sid]; tp != nil {
					if tTarget := stringField(tp, "target"); tTarget != "" {
						pm["target"] = tTarget
					}
					continue
				}
				srcCIDR := srcCIDRBySite[sid]
				assignedCIDR := assignedCIDRBySite[sid]
				if srcCIDR != "" && assignedCIDR != "" && srcCIDR != assignedCIDR {
					if srcPeer := peerIPv4OfSlash30(srcCIDR); srcPeer != "" && stringField(pm, "target") == srcPeer {
						if newPeer := peerIPv4OfSlash30(assignedCIDR); newPeer != "" {
							pm["target"] = newPeer
						}
					}
				}
			}
		}
	}

	outBytes, err := yaml.Marshal(mergedDoc)
	if err != nil {
		return "", nil, fmt.Errorf("Failed to encode merged profile YAML: %w", err)
	}
	mergedYAML := string(outBytes)
	mergedParsed, err := profile.ParseProfile(outBytes)
	if err != nil {
		return "", nil, fmt.Errorf("Merged backup profile failed validation: %w", err)
	}

	summary := map[string]any{
		"profile_id":            mergedParsed.Event.ID,
		"sites_synced":          len(mergedParsed.Sites),
		"preserved_hub_id":      targetParsed.Hub.ID,
		"preserved_hub_ip":      targetParsed.Hub.PublicEndpoint,
		"preserved_tunnel_cidrs": preservedCIDRs,
		"shifted_tunnel_cidrs":   shiftedCIDRs,
		"warnings":              warnings,
	}
	return mergedYAML, summary, nil
}

func (s *Server) handleSyncProfileToPeer(w http.ResponseWriter, r *http.Request, sess sessionEntry) {
	var req struct {
		ProfileID string `json:"profile_id"`
		SyncPSKs  *bool  `json:"sync_psks"`
		ApplyLive bool   `json:"apply_live"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON."})
		return
	}
	syncPSKs := true
	if req.SyncPSKs != nil {
		syncPSKs = *req.SyncPSKs
	}

	peerCfg, err := s.loadPeerHubConfig()
	if err != nil {
		writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !peerCfg.Enabled || strings.TrimSpace(peerCfg.PeerURL) == "" || len(peerCfg.SharedToken) < 32 {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "Dual-hub linking must be configured and enabled before syncing."})
		return
	}

	var srcRec *storage.ProfileRecord
	if strings.TrimSpace(req.ProfileID) != "" {
		rec, _, err := s.loadStoredProfile(req.ProfileID)
		if err != nil {
			writeJSONResp(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		srcRec = rec
	} else {
		active, all := s.findActiveProfile()
		if active != nil {
			srcRec = active
		} else if len(all) > 0 {
			srcRec = &all[0]
		}
	}
	if srcRec == nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "No saved profile on this gateway to sync."})
		return
	}

	parsed, err := profile.ParseProfile([]byte(srcRec.YAMLContent))
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	var pskItems []peerSyncSecretItem
	var warnings []string
	if syncPSKs {
		if s.agent == nil {
			warnings = append(warnings, "Local gateway agent is offline; PSKs were not exported from host secret files.")
		} else {
			seenRefs := make(map[string]struct{})
			for _, sl := range parsed.SiteLinks {
				key := sl.SiteID + "|" + sl.SecretRef
				if _, ok := seenRefs[key]; ok {
					continue
				}
				seenRefs[key] = struct{}{}
				var res struct {
					PSK string `json:"psk"`
				}
				if err := s.agent.Call(r.Context(), rpc.MethodReadSecretAudit, rpc.ReadSecretAuditParams{
					SecretRef: sl.SecretRef,
					SiteID:    sl.SiteID,
					Operator:  sess.Username,
					RemoteIP:  extractClientIP(r.RemoteAddr),
				}, &res); err != nil {
					warnings = append(warnings, fmt.Sprintf("Skipped PSK for %s: %v", sl.SiteID, err))
					continue
				}
				if strings.TrimSpace(res.PSK) != "" {
					pskItems = append(pskItems, peerSyncSecretItem{
						SiteID:    sl.SiteID,
						SecretRef: sl.SecretRef,
						PSKHex:    res.PSK,
					})
				}
			}
		}
	}

	pushBody, err := json.Marshal(map[string]any{
		"yaml_content":  srcRec.YAMLContent,
		"psks":          pskItems,
		"apply_live":    req.ApplyLive,
		"source_hub_id": parsed.Hub.ID,
		"operator":      sess.Username,
	})
	if err != nil {
		writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	client, _ := buildPeerHTTPClient(peerCfg, 30*time.Second)
	defer client.CloseIdleConnections()
	httpReq, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodPost,
		strings.TrimRight(peerCfg.PeerURL, "/")+"/api/v1/peer-sync/receive-profile",
		bytes.NewReader(pushBody),
	)
	if err != nil {
		writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set(peerTokenHeader, peerCfg.SharedToken)

	resp, err := client.Do(httpReq)
	if err != nil {
		_ = s.store.RecordAudit(sess.Username, extractClientIP(r.RemoteAddr), "peer_sync_push", peerCfg.PeerURL, "FAIL", map[string]any{"error": err.Error()})
		writeJSONResp(w, http.StatusBadGateway, map[string]any{"error": fmt.Sprintf("Failed to connect to peer gateway: %v", err)})
		return
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	var peerResp map[string]any
	if err := json.Unmarshal(respBytes, &peerResp); err != nil {
		_ = s.store.RecordAudit(sess.Username, extractClientIP(r.RemoteAddr), "peer_sync_push", peerCfg.PeerURL, "FAIL", map[string]any{"status_code": resp.StatusCode})
		writeJSONResp(w, http.StatusBadGateway, map[string]any{"error": fmt.Sprintf("Unexpected response from peer gateway (HTTP %d).", resp.StatusCode)})
		return
	}

	auditStatus := "PASS"
	if resp.StatusCode >= 400 {
		auditStatus = "FAIL"
	}
	_ = s.store.RecordAudit(sess.Username, extractClientIP(r.RemoteAddr), "peer_sync_push", peerCfg.PeerURL, auditStatus, map[string]any{
		"profile_id": srcRec.ID,
		"sync_psks":  syncPSKs,
		"apply_live": req.ApplyLive,
	})

	if len(warnings) > 0 {
		existing, _ := peerResp["warnings"].([]any)
		for _, wStr := range warnings {
			existing = append(existing, wStr)
		}
		peerResp["warnings"] = existing
	}
	writeJSONResp(w, resp.StatusCode, peerResp)
}

func (s *Server) handlePeerSyncReceiveProfile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		YAMLContent string               `json:"yaml_content"`
		PSKs        []peerSyncSecretItem `json:"psks"`
		ApplyLive   bool                 `json:"apply_live"`
		SourceHubID string               `json:"source_hub_id"`
		Operator    string               `json:"operator"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON."})
		return
	}

	active, all := s.findActiveProfile()
	var targetRec *storage.ProfileRecord
	if active != nil {
		targetRec = active
	} else if len(all) > 0 {
		targetRec = &all[0]
	}
	if targetRec == nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{
			"error": "Backup gateway has no saved profile yet; open VPN Tunnels on the backup gateway and save its own Public IP once before syncing.",
		})
		return
	}

	mergedYAML, summary, err := MergeSyncedProfileYAML(req.YAMLContent, targetRec.YAMLContent)
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	var warnings []string
	if rawW, ok := summary["warnings"].([]string); ok {
		warnings = append(warnings, rawW...)
	}

	op := strings.TrimSpace(req.Operator)
	if op == "" {
		op = "admin"
	}
	syncOperator := "peer_sync:" + op

	psksSynced := 0
	if len(req.PSKs) > 0 {
		if s.agent == nil {
			warnings = append(warnings, "Backup gateway agent is offline; skipped writing PSK files.")
		} else {
			for _, item := range req.PSKs {
				if strings.TrimSpace(item.PSKHex) == "" || strings.TrimSpace(item.SecretRef) == "" {
					continue
				}
				var out map[string]any
				if err := s.agent.Call(r.Context(), rpc.MethodWriteSecret, rpc.WriteSecretParams{
					SecretRef: item.SecretRef,
					SiteID:    item.SiteID,
					PSKHex:    item.PSKHex,
					Operator:  syncOperator,
				}, &out); err != nil {
					warnings = append(warnings, fmt.Sprintf("Failed to write PSK for %s: %v", item.SiteID, err))
					continue
				}
				psksSynced++
			}
		}
	}

	parsed, err := profile.ParseProfile([]byte(mergedYAML))
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	foState, _ := failover.LoadState(s.cfg.FailoverStateFile)
	hubRole := foState.HubRole
	if hubRole != "primary" && hubRole != "backup" {
		hubRole = targetRec.HubRole
		if hubRole == "" {
			hubRole = "backup"
		}
	}

	sha := manifest.Digest([]byte(mergedYAML))
	note := "synced from " + strings.TrimSpace(req.SourceHubID)
	if req.SourceHubID == "" {
		note = "synced from primary hub"
	}
	rec := storage.ProfileRecord{
		ID:                parsed.Event.ID,
		Name:              parsed.Event.Name,
		YAMLContent:       mergedYAML,
		SHA256:            sha,
		HubRole:           hubRole,
		OuterProbeTargets: targetRec.OuterProbeTargets,
	}
	if err := s.store.SaveProfile(rec, syncOperator, note); err != nil {
		writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	appliedLive := false
	var applyResult map[string]any
	if req.ApplyLive {
		if s.agent == nil {
			warnings = append(warnings, "Backup gateway agent is offline; synced profile was saved without live apply.")
		} else {
			var out map[string]any
			if err := s.agent.Call(r.Context(), rpc.MethodApplyProfile, rpc.ApplyParams{
				YAMLContent: mergedYAML,
				Confirmed:   true,
				Maintenance: true,
				Operator:    syncOperator,
			}, &out); err != nil {
				_ = s.store.RecordAudit(syncOperator, extractClientIP(r.RemoteAddr), "peer_sync_receive", rec.ID, "FAIL", map[string]any{
					"error": err.Error(),
				})
				summary["warnings"] = warnings
				writeJSONResp(w, http.StatusBadRequest, map[string]any{
					"status":      "FAIL",
					"saved":       true,
					"psks_synced": psksSynced,
					"summary":     summary,
					"warnings":    warnings,
					"error":       fmt.Sprintf("Profile was saved on backup gateway, but live apply failed: %v", err),
				})
				return
			}
			_ = s.store.SetActiveProfile(rec.ID)
			appliedLive = true
			applyResult = out
		}
	}

	_ = s.store.RecordAudit(syncOperator, extractClientIP(r.RemoteAddr), "peer_sync_receive", rec.ID, "PASS", map[string]any{
		"sha256":       sha,
		"psks_synced":  psksSynced,
		"applied_live": appliedLive,
	})

	summary["warnings"] = warnings
	writeJSONResp(w, http.StatusOK, map[string]any{
		"status":       "PASS",
		"profile_id":   rec.ID,
		"sha256":       sha,
		"psks_synced":  psksSynced,
		"applied_live": appliedLive,
		"summary":      summary,
		"warnings":     warnings,
		"apply_result": applyResult,
	})
}
