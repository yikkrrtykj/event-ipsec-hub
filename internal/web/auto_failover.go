package web

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/failover"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/rpc"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/storage"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/telemetry"
)

const (
	backupLossMarginPct  = 5.0
	backupRTTMarginMs    = 30.0
	backupJitterMarginMs = 15.0
)

type linkQualityEval struct {
	Degraded  bool
	WorstSite string
	Metric    string // "loss" | "rtt" | "jitter"
	LossPct   float64
	RTTMs     float64
	JitterMs  float64
	RootCause string
	Reason    string
}

func siteEffectiveMetrics(site PeerSiteSummary) (lossPct, rttMs, jitterMs float64, hasLoss, hasRTT, hasJitter bool) {
	if site.L4UDPState == telemetry.StateUp {
		lossPct = site.L4UDPLoss * 100
		hasLoss = true
		if site.L4UDPRTTMs > 0 {
			rttMs = site.L4UDPRTTMs
			hasRTT = true
		}
		if site.L4UDPJitterMs > 0 {
			jitterMs = site.L4UDPJitterMs
			hasJitter = true
		}
	}
	if site.L1OuterState == telemetry.StateUp {
		l1LossPct := site.L1OuterLoss * 100
		if !hasLoss || l1LossPct > lossPct {
			lossPct = l1LossPct
			hasLoss = true
		}
		if site.L1OuterRTTMs > 0 && (!hasRTT || site.L1OuterRTTMs > rttMs) {
			rttMs = site.L1OuterRTTMs
			hasRTT = true
		}
	}
	return lossPct, rttMs, jitterMs, hasLoss, hasRTT, hasJitter
}

func evaluateSoftDegradation(payload PeerStatusPayload, pol AutoFailoverPolicy) linkQualityEval {
	var worst linkQualityEval
	severityRank := func(metric string) int {
		switch metric {
		case "loss":
			return 3
		case "rtt":
			return 2
		case "jitter":
			return 1
		default:
			return 0
		}
	}

	for _, site := range payload.Sites {
		lossPct, rttMs, jitterMs, hasLoss, hasRTT, hasJitter := siteEffectiveMetrics(site)
		var cand linkQualityEval
		switch {
		case hasLoss && lossPct >= pol.MaxLossPct:
			rc := telemetry.CauseTunnelBlackholeAsymmetric
			if site.L1OuterState == telemetry.StateUp && site.L1OuterLoss*100 >= pol.MaxLossPct {
				rc = telemetry.CauseISPOuterDegraded
			}
			cand = linkQualityEval{
				Degraded:  true,
				WorstSite: site.SiteID,
				Metric:    "loss",
				LossPct:   lossPct,
				RTTMs:     rttMs,
				JitterMs:  jitterMs,
				RootCause: rc,
				Reason:    fmt.Sprintf("auto_failover: soft degradation on %s (loss %.1f%% >= %.1f%%)", site.SiteID, lossPct, pol.MaxLossPct),
			}
		case hasRTT && rttMs >= pol.MaxRTTMs:
			rc := telemetry.CauseTunnelLatencyJitter
			if site.L1OuterState == telemetry.StateUp && site.L1OuterRTTMs >= pol.MaxRTTMs {
				rc = telemetry.CauseISPOuterDegraded
			}
			cand = linkQualityEval{
				Degraded:  true,
				WorstSite: site.SiteID,
				Metric:    "rtt",
				LossPct:   lossPct,
				RTTMs:     rttMs,
				JitterMs:  jitterMs,
				RootCause: rc,
				Reason:    fmt.Sprintf("auto_failover: soft degradation on %s (rtt %.1fms >= %.0fms)", site.SiteID, rttMs, pol.MaxRTTMs),
			}
		case hasJitter && jitterMs >= pol.MaxJitterMs:
			cand = linkQualityEval{
				Degraded:  true,
				WorstSite: site.SiteID,
				Metric:    "jitter",
				LossPct:   lossPct,
				RTTMs:     rttMs,
				JitterMs:  jitterMs,
				RootCause: telemetry.CauseTunnelLatencyJitter,
				Reason:    fmt.Sprintf("auto_failover: soft degradation on %s (jitter %.1fms >= %.0fms)", site.SiteID, jitterMs, pol.MaxJitterMs),
			}
		}
		if !cand.Degraded {
			continue
		}
		if !worst.Degraded ||
			severityRank(cand.Metric) > severityRank(worst.Metric) ||
			(cand.Metric == worst.Metric && ((cand.Metric == "loss" && cand.LossPct > worst.LossPct) ||
				(cand.Metric == "rtt" && cand.RTTMs > worst.RTTMs) ||
				(cand.Metric == "jitter" && cand.JitterMs > worst.JitterMs))) {
			worst = cand
		}
	}
	return worst
}

func backupQualityAcceptableForSoftFailover(primaryEval linkQualityEval, backup PeerStatusPayload, pol AutoFailoverPolicy) (bool, string) {
	if !backup.HealthyForTakeover {
		return false, fmt.Sprintf("backup tunnels not ready (%d/%d online)", backup.OnlineTunnels, backup.TotalTunnels)
	}
	if bEval := evaluateSoftDegradation(backup, pol); bEval.Degraded {
		return false, "backup also degraded: " + bEval.Reason
	}

	var bMaxLoss, bMaxRTT, bMaxJitter float64
	var bHasLoss, bHasRTT, bHasJitter bool
	for _, site := range backup.Sites {
		lossPct, rttMs, jitterMs, hasLoss, hasRTT, hasJitter := siteEffectiveMetrics(site)
		if hasLoss && (!bHasLoss || lossPct > bMaxLoss) {
			bMaxLoss = lossPct
			bHasLoss = true
		}
		if hasRTT && (!bHasRTT || rttMs > bMaxRTT) {
			bMaxRTT = rttMs
			bHasRTT = true
		}
		if hasJitter && (!bHasJitter || jitterMs > bMaxJitter) {
			bMaxJitter = jitterMs
			bHasJitter = true
		}
	}

	switch primaryEval.Metric {
	case "loss":
		if bHasLoss && (primaryEval.LossPct-bMaxLoss) < backupLossMarginPct {
			return false, fmt.Sprintf("backup loss %.1f%% is not meaningfully cleaner than primary %.1f%%", bMaxLoss, primaryEval.LossPct)
		}
	case "rtt":
		if bHasRTT && (primaryEval.RTTMs-bMaxRTT) < backupRTTMarginMs {
			return false, fmt.Sprintf("backup rtt %.1fms is not meaningfully faster than primary %.1fms", bMaxRTT, primaryEval.RTTMs)
		}
	case "jitter":
		if bHasJitter && (primaryEval.JitterMs-bMaxJitter) < backupJitterMarginMs {
			return false, fmt.Sprintf("backup jitter %.1fms is not meaningfully steadier than primary %.1fms", bMaxJitter, primaryEval.JitterMs)
		}
	}
	return true, ""
}

func (s *Server) setLastAutoStatus(st map[string]any) {
	if st == nil {
		return
	}
	s.autoMu.Lock()
	s.lastAutoStatus = st
	s.autoMu.Unlock()
}

func (s *Server) getLastAutoStatus() map[string]any {
	s.autoMu.RLock()
	defer s.autoMu.RUnlock()
	if s.lastAutoStatus == nil {
		return nil
	}
	cp := make(map[string]any, len(s.lastAutoStatus))
	for k, v := range s.lastAutoStatus {
		cp[k] = v
	}
	return cp
}

func (s *Server) currentAutoInterval() time.Duration {
	cfg, err := s.loadPeerHubConfig()
	if err != nil {
		return 10 * time.Second
	}
	pol := effectiveAutoFailoverPolicy(cfg)
	if !pol.Enabled {
		return 10 * time.Second
	}
	return time.Duration(pol.IntervalSec) * time.Second
}

func (s *Server) runAutoFailoverLoop(ctx context.Context) {
	timer := time.NewTimer(s.currentAutoInterval())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			tickCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			_, _ = s.runAutoFailoverOnce(tickCtx, time.Now())
			cancel()
			timer.Reset(s.currentAutoInterval())
		}
	}
}

func (s *Server) runAutoFailoverOnce(ctx context.Context, now time.Time) (map[string]any, error) {
	peerCfg, err := s.loadPeerHubConfig()
	if err != nil {
		return nil, err
	}
	pol := effectiveAutoFailoverPolicy(peerCfg)
	if !pol.Enabled || strings.TrimSpace(peerCfg.PeerURL) == "" || len(peerCfg.SharedToken) < 32 {
		res := map[string]any{"action": "SKIP_DISABLED", "checked_at_ms": now.UnixMilli()}
		s.setLastAutoStatus(res)
		return res, nil
	}

	s.failoverMu.Lock()
	st, err := failover.LoadState(s.cfg.FailoverStateFile)
	s.failoverMu.Unlock()
	if err != nil {
		return nil, err
	}
	if st.HubRole == "backup" {
		res := map[string]any{"action": "SKIP_BACKUP_ROLE", "checked_at_ms": now.UnixMilli()}
		s.setLastAutoStatus(res)
		return res, nil
	}
	if st.Mode != "PRIMARY_ACTIVE" {
		res := map[string]any{"action": "SKIP_NOT_PRIMARY_ACTIVE", "mode": st.Mode, "checked_at_ms": now.UnixMilli()}
		s.setLastAutoStatus(res)
		return res, nil
	}

	local := s.buildLocalPeerStatusAt(ctx, now)
	if local.TotalTunnels == 0 {
		res := map[string]any{"action": "SKIP_NO_TUNNELS", "checked_at_ms": now.UnixMilli()}
		s.setLastAutoStatus(res)
		return res, nil
	}

	allUnknown := local.AgentOnline
	for _, site := range local.Sites {
		if site.L2IKEState != telemetry.StateUnknown || site.L2ChildState != telemetry.StateUnknown {
			allUnknown = false
			break
		}
	}
	if allUnknown {
		res := map[string]any{"action": "SKIP_UNVERIFIED", "checked_at_ms": now.UnixMilli()}
		s.setLastAutoStatus(res)
		return res, nil
	}

	hardDown := !local.AgentOnline || local.OnlineTunnels < local.TotalTunnels
	var softEval linkQualityEval
	if !hardDown && pol.DegradeEnabled {
		softEval = evaluateSoftDegradation(local, pol)
	}
	primaryHealthy := !hardDown && !softEval.Degraded

	triggerKind := "healthy"
	rootCause := telemetry.CauseIPsecSAEvent
	reason := ""
	switch {
	case !local.AgentOnline:
		triggerKind = "hard_down"
		reason = "auto_failover: local gateway agent offline"
	case local.OnlineTunnels < local.TotalTunnels:
		triggerKind = "hard_down"
		reason = fmt.Sprintf("auto_failover: primary tunnels degraded (%d/%d online)", local.OnlineTunnels, local.TotalTunnels)
	case softEval.Degraded:
		triggerKind = "soft_degraded"
		reason = softEval.Reason
		if softEval.RootCause != "" {
			rootCause = softEval.RootCause
		}
	}

	backupHealthy := false
	backupQualityNote := ""
	var peerCheck *PeerCheckResult
	if !primaryHealthy && st.ConsecutivePrimaryFailures+1 >= pol.Threshold {
		check := s.queryPeerStatus(ctx, peerCfg)
		peerCheck = &check
		if check.Reachable && check.Peer != nil {
			if hardDown {
				backupHealthy = check.Peer.HealthyForTakeover
				if !backupHealthy {
					backupQualityNote = fmt.Sprintf("peer tunnels %d/%d", check.Peer.OnlineTunnels, check.Peer.TotalTunnels)
				}
			} else {
				backupHealthy, backupQualityNote = backupQualityAcceptableForSoftFailover(softEval, *check.Peer, pol)
			}
		} else if check.Error != "" {
			backupQualityNote = check.Error
		}
	}

	s.failoverMu.Lock()
	ctrl, err := failover.NewController(s.cfg.FailoverStateFile, pol.Threshold, 180)
	if err != nil {
		s.failoverMu.Unlock()
		return nil, err
	}
	if ctrl.State.HubRole == "backup" || ctrl.State.Mode != "PRIMARY_ACTIVE" {
		mode := ctrl.State.Mode
		role := ctrl.State.HubRole
		s.failoverMu.Unlock()
		res := map[string]any{"action": "SKIP_STATE_CHANGED", "mode": mode, "hub_role": role, "checked_at_ms": now.UnixMilli()}
		s.setLastAutoStatus(res)
		return res, nil
	}
	out, err := ctrl.Evaluate(primaryHealthy, backupHealthy, float64(now.UnixNano())/1e9, reason)
	newFailures := ctrl.State.ConsecutivePrimaryFailures
	s.failoverMu.Unlock()
	if err != nil {
		return nil, err
	}

	action, _ := out["action"].(string)
	peerLabel := peerCfg.PeerName
	if peerLabel == "" {
		peerLabel = peerCfg.PeerURL
	}
	waitSec := pol.Threshold * pol.IntervalSec

	switch action {
	case "SWITCH_TO_BACKUP":
		if pol.ApplyGate && s.agent != nil {
			var gate map[string]any
			if gerr := s.agent.Call(ctx, rpc.MethodFailoverGate, rpc.FailoverGateParams{Locked: true, Operator: "auto_failover"}, &gate); gerr == nil {
				out["hub_gate"] = gate
			}
		}
		detBytes, _ := json.Marshal(map[string]any{
			"trigger_kind": triggerKind,
			"reason":       reason,
			"wait_sec":     waitSec,
			"threshold":    pol.Threshold,
			"interval_sec": pol.IntervalSec,
			"peer":         peerLabel,
			"apply_gate":   pol.ApplyGate,
		})
		title := fmt.Sprintf("主网关持续异常超 %d 秒，已自动切换并锁定备网关（%s）", waitSec, peerLabel)
		msg := fmt.Sprintf("主网关断线持续 %d 秒仍未恢复（%s），系统已确认备网关 %s 在线健康并自动切换锁定至备路，需恢复后人工确认回切。", waitSec, reason, peerLabel)
		if triggerKind == "soft_degraded" {
			title = fmt.Sprintf("主网关持续严重劣化超 %d 秒，已自动切换并锁定备网关（%s）", waitSec, peerLabel)
			msg = fmt.Sprintf("主网关链路持续劣化超 %d 秒（%s），系统已核验备网关 %s 质量明显更优并自动切换锁定至备路，需恢复后人工确认回切。", waitSec, reason, peerLabel)
		}
		_ = s.store.InsertTimelineEvent(storage.TimelineEvent{
			TsMs:       now.UnixMilli(),
			Layer:      "FAILOVER",
			Category:   "AUTO_FAILOVER_TO_BACKUP",
			Severity:   "critical",
			Source:     "self_hosted_hub",
			Title:      title,
			DetailJSON: string(detBytes),
			RootCause:  rootCause,
		})
		_ = s.store.RecordAudit("auto_failover", "127.0.0.1", "auto_failover_switch_backup", "hub", "PASS", map[string]any{
			"trigger_kind": triggerKind,
			"reason":       reason,
			"wait_sec":     waitSec,
			"apply_gate":   pol.ApplyGate,
			"peer_check":   peerCheck,
		})
		if s.agent != nil {
			var nOut map[string]any
			_ = s.agent.Call(ctx, rpc.MethodNotifyFailover, rpc.NotifyFailoverParams{
				AlertName: "AutoFailoverToBackup",
				Severity:  "critical",
				RootCause: rootCause,
				Message:   msg,
			}, &nOut)
		}

	case "ALERT_BOTH_UNHEALTHY":
		peerErr := backupQualityNote
		if peerErr == "" {
			if peerCheck != nil && peerCheck.Error != "" {
				peerErr = peerCheck.Error
			} else if peerCheck != nil && peerCheck.Peer != nil {
				peerErr = fmt.Sprintf("peer tunnels %d/%d", peerCheck.Peer.OnlineTunnels, peerCheck.Peer.TotalTunnels)
			} else {
				peerErr = "unknown"
			}
		}
		detBytes, _ := json.Marshal(map[string]any{
			"trigger_kind": triggerKind,
			"reason":       reason,
			"peer":         peerLabel,
			"peer_err":     peerErr,
		})
		title := fmt.Sprintf("主路超时未恢复且备网关（%s）暂未就绪，已保留本端通道并转人工接管", peerLabel)
		msg := fmt.Sprintf("主网关断线超时未恢复（%s），且备网关 %s 当前未就绪（%s）；系统未关闭主端通道，请立即人工排查。", reason, peerLabel, peerErr)
		if triggerKind == "soft_degraded" {
			title = fmt.Sprintf("主路持续劣化但备网关（%s）质量未显著更优，已保留本端通道并转人工接管", peerLabel)
			msg = fmt.Sprintf("主网关链路持续劣化（%s），但备网关 %s 未通过质量对比检查（%s）；为避免越切越差，系统已保留主端通道，请立即人工排查。", reason, peerLabel, peerErr)
		}
		_ = s.store.InsertTimelineEvent(storage.TimelineEvent{
			TsMs:       now.UnixMilli(),
			Layer:      "FAILOVER",
			Category:   "ALERT_BOTH_UNHEALTHY",
			Severity:   "critical",
			Source:     "self_hosted_hub",
			Title:      title,
			DetailJSON: string(detBytes),
			RootCause:  "TUNNEL_BLACKHOLE_OR_ASYMMETRIC",
		})
		_ = s.store.RecordAudit("auto_failover", "127.0.0.1", "auto_failover_both_unhealthy", "hub", "STOP", map[string]any{
			"trigger_kind": triggerKind,
			"reason":       reason,
			"peer_err":     peerErr,
			"peer_check":   peerCheck,
		})
		if s.agent != nil {
			var nOut map[string]any
			_ = s.agent.Call(ctx, rpc.MethodNotifyFailover, rpc.NotifyFailoverParams{
				AlertName: "BothPathsUnhealthy",
				Severity:  "critical",
				RootCause: "TUNNEL_BLACKHOLE_OR_ASYMMETRIC",
				Message:   msg,
			}, &nOut)
		}
	}

	s.setLastAutoStatus(map[string]any{
		"checked_at_ms":        now.UnixMilli(),
		"action":               action,
		"trigger_kind":         triggerKind,
		"reason":               reason,
		"backup_quality_note":  backupQualityNote,
		"primary_healthy":      primaryHealthy,
		"consecutive_failures": newFailures,
		"threshold":            pol.Threshold,
		"interval_sec":         pol.IntervalSec,
	})
	return out, nil
}
