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
	enabled, sec, _, _ := effectiveAutoFailover(cfg)
	if !enabled {
		return 10 * time.Second
	}
	return time.Duration(sec) * time.Second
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
	autoEnabled, intervalSec, threshold, applyGate := effectiveAutoFailover(peerCfg)
	if !autoEnabled || strings.TrimSpace(peerCfg.PeerURL) == "" || len(peerCfg.SharedToken) < 32 {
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

	local := s.buildLocalPeerStatus(ctx)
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

	primaryHealthy := local.AgentOnline && local.OnlineTunnels == local.TotalTunnels
	reason := ""
	if !local.AgentOnline {
		reason = "auto_failover: local gateway agent offline"
	} else if !primaryHealthy {
		reason = fmt.Sprintf("auto_failover: primary tunnels degraded (%d/%d online)", local.OnlineTunnels, local.TotalTunnels)
	}

	backupHealthy := false
	var peerCheck *PeerCheckResult
	if !primaryHealthy && st.ConsecutivePrimaryFailures+1 >= threshold {
		check := s.queryPeerStatus(ctx, peerCfg)
		peerCheck = &check
		backupHealthy = check.Reachable && check.Peer != nil && check.Peer.HealthyForTakeover
	}

	s.failoverMu.Lock()
	ctrl, err := failover.NewController(s.cfg.FailoverStateFile, threshold, 180)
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
	waitSec := threshold * intervalSec

	switch action {
	case "SWITCH_TO_BACKUP":
		if applyGate && s.agent != nil {
			var gate map[string]any
			if gerr := s.agent.Call(ctx, rpc.MethodFailoverGate, rpc.FailoverGateParams{Locked: true, Operator: "auto_failover"}, &gate); gerr == nil {
				out["hub_gate"] = gate
			}
		}
		detBytes, _ := json.Marshal(map[string]any{
			"reason":       reason,
			"wait_sec":     waitSec,
			"threshold":    threshold,
			"interval_sec": intervalSec,
			"peer":         peerLabel,
			"apply_gate":   applyGate,
		})
		_ = s.store.InsertTimelineEvent(storage.TimelineEvent{
			TsMs:       now.UnixMilli(),
			Layer:      "FAILOVER",
			Category:   "AUTO_FAILOVER_TO_BACKUP",
			Severity:   "critical",
			Source:     "self_hosted_hub",
			Title:      fmt.Sprintf("主网关持续异常超 %d 秒，已自动切换并锁定备网关（%s）", waitSec, peerLabel),
			DetailJSON: string(detBytes),
			RootCause:  "IPSEC_SA_EVENT",
		})
		_ = s.store.RecordAudit("auto_failover", "127.0.0.1", "auto_failover_switch_backup", "hub", "PASS", map[string]any{
			"reason":     reason,
			"wait_sec":   waitSec,
			"apply_gate": applyGate,
			"peer_check": peerCheck,
		})
		if s.agent != nil {
			var nOut map[string]any
			_ = s.agent.Call(ctx, rpc.MethodNotifyFailover, rpc.NotifyFailoverParams{
				AlertName: "AutoFailoverToBackup",
				Severity:  "critical",
				RootCause: "IPSEC_SA_EVENT",
				Message:   fmt.Sprintf("主网关断线持续 %d 秒仍未恢复（%s），系统已确认备网关 %s 在线健康并自动切换锁定至备路，需恢复后人工确认回切。", waitSec, reason, peerLabel),
			}, &nOut)
		}

	case "ALERT_BOTH_UNHEALTHY":
		peerErr := "unknown"
		if peerCheck != nil && peerCheck.Error != "" {
			peerErr = peerCheck.Error
		} else if peerCheck != nil && peerCheck.Peer != nil {
			peerErr = fmt.Sprintf("peer tunnels %d/%d", peerCheck.Peer.OnlineTunnels, peerCheck.Peer.TotalTunnels)
		}
		detBytes, _ := json.Marshal(map[string]any{
			"reason":   reason,
			"peer":     peerLabel,
			"peer_err": peerErr,
		})
		_ = s.store.InsertTimelineEvent(storage.TimelineEvent{
			TsMs:       now.UnixMilli(),
			Layer:      "FAILOVER",
			Category:   "ALERT_BOTH_UNHEALTHY",
			Severity:   "critical",
			Source:     "self_hosted_hub",
			Title:      fmt.Sprintf("主路超时未恢复且备网关（%s）暂未就绪，已保留本端通道并转人工接管", peerLabel),
			DetailJSON: string(detBytes),
			RootCause:  "TUNNEL_BLACKHOLE_OR_ASYMMETRIC",
		})
		_ = s.store.RecordAudit("auto_failover", "127.0.0.1", "auto_failover_both_unhealthy", "hub", "STOP", map[string]any{
			"reason":     reason,
			"peer_check": peerCheck,
		})
		if s.agent != nil {
			var nOut map[string]any
			_ = s.agent.Call(ctx, rpc.MethodNotifyFailover, rpc.NotifyFailoverParams{
				AlertName: "BothPathsUnhealthy",
				Severity:  "critical",
				RootCause: "TUNNEL_BLACKHOLE_OR_ASYMMETRIC",
				Message:   fmt.Sprintf("主网关断线超时未恢复（%s），且备网关 %s 当前未就绪（%s）；系统未关闭主端通道，请立即人工排查。", reason, peerLabel, peerErr),
			}, &nOut)
		}
	}

	s.setLastAutoStatus(map[string]any{
		"checked_at_ms":        now.UnixMilli(),
		"action":               action,
		"primary_healthy":      primaryHealthy,
		"consecutive_failures": newFailures,
		"threshold":            threshold,
		"interval_sec":         intervalSec,
	})
	return out, nil
}
