package alert

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/storage"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/telemetry"
)

// Sender delivers a formatted alert notification (e.g., Feishu or generic webhook).
type Sender interface {
	Send(ctx context.Context, rec storage.AlertHistoryRecord) error
}

type SenderFunc func(ctx context.Context, rec storage.AlertHistoryRecord) error

func (f SenderFunc) Send(ctx context.Context, rec storage.AlertHistoryRecord) error {
	return f(ctx, rec)
}

type firingState struct {
	Active      bool
	Unavailable bool
	StartedAt   time.Time
	LastSentAt  time.Time
}

// Engine evaluates built-in alert rules with dedup, cooldown, silence, source tagging,
// and strict anti-false-recovery semantics (UNKNOWN -> DATA_UNAVAILABLE, never RECOVERED).
type Engine struct {
	mu     sync.Mutex
	store  *storage.Store
	sender Sender
	source string // e.g. "self_hosted_hub" | "cloud_backup_vpn"
	state  map[string]*firingState
}

func NewEngine(store *storage.Store, sender Sender, source string) *Engine {
	if source == "" {
		source = "self_hosted_hub"
	}
	return &Engine{
		store:  store,
		sender: sender,
		source: source,
		state:  make(map[string]*firingState),
	}
}

func (e *Engine) SetSender(sender Sender) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sender = sender
}

type ruleVerdict int

const (
	verdictHealthy ruleVerdict = iota
	verdictFiring
	verdictUnknown
)

func evalState(val int, thresh float64) ruleVerdict {
	if val == telemetry.StateUnknown {
		return verdictUnknown
	}
	if float64(val) < thresh {
		return verdictFiring
	}
	return verdictHealthy
}

func evalMin(known bool, val, thresh float64) ruleVerdict {
	if !known {
		return verdictUnknown
	}
	if val >= thresh {
		return verdictFiring
	}
	return verdictHealthy
}

func evalMetric(rule storage.AlertRule, s storage.MetricSample) ruleVerdict {
	switch rule.Metric {
	case "l2_ike_state":
		return evalState(s.L2IKEState, rule.Threshold)
	case "l2_child_state":
		return evalState(s.L2ChildState, rule.Threshold)
	case "l4_udp_state":
		return evalState(s.L4UDPState, rule.Threshold)
	case "l1_outer_loss":
		return evalMin(s.L1Mode == "icmp" && s.L1OuterState != telemetry.StateUnknown, s.L1OuterLoss, rule.Threshold)
	case "l4_udp_loss":
		return evalMin(s.L4UDPState != telemetry.StateUnknown, s.L4UDPLoss, rule.Threshold)
	case "l3_xfrm_err_delta":
		return evalMin(s.L2ChildState != telemetry.StateUnknown, float64(s.L3XFRMErrDelta), rule.Threshold)
	case "l2_rekeys_10m":
		return evalMin(s.L2IKEState != telemetry.StateUnknown, float64(s.L2Rekeys10m), rule.Threshold)
	default:
		return verdictUnknown
	}
}

// Evaluate checks all enabled rules against one site sample + diagnosis and dispatches transitions.
func (e *Engine) Evaluate(ctx context.Context, rules []storage.AlertRule, sample storage.MetricSample, diag telemetry.DiagnosisResult, now time.Time) []storage.AlertHistoryRecord {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowMs := now.UnixMilli()

	e.mu.Lock()
	sender, store, source := e.sender, e.store, e.source
	var pending []storage.AlertHistoryRecord
	for _, rule := range rules {
		if !rule.Enabled || rule.SilencedUntilMs > nowMs {
			continue
		}
		fp := fmt.Sprintf("%s/%s/%s", rule.Name, sample.SiteID, source)
		st := e.state[fp]
		switch evalMetric(rule, sample) {
		case verdictFiring:
			if st == nil {
				st = &firingState{Active: true, StartedAt: now}
				e.state[fp] = st
			} else if st.Active && !st.Unavailable {
				// Already firing and still firing: avoid duplicate noise.
				continue
			} else {
				st.Active = true
				st.Unavailable = false
				if st.StartedAt.IsZero() {
					st.StartedAt = now
				}
			}
			st.LastSentAt = now
			pending = append(pending, buildHistoryRecord(source, fp, rule.Name, "FIRING", rule.Severity, sample, diag, now, now.Sub(st.StartedAt)))

		case verdictUnknown:
			// Anti-false-recovery invariant: UNKNOWN must NEVER trigger RECOVERED!
			if st != nil && st.Active && !st.Unavailable {
				st.Unavailable = true
				st.LastSentAt = now
				pending = append(pending, buildHistoryRecord(source, fp, rule.Name, "DATA_UNAVAILABLE", "warning", sample, diag, now, now.Sub(st.StartedAt)))
			}

		case verdictHealthy:
			if st != nil && st.Active {
				dur := now.Sub(st.StartedAt)
				delete(e.state, fp)
				pending = append(pending, buildHistoryRecord(source, fp, rule.Name, "RECOVERED", "info", sample, diag, now, dur))
			}
		}
	}
	e.mu.Unlock()

	for i := range pending {
		rec := &pending[i]
		if sender != nil {
			if err := sender.Send(ctx, *rec); err != nil {
				rec.Delivered = false
				rec.Error = err.Error()
			} else {
				rec.Delivered = true
			}
		}
		if store != nil {
			_ = store.RecordAlert(*rec)
			_ = store.InsertTimelineEvent(storage.TimelineEvent{
				TsMs:      nowMs,
				Layer:     "ALERT",
				Category:  rec.Status + "_" + rec.AlertName,
				Severity:  rec.Severity,
				SiteID:    sample.SiteID,
				Source:    source,
				Title:     fmt.Sprintf("%s %s (%s)", rec.Status, rec.AlertName, diag.Code),
				RootCause: diag.Code,
			})
		}
	}
	return pending
}

func buildHistoryRecord(source, fp, alertName, status, severity string, s storage.MetricSample, diag telemetry.DiagnosisResult, now time.Time, dur time.Duration) storage.AlertHistoryRecord {
	msg := fmt.Sprintf(
		"[%s] %s %s\n来源: %s | 赛事: %s | Hub: %s | 站点: %s\n时间: %s UTC / %s Asia/Shanghai\n持续: %d 秒\n根因定界: %s — %s",
		strings.ToUpper(severity),
		status,
		alertName,
		source,
		nonEmpty(s.EventID, "-"),
		nonEmpty(s.HubID, "-"),
		nonEmpty(s.SiteID, "-"),
		now.UTC().Format(time.RFC3339),
		now.In(beijingTZ).Format(time.RFC3339),
		max(0, int(dur.Seconds())),
		diag.Code,
		diag.SummaryZH,
	)
	return storage.AlertHistoryRecord{
		TsMs:        now.UnixMilli(),
		Fingerprint: fp,
		AlertName:   alertName,
		Status:      status,
		Severity:    severity,
		Source:      source,
		SiteID:      s.SiteID,
		RootCause:   diag.Code,
		Message:     msg,
	}
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
