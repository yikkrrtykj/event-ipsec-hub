package alert

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/storage"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/telemetry"
)

func TestFeishuValidationSigningAndRetryDelivery(t *testing.T) {
	if _, err := ValidateFeishuTarget("https://open.feishu.cn/open-apis/bot/v2/hook/abcdef0123456789abcdef01", false); err != nil {
		t.Fatalf("expected valid official feishu URL: %v", err)
	}
	if _, err := ValidateFeishuTarget("https://evil.example/hook/12345678901234567890", false); err == nil {
		t.Fatal("expected non-official feishu URL rejected")
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["sign"] == "" || body["msg_type"] != "interactive" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer srv.Close()

	retryCard := BuildTestFeishuCard("admin", "hub-01", "retry", time.Unix(1_700_000_000, 0))
	if err := DeliverFeishuCard(context.Background(), srv.Client(), srv.URL, []byte("secret-signing-key-123456"), retryCard); err != nil {
		t.Fatalf("DeliverFeishuCard should succeed on retry: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 attempts (1 retry), got %d", calls.Load())
	}

	// Verify rich interactive card delivery + header color mapping
	var gotCard map[string]any
	cardSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["msg_type"] != "interactive" || body["sign"] == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotCard, _ = body["card"].(map[string]any)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer cardSrv.Close()

	testCard := BuildTestFeishuCard("admin", "hub-01", "", time.Unix(1_700_000_000, 0))
	if err := DeliverFeishuCard(context.Background(), cardSrv.Client(), cardSrv.URL, []byte("secret-key"), testCard); err != nil {
		t.Fatalf("DeliverFeishuCard failed: %v", err)
	}
	hdr, _ := gotCard["header"].(map[string]any)
	if hdr["template"] != "blue" {
		t.Fatalf("expected blue header on test card, got %+v", hdr)
	}

	critCard := BuildAlertFeishuCard(storage.AlertHistoryRecord{
		AlertName: "IpsecChildDown", Status: "FIRING", Severity: "critical", SiteID: "venue-1", RootCause: "IPSEC_SA_EVENT",
	})
	if critCard["header"].(map[string]any)["template"] != "red" {
		t.Fatalf("expected red header on critical FIRING alert card")
	}
	recCard := BuildAlertFeishuCard(storage.AlertHistoryRecord{
		AlertName: "IpsecChildDown", Status: "RECOVERED", Severity: "info", SiteID: "venue-1", RootCause: "VPN_HEALTHY_APP_SUSPECT",
	})
	if recCard["header"].(map[string]any)["template"] != "green" {
		t.Fatalf("expected green header on RECOVERED alert card")
	}
}

func TestAlertEngineDedupAntiFalseRecoveryAndSourceTagging(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "alerts.db"))
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer st.Close()

	var sent []storage.AlertHistoryRecord
	eng := NewEngine(st, SenderFunc(func(_ context.Context, rec storage.AlertHistoryRecord) error {
		sent = append(sent, rec)
		return nil
	}), "self_hosted_hub")

	rules := []storage.AlertRule{
		{ID: "child_down", Name: "IpsecChildDown", Enabled: true, Severity: "critical", Metric: "l2_child_state", Threshold: 1, CooldownSeconds: 60},
	}

	t0 := time.Unix(1_700_000_000, 0).UTC()
	downSample := storage.MetricSample{
		TsMs: t0.UnixMilli(), EventID: "spring-2026", HubID: "hub-hk", SiteID: "ob-venue-1",
		L1Mode: "icmp", L1OuterState: telemetry.StateUp, L2IKEState: telemetry.StateUp, L2ChildState: telemetry.StateDown, L4UDPState: telemetry.StateDown,
	}
	diagDown := telemetry.Diagnose(downSample, nil)

	// 1. First failure -> FIRING
	out1 := eng.Evaluate(context.Background(), rules, downSample, diagDown, t0)
	if len(out1) != 1 || out1[0].Status != "FIRING" || !strings.Contains(out1[0].Message, "self_hosted_hub") || out1[0].RootCause != telemetry.CauseIPsecSAEvent {
		t.Fatalf("expected FIRING with root cause and source tag, got %+v", out1)
	}

	// 2. Repeated failure -> deduplicated (no spam)
	out2 := eng.Evaluate(context.Background(), rules, downSample, diagDown, t0.Add(15*time.Second))
	if len(out2) != 0 {
		t.Fatalf("expected dedup silence, got %+v", out2)
	}

	// 3. Observation becomes UNKNOWN -> DATA_UNAVAILABLE (NEVER false RECOVERED!)
	unkSample := downSample
	unkSample.L2ChildState = telemetry.StateUnknown
	diagUnk := telemetry.Diagnose(unkSample, nil)
	out3 := eng.Evaluate(context.Background(), rules, unkSample, diagUnk, t0.Add(30*time.Second))
	if len(out3) != 1 || out3[0].Status != "DATA_UNAVAILABLE" {
		t.Fatalf("UNKNOWN must emit DATA_UNAVAILABLE, never RECOVERED: %+v", out3)
	}

	// 4. Verified healthy -> RECOVERED
	okSample := downSample
	okSample.L2ChildState = telemetry.StateUp
	okSample.L4UDPState = telemetry.StateUp
	diagOK := telemetry.Diagnose(okSample, nil)
	out4 := eng.Evaluate(context.Background(), rules, okSample, diagOK, t0.Add(90*time.Second))
	if len(out4) != 1 || out4[0].Status != "RECOVERED" {
		t.Fatalf("expected RECOVERED after verified healthy, got %+v", out4)
	}

	hist, err := st.QueryAlertHistory(10)
	if err != nil || len(hist) != 3 {
		t.Fatalf("expected 3 persisted alert records, got %d err=%v", len(hist), err)
	}
}
