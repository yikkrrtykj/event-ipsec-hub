package storage

import (
	"path/filepath"
	"testing"
)

func TestStoreLifecycleMetricsEventsAndRetention(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "gateway.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Seeded alert rules present
	rules, err := st.ListAlertRules()
	if err != nil || len(rules) < 5 {
		t.Fatalf("expected seeded alert rules, got len=%d err=%v", len(rules), err)
	}

	// Profile save + revision + activate
	if err := st.SaveProfile(ProfileRecord{
		ID:          "esports-spring",
		Name:        "Spring Finals",
		YAMLContent: "schema_version: '2.0'\n",
		SHA256:      "abc123",
		HubRole:     "primary",
	}, "ops-lead", "initial import"); err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	if err := st.SetActiveProfile("esports-spring"); err != nil {
		t.Fatalf("SetActiveProfile: %v", err)
	}
	p, err := st.GetProfile("esports-spring")
	if err != nil || p == nil || !p.Active {
		t.Fatalf("expected active profile, got %+v err=%v", p, err)
	}
	revs, err := st.ListRevisions("esports-spring", 10)
	if err != nil || len(revs) != 1 || revs[0].Operator != "ops-lead" {
		t.Fatalf("unexpected revisions: %+v err=%v", revs, err)
	}

	// Synchronized metrics + timeline events + retention pruning
	if err := st.InsertMetricSample(MetricSample{
		TsMs: 1000, SiteID: "ob-venue-1", L1OuterState: 1, L1OuterRTTMs: 28.5,
		L2IKEState: 1, L2ChildState: 1, L4UDPState: 1, L4UDPRTTMs: 31.2,
		RootCause: "VPN_HEALTHY_APP_SUSPECT",
	}); err != nil {
		t.Fatalf("InsertMetricSample 1: %v", err)
	}
	if err := st.InsertMetricSample(MetricSample{
		TsMs: 5000, SiteID: "ob-venue-1", L1OuterState: 0, L1OuterLoss: 1.0,
		L2IKEState: 0, L2ChildState: 0, L4UDPState: 0, L4UDPLoss: 1.0,
		RootCause: "ISP_OUTER_DEGRADED",
	}); err != nil {
		t.Fatalf("InsertMetricSample 2: %v", err)
	}
	if err := st.InsertTimelineEvent(TimelineEvent{
		TsMs: 4950, Layer: "L2_IPSEC", Category: "IKE_DOWN", Severity: "critical",
		SiteID: "ob-venue-1", Title: "IKE SA down after DPD timeout",
	}); err != nil {
		t.Fatalf("InsertTimelineEvent: %v", err)
	}

	samples, err := st.QueryMetricSamples("ob-venue-1", 0, 10000, 100)
	if err != nil || len(samples) != 2 || samples[1].RootCause != "ISP_OUTER_DEGRADED" {
		t.Fatalf("unexpected metric samples: %+v err=%v", samples, err)
	}
	events, err := st.QueryTimelineEvents("ob-venue-1", 0, 10000, 100)
	if err != nil || len(events) != 1 || events[0].Category != "IKE_DOWN" {
		t.Fatalf("unexpected timeline events: %+v err=%v", events, err)
	}

	deleted, err := st.PruneOlderThan(2000)
	if err != nil || deleted != 1 {
		t.Fatalf("expected 1 old metric pruned, got %d err=%v", deleted, err)
	}

	// Audit + KV + User
	if err := st.RecordAudit("ops-lead", "203.0.113.5", "export_psk_plaintext", "ob-venue-1", "PASS", map[string]any{"format": "tencent-json"}); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	logs, err := st.QueryAuditLogs(10)
	if err != nil || len(logs) != 1 || logs[0].Action != "export_psk_plaintext" {
		t.Fatalf("unexpected audit logs: %+v err=%v", logs, err)
	}
	if err := st.SetKV("retention_days", "14"); err != nil {
		t.Fatalf("SetKV: %v", err)
	}
	if v, ok, err := st.GetKV("retention_days"); err != nil || !ok || v != "14" {
		t.Fatalf("unexpected GetKV: v=%q ok=%v err=%v", v, ok, err)
	}

	// Active profile lookup, secret lookup, batch insert, latest-by-site, downsampled timeline, recent events
	act, err := st.GetActiveProfile()
	if err != nil || act == nil || act.ID != "esports-spring" {
		t.Fatalf("expected GetActiveProfile=esports-spring, got %+v err=%v", act, err)
	}
	if err := st.UpsertSecretMeta(SecretMeta{Ref: "file:/etc/ipsecvpn/secrets/venue1.psk", SiteID: "venue-1", SHA256: "deadbeef"}); err != nil {
		t.Fatalf("UpsertSecretMeta: %v", err)
	}
	if sm, err := st.FindSecretMetaBySite("venue-1"); err != nil || sm == nil || sm.SHA256 != "deadbeef" {
		t.Fatalf("FindSecretMetaBySite failed: %+v err=%v", sm, err)
	}

	batch := make([]MetricSample, 0, 12)
	for i := 0; i < 10; i++ {
		stVal, rtt, rc := 1, 15.0+float64(i), "HEALTHY"
		if i == 4 {
			stVal, rtt, rc = 0, 120.0, "TUNNEL_DOWN"
		}
		batch = append(batch, MetricSample{
			TsMs: int64(10000 + i*1000), SiteID: "venue-a", L1OuterState: 1, L1OuterRTTMs: 10,
			L2IKEState: 1, L2ChildState: 1, L4UDPState: stVal, L4UDPRTTMs: rtt, L4UDPLoss: float64(1-stVal) * 0.5,
			RootCause: rc,
		})
	}
	batch = append(batch,
		MetricSample{TsMs: 11000, SiteID: "venue-b", L1OuterState: 1, L2IKEState: 1, L2ChildState: 1, L4UDPState: 1, L4UDPRTTMs: 22, RootCause: "HEALTHY"},
		MetricSample{TsMs: 19000, SiteID: "venue-b", L1OuterState: 1, L2IKEState: 1, L2ChildState: 1, L4UDPState: 1, L4UDPRTTMs: 25, RootCause: "HEALTHY"},
	)
	if err := st.InsertMetricSamplesBatch(batch); err != nil {
		t.Fatalf("InsertMetricSamplesBatch: %v", err)
	}
	latest, err := st.LatestMetricSamplesBySite("", 9000, 20000)
	if err != nil || len(latest) != 2 || latest[0].SiteID != "venue-a" || latest[0].TsMs != 19000 || latest[1].TsMs != 19000 {
		t.Fatalf("unexpected LatestMetricSamplesBySite: %+v err=%v", latest, err)
	}
	downsampled, err := st.QueryTimelineSamples("venue-a", 10000, 19000, 3)
	if err != nil || len(downsampled) < 2 || len(downsampled) > 4 {
		t.Fatalf("expected downsampled points, got len=%d err=%v", len(downsampled), err)
	}
	sawDown := false
	for _, pt := range downsampled {
		if pt.L4UDPState == 0 && pt.RootCause == "TUNNEL_DOWN" && pt.L4UDPRTTMs >= 120 {
			sawDown = true
		}
	}
	if !sawDown {
		t.Fatalf("downsampled timeline lost worst state/spike: %+v", downsampled)
	}

	_ = st.InsertTimelineEvent(TimelineEvent{TsMs: 20001, Layer: "OPS", Category: "A", Severity: "info", SiteID: "venue-a", Title: "old"})
	_ = st.InsertTimelineEvent(TimelineEvent{TsMs: 20002, Layer: "OPS", Category: "B", Severity: "warning", SiteID: "venue-a", Title: "new"})
	recent, err := st.QueryRecentTimelineEvents("venue-a", 20000, 21000, 1)
	if err != nil || len(recent) != 1 || recent[0].Title != "new" {
		t.Fatalf("QueryRecentTimelineEvents should return newest item, got %+v err=%v", recent, err)
	}
}
