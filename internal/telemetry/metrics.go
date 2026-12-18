package telemetry

import (
	"fmt"
	"strings"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/storage"
)

const MetricPrefix = "event_ipsec_"

// RenderPrometheusMetrics renders backward-compatible V3 `event_ipsec_*` metrics
// plus V4 Layer 1/Layer 3/root-cause gauges for optional external Prometheus scraping.
func RenderPrometheusMetrics(collectorHealthy bool, reasonCode string, samples []storage.MetricSample) string {
	var b strings.Builder
	writeGauge := func(name, help string, rows [][2]string) {
		full := MetricPrefix + name
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", full, help, full)
		for _, r := range rows {
			if r[0] == "" {
				fmt.Fprintf(&b, "%s %s\n", full, r[1])
			} else {
				fmt.Fprintf(&b, "%s{%s} %s\n", full, r[0], r[1])
			}
		}
	}

	healthyInt := "0"
	if collectorHealthy {
		healthyInt = "1"
	}
	writeGauge("collector_healthy", "Whether the current ownership snapshot is valid.", [][2]string{{"", healthyInt}})
	if reasonCode == "" {
		reasonCode = "READY"
	}
	writeGauge("observation_reason", "Bounded current observation reason.", [][2]string{{fmt.Sprintf(`reason_code="%s"`, escLabel(reasonCode)), "1"}})

	var lastSuccessMs int64
	bases := make([]string, len(samples))
	for i, s := range samples {
		if s.TsMs > lastSuccessMs {
			lastSuccessMs = s.TsMs
		}
		bases[i] = fmt.Sprintf(`event_id="%s",hub_id="%s",site_id="%s"`, escLabel(s.EventID), escLabel(s.HubID), escLabel(s.SiteID))
	}
	if lastSuccessMs > 0 {
		writeGauge("collector_last_success_timestamp_seconds", "Unix timestamp of the latest valid telemetry sample.", [][2]string{{"", fmt.Sprintf("%.3f", float64(lastSuccessMs)/1000.0)}})
	}

	type gaugeSpec struct {
		name  string
		help  string
		label func(i int, s storage.MetricSample) string
		val   func(s storage.MetricSample) string
	}
	siteLabel := func(i int, _ storage.MetricSample) string { return bases[i] }
	specs := []gaugeSpec{
		{"site_ike_state", "Verified IKE SA state, -1 unknown.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%d", s.L2IKEState) }},
		{"site_child_state", "Verified CHILD SA state, -1 unknown.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%d", s.L2ChildState) }},
		{"site_rekeys_in_window", "Observed SA generation changes in the last ten minutes.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%d", s.L2Rekeys10m) }},
		{"site_outer_state", "Layer 1 outer WAN reachability, -1 unknown.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%d", s.L1OuterState) }},
		{"site_outer_rtt_seconds", "Layer 1 outer WAN RTT in seconds.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%.6f", s.L1OuterRTTMs/1000.0) }},
		{"site_outer_loss_ratio", "Layer 1 outer WAN packet loss ratio.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%.4f", s.L1OuterLoss) }},
		{"site_sa_rx_bytes", "Current CHILD SA RX bytes.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%d", s.L3RxBytes) }},
		{"site_sa_tx_bytes", "Current CHILD SA TX bytes.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%d", s.L3TxBytes) }},
		{"site_xfrm_error_delta", "Kernel /proc/net/xfrm_stat error increment in last sample window.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%d", s.L3XFRMErrDelta) }},
		{"site_nft_drop_delta", "Project nftables drop increment in last sample window.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%d", s.L3NFTDropDelta) }},
		{"path_state", "Layer 4 cross-tunnel UDP echo state, -1 unknown.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%d", s.L4UDPState) }},
		{"path_rtt_seconds", "Layer 4 cross-tunnel UDP RTT in seconds.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%.6f", s.L4UDPRTTMs/1000.0) }},
		{"path_probe_loss_ratio", "Layer 4 cross-tunnel UDP loss ratio.", siteLabel, func(s storage.MetricSample) string { return fmt.Sprintf("%.4f", s.L4UDPLoss) }},
		{"site_root_cause_info", "Deterministic 4-layer root cause classification.", func(i int, s storage.MetricSample) string { return fmt.Sprintf(`%s,root_cause="%s"`, bases[i], escLabel(s.RootCause)) }, func(storage.MetricSample) string { return "1" }},
	}
	for _, sp := range specs {
		rows := make([][2]string, len(samples))
		for i, s := range samples {
			rows[i] = [2]string{sp.label(i, s), sp.val(s)}
		}
		writeGauge(sp.name, sp.help, rows)
	}
	return b.String()
}

func escLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return strings.ReplaceAll(v, "\n", `\n`)
}
