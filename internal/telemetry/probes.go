package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/strongswan/govici/vici"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/host"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/sa"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/storage"
)

var (
	pingLossRE = regexp.MustCompile(`(\d+(?:\.\d+)?)%\s+packet loss`)
	pingRttRE  = regexp.MustCompile(`=\s*([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))?\s*ms`)
)

// PingStats holds parsed Linux iputils ping RTT statistics (ms) and loss ratio (0.0..1.0).
type PingStats struct {
	OK     bool
	MinMs  float64
	AvgMs  float64
	MaxMs  float64
	MdevMs float64
	Loss   float64
}

// ParsePingStats extracts RTT min/avg/max/mdev and packet loss ratio from Linux iputils ping output.
func ParsePingStats(output string) PingStats {
	lm := pingLossRE.FindStringSubmatch(output)
	if lm == nil {
		return PingStats{Loss: 1.0}
	}
	pct, err := strconv.ParseFloat(lm[1], 64)
	if err != nil {
		return PingStats{Loss: 1.0}
	}
	st := PingStats{OK: true, Loss: pct / 100.0}
	if rm := pingRttRE.FindStringSubmatch(output); rm != nil {
		st.MinMs, _ = strconv.ParseFloat(rm[1], 64)
		st.AvgMs, _ = strconv.ParseFloat(rm[2], 64)
		st.MaxMs, _ = strconv.ParseFloat(rm[3], 64)
		if len(rm) > 4 && rm[4] != "" {
			st.MdevMs, _ = strconv.ParseFloat(rm[4], 64)
		}
	}
	return st
}

// ParsePingOutput extracts loss ratio (0.0..1.0) and average RTT (ms) from Linux iputils ping output.
func ParsePingOutput(output string) (rttMs float64, loss float64, ok bool) {
	st := ParsePingStats(output)
	return st.AvgMs, st.Loss, st.OK
}

// RunPing executes bounded iputils ping against target IPv4 (optionally bound to sourceIP).
func RunPing(ctx context.Context, target, sourceIP string, count int, quiet bool) (stats PingStats, rawOut, addrStr, mode string) {
	addr, err := netip.ParseAddr(target)
	if err != nil || !addr.Is4() {
		return PingStats{Loss: 1.0}, "", "", "disabled"
	}
	addrStr = addr.String()
	if count < 1 || count > 5 {
		count = 3
	}
	if runtime.GOOS != "linux" {
		return PingStats{Loss: 1.0}, "", addrStr, "disabled"
	}
	args := []string{"-n"}
	if quiet {
		args = append(args, "-q")
	}
	args = append(args, "-c", strconv.Itoa(count), "-W", "1", "-i", "0.2")
	if sourceIP != "" {
		if src, err := netip.ParseAddr(sourceIP); err == nil && src.Is4() {
			args = append(args, "-I", src.String())
		}
	}
	args = append(args, addrStr)

	cctx, cancel := context.WithTimeout(ctx, time.Duration(count+2)*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(cctx, "ping", args...).CombinedOutput()
	rawOut = string(out)
	return ParsePingStats(rawOut), rawOut, addrStr, "icmp"
}

// OuterProbeResult captures Layer 1 (WAN/ISP underlay) latency and loss.
type OuterProbeResult struct {
	Mode   string  `json:"mode"` // icmp | dpd_fallback | disabled
	State  int     `json:"state"`
	RTTMs  float64 `json:"rtt_ms"`
	Loss   float64 `json:"loss"`
	Target string  `json:"target,omitempty"`
}

// ProbeOuter runs a bounded Layer 1 ICMP probe bound to sourceIP/interface.
// If disabled is true (e.g. remote firewall blocks WAN ICMP), returns dpd_fallback/UNKNOWN safely.
func ProbeOuter(ctx context.Context, target, sourceIP string, count int, disabled bool) OuterProbeResult {
	if disabled || target == "" {
		return OuterProbeResult{Mode: "dpd_fallback", State: StateUnknown, Target: target}
	}
	st, _, addrStr, mode := RunPing(ctx, target, sourceIP, count, true)
	if mode == "disabled" {
		return OuterProbeResult{Mode: "disabled", State: StateUnknown, Target: addrStr}
	}
	if !st.OK || st.Loss >= 1.0 {
		return OuterProbeResult{Mode: "icmp", State: StateDown, Loss: 1.0, Target: addrStr}
	}
	return OuterProbeResult{Mode: "icmp", State: StateUp, RTTMs: st.AvgMs, Loss: st.Loss, Target: addrStr}
}

// InnerProbeResult captures Layer 4 (end-to-end encrypted LAN) probe metrics.
type InnerProbeResult struct {
	State int
	RTTMs float64
	P95Ms float64
	Loss  float64
}

// ProbeInner runs one bounded Layer 4 probe (icmp or authenticated udp_echo) across an established tunnel.
func ProbeInner(ctx context.Context, protocol, target string, port int, localSource, keyFile string) InnerProbeResult {
	if target == "" {
		return InnerProbeResult{State: StateUnknown}
	}
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "icmp":
		st, _, _, mode := RunPing(ctx, target, localSource, 3, true)
		if mode == "disabled" {
			return InnerProbeResult{State: StateUnknown}
		}
		if !st.OK || st.Loss >= 1.0 {
			return InnerProbeResult{State: StateDown, Loss: 1.0}
		}
		return InnerProbeResult{
			State: StateUp,
			RTTMs: st.AvgMs,
			P95Ms: max(st.MaxMs, st.AvgMs),
			Loss:  st.Loss,
		}
	case "udp_echo":
		if keyFile == "" {
			keyFile = "/etc/ipsecvpn/secrets/monitor-probe"
		}
		key, err := os.ReadFile(keyFile)
		if err != nil || len(key) != 32 || port < 1024 || port >= 65535 || localSource == "" {
			return InnerProbeResult{State: StateUnknown}
		}
		localAddr, err := ValidateLANEndpoint(localSource, 41501)
		if err != nil {
			return InnerProbeResult{State: StateUnknown}
		}
		peerAddr, err := ValidateLANEndpoint(target, port)
		if err != nil {
			return InnerProbeResult{State: StateUnknown}
		}
		receipts, err := ProbeUDP(ctx, key, localAddr, peerAddr, 3, 500*time.Millisecond)
		if err != nil || len(receipts) == 0 {
			return InnerProbeResult{State: StateDown, Loss: 1.0}
		}
		var okRtts []float64
		for _, r := range receipts {
			if r.RTT != nil {
				okRtts = append(okRtts, *r.RTT*1000.0)
			}
		}
		loss := float64(len(receipts)-len(okRtts)) / float64(len(receipts))
		if len(okRtts) == 0 {
			return InnerProbeResult{State: StateDown, Loss: 1.0}
		}
		var sum, maxRtt float64
		for _, v := range okRtts {
			sum += v
			if v > maxRtt {
				maxRtt = v
			}
		}
		return InnerProbeResult{
			State: StateUp,
			RTTMs: sum / float64(len(okRtts)),
			P95Ms: maxRtt,
			Loss:  loss,
		}
	default:
		return InnerProbeResult{State: StateUnknown}
	}
}

// ParseXFRMStat parses Linux `/proc/net/xfrm_stat` counters into a map.
func ParseXFRMStat(content string) map[string]uint64 {
	res := make(map[string]uint64)
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				res[fields[0]] = v
			}
		}
	}
	return res
}

// ReadXFRMStat reads `/proc/net/xfrm_stat` on Linux; returns empty map on non-Linux.
func ReadXFRMStat() map[string]uint64 {
	raw, err := os.ReadFile("/proc/net/xfrm_stat")
	if err != nil {
		return map[string]uint64{}
	}
	return ParseXFRMStat(string(raw))
}

// XFRMErrorDelta sums positive increments across kernel XFRM error counters between two snapshots.
func XFRMErrorDelta(prev, cur map[string]uint64) uint64 {
	if len(prev) == 0 || len(cur) == 0 {
		return 0
	}
	var total uint64
	for k, cv := range cur {
		if !strings.HasPrefix(k, "Xfrm") {
			continue
		}
		if pv, ok := prev[k]; ok && cv > pv {
			total += cv - pv
		}
	}
	return total
}

// SumNFTDropCounters sums packet counters on drop rules inside the project's nftables JSON ruleset.
func SumNFTDropCounters(ownedNFT []map[string]any) uint64 {
	var total uint64
	for _, item := range ownedNFT {
		rule, ok := item["rule"].(map[string]any)
		if !ok {
			continue
		}
		exprs, _ := rule["expr"].([]any)
		isDrop := false
		var pkts uint64
		for _, e := range exprs {
			em, _ := e.(map[string]any)
			if _, ok := em["drop"]; ok {
				isDrop = true
			}
			if cnt, ok := em["counter"].(map[string]any); ok {
				if p, err := strconv.ParseUint(fmt.Sprint(cnt["packets"]), 10, 64); err == nil {
					pkts = p
				}
			}
		}
		if isDrop {
			total += pkts
		}
	}
	return total
}

// WatchVICIEvents subscribes to real-time strongSwan VICI events (ike-updown, child-updown,
// ike-rekey, child-rekey) and invokes onEvent with millisecond UTC TimelineEvent entries.
// siteLookup is evaluated on every event so profile reloads take effect without restarting the stream.
func WatchVICIEvents(ctx context.Context, pid int, siteLookup func(connName string) string, onEvent func(storage.TimelineEvent)) error {
	sess, err := sa.OpenSession(pid, host.VICIPath)
	if err != nil {
		return err
	}
	defer sess.Close()

	evCh := make(chan vici.Event, 64)
	sess.NotifyEvents(evCh)
	defer sess.StopEvents(evCh)

	if err := sess.Subscribe("ike-updown", "child-updown", "ike-rekey", "child-rekey"); err != nil {
		return err
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-evCh:
			if !ok {
				return nil
			}
			m := sa.MessageToMap(ev.Message)
			te := convertVICIEventWithLookup(ev.Name, m, siteLookup, time.Now().UnixMilli())
			if onEvent != nil {
				onEvent(te)
			}
		}
	}
}

// ConvertVICIEvent normalizes a raw VICI event payload into a TimelineEvent for synced charts & alerts.
func ConvertVICIEvent(eventName string, payload map[string]any, connToSite map[string]string, tsMs int64) storage.TimelineEvent {
	return convertVICIEventWithLookup(eventName, payload, func(name string) string { return connToSite[name] }, tsMs)
}

func convertVICIEventWithLookup(eventName string, payload map[string]any, siteLookup func(string) string, tsMs int64) storage.TimelineEvent {
	up := fmt.Sprint(payload["up"]) == "yes"
	siteID := ""
	connName := ""
	for _, k := range slices.Sorted(maps.Keys(payload)) {
		if k == "up" {
			continue
		}
		if connName == "" {
			connName = k
		}
		if siteLookup != nil {
			if mapped := siteLookup(k); mapped != "" {
				connName = k
				siteID = mapped
				break
			}
		}
	}
	category := strings.ToUpper(strings.ReplaceAll(eventName, "-", "_"))
	severity := "info"
	title := fmt.Sprintf("VICI %s (%s)", eventName, connName)
	switch eventName {
	case "ike-updown":
		if up {
			category = "IKE_UP"
			title = fmt.Sprintf("IKE SA established (%s)", connName)
		} else {
			category = "IKE_DOWN"
			severity = "critical"
			title = fmt.Sprintf("IKE SA down (%s)", connName)
		}
	case "child-updown":
		if up {
			category = "CHILD_UP"
			title = fmt.Sprintf("CHILD SA installed (%s)", connName)
		} else {
			category = "CHILD_DOWN"
			severity = "critical"
			title = fmt.Sprintf("CHILD SA down (%s)", connName)
		}
	case "ike-rekey":
		category = "IKE_REKEY"
		severity = "warning"
		title = fmt.Sprintf("IKE SA rekeyed (%s)", connName)
	case "child-rekey":
		category = "CHILD_REKEY"
		severity = "info"
		title = fmt.Sprintf("CHILD SA rekeyed (%s)", connName)
	}
	detailRaw, _ := json.Marshal(payload)
	return storage.TimelineEvent{
		TsMs:       tsMs,
		Layer:      "L2_IPSEC",
		Category:   category,
		Severity:   severity,
		SiteID:     siteID,
		LinkID:     connName,
		Source:     "self_hosted_hub",
		Title:      title,
		DetailJSON: string(detailRaw),
	}
}
