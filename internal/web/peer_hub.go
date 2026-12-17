package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"context"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/failover"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/profile"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/rpc"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/storage"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/telemetry"
)

const peerTokenHeader = "X-IPsecVPN-Peer-Token"

// PeerHubConfig persists optional dual-hub pairing settings under /var/lib/ipsecvpn-web/peer-hub.json.
type PeerHubConfig struct {
	Enabled                    bool    `json:"enabled"`
	PeerName                   string  `json:"peer_name"`
	PeerURL                    string  `json:"peer_url"`
	SharedToken                string  `json:"shared_token"`
	AllowInsecureTLS           bool    `json:"allow_insecure_tls"`
	PinnedCertSHA256           string  `json:"pinned_cert_sha256,omitempty"`
	AutoFailoverEnabled        bool    `json:"auto_failover_enabled"`
	AutoFailoverInterval       int     `json:"auto_failover_interval_sec"`
	AutoFailoverThreshold      int     `json:"auto_failover_threshold"`
	AutoFailoverApplyGate      *bool   `json:"auto_failover_apply_gate,omitempty"`
	AutoFailoverDegradeEnabled *bool   `json:"auto_failover_degrade_enabled,omitempty"`
	AutoFailoverMaxLossPct     float64 `json:"auto_failover_max_loss_pct,omitempty"`
	AutoFailoverMaxRTTMs       float64 `json:"auto_failover_max_rtt_ms,omitempty"`
	AutoFailoverMaxJitterMs    float64 `json:"auto_failover_max_jitter_ms,omitempty"`
	UpdatedAt                  int64   `json:"updated_at"`
}

// AutoFailoverPolicy holds normalized, clamped parameters for the auto-failover watcher.
type AutoFailoverPolicy struct {
	Enabled        bool
	IntervalSec    int
	Threshold      int
	ApplyGate      bool
	DegradeEnabled bool
	MaxLossPct     float64
	MaxRTTMs       float64
	MaxJitterMs    float64
}

func effectiveAutoFailoverPolicy(cfg PeerHubConfig) AutoFailoverPolicy {
	intervalSec := cfg.AutoFailoverInterval
	if intervalSec <= 0 {
		intervalSec = 10
	} else if intervalSec < 5 {
		intervalSec = 5
	} else if intervalSec > 60 {
		intervalSec = 60
	}
	threshold := cfg.AutoFailoverThreshold
	if threshold <= 0 {
		threshold = 3
	} else if threshold < 2 {
		threshold = 2
	} else if threshold > 20 {
		threshold = 20
	}
	applyGate := true
	if cfg.AutoFailoverApplyGate != nil {
		applyGate = *cfg.AutoFailoverApplyGate
	}
	degradeEnabled := true
	if cfg.AutoFailoverDegradeEnabled != nil {
		degradeEnabled = *cfg.AutoFailoverDegradeEnabled
	}
	maxLoss := cfg.AutoFailoverMaxLossPct
	if maxLoss <= 0 {
		maxLoss = 15
	} else if maxLoss < 5 {
		maxLoss = 5
	} else if maxLoss > 80 {
		maxLoss = 80
	}
	maxRTT := cfg.AutoFailoverMaxRTTMs
	if maxRTT <= 0 {
		maxRTT = 200
	} else if maxRTT < 50 {
		maxRTT = 50
	} else if maxRTT > 2000 {
		maxRTT = 2000
	}
	maxJitter := cfg.AutoFailoverMaxJitterMs
	if maxJitter <= 0 {
		maxJitter = 60
	} else if maxJitter < 15 {
		maxJitter = 15
	} else if maxJitter > 500 {
		maxJitter = 500
	}
	return AutoFailoverPolicy{
		Enabled:        cfg.Enabled && cfg.AutoFailoverEnabled,
		IntervalSec:    intervalSec,
		Threshold:      threshold,
		ApplyGate:      applyGate,
		DegradeEnabled: degradeEnabled,
		MaxLossPct:     maxLoss,
		MaxRTTMs:       maxRTT,
		MaxJitterMs:    maxJitter,
	}
}

func effectiveAutoFailover(cfg PeerHubConfig) (enabled bool, intervalSec int, threshold int, applyGate bool) {
	pol := effectiveAutoFailoverPolicy(cfg)
	return pol.Enabled, pol.IntervalSec, pol.Threshold, pol.ApplyGate
}

type PeerSiteSummary struct {
	SiteID            string  `json:"site_id"`
	DisplayName       string  `json:"display_name"`
	PeerPublicIP      string  `json:"peer_public_ip"`
	L1OuterState      int     `json:"l1_outer_state"`
	L2IKEState        int     `json:"l2_ike_state"`
	L2ChildState      int     `json:"l2_child_state"`
	L4UDPState        int     `json:"l4_udp_state"`
	L1OuterRTTMs      float64 `json:"l1_outer_rtt_ms"`
	L1OuterLoss       float64 `json:"l1_outer_loss"`
	L4UDPRTTMs        float64 `json:"l4_udp_rtt_ms"`
	L4UDPP95Ms        float64 `json:"l4_udp_p95_ms"`
	L4UDPLoss         float64 `json:"l4_udp_loss"`
	L4UDPJitterMs     float64 `json:"l4_udp_jitter_ms"`
	SampleAgeMs       int64   `json:"sample_age_ms"`
	DiagnosisCode     string  `json:"diagnosis_code"`
	DiagnosisSeverity string  `json:"diagnosis_severity"`
}

type PeerStatusPayload struct {
	Status              string            `json:"status"`
	HubRole             string            `json:"hub_role"`
	FailoverMode        string            `json:"failover_mode"`
	ActivePath          string            `json:"active_path"`
	ActiveProfileID     string            `json:"active_profile_id"`
	ActiveProfileSHA256 string            `json:"active_profile_sha256"`
	HubPublicIP         string            `json:"hub_public_ip"`
	CollectError        string            `json:"collect_error"`
	AgentOnline         bool              `json:"agent_online"`
	HealthyForTakeover  bool              `json:"healthy_for_takeover"`
	TotalTunnels        int               `json:"total_tunnels"`
	OnlineTunnels       int               `json:"online_tunnels"`
	Sites               []PeerSiteSummary `json:"sites"`
	CheckedAtMs         int64             `json:"checked_at_ms"`
}

type PeerCheckResult struct {
	Configured     bool               `json:"configured"`
	Enabled        bool               `json:"enabled"`
	Reachable      bool               `json:"reachable"`
	PeerName       string             `json:"peer_name"`
	PeerURL        string             `json:"peer_url"`
	PeerCertSHA256 string             `json:"peer_cert_sha256,omitempty"`
	Error          string             `json:"error,omitempty"`
	LatencyMs      int64              `json:"latency_ms"`
	Peer           *PeerStatusPayload `json:"peer,omitempty"`
}

func (s *Server) peerHubConfigPath() string {
	dir := filepath.Dir(s.cfg.FailoverStateFile)
	if dir == "" || dir == "." {
		dir = "."
	}
	return filepath.Join(dir, "peer-hub.json")
}

func (s *Server) loadPeerHubConfig() (PeerHubConfig, error) {
	p := s.peerHubConfigPath()
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return PeerHubConfig{AllowInsecureTLS: true}, nil
		}
		return PeerHubConfig{}, err
	}
	var cfg PeerHubConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return PeerHubConfig{}, err
	}
	return cfg, nil
}

func (s *Server) savePeerHubConfig(cfg PeerHubConfig) error {
	p := s.peerHubConfigPath()
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", p, time.Now().UnixNano())
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func maskToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return ""
	}
	if len(tok) <= 12 {
		return "****"
	}
	return tok[:6] + "****" + tok[len(tok)-4:]
}

func validatePeerURL(raw string, allowLocal bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("Peer gateway URL is required.")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("Invalid peer URL: %v", err)
	}
	if u.User != nil {
		return "", errors.New("Peer URL must not contain embedded credentials.")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowLocal && scheme == "http") {
		return "", errors.New("Peer URL must use https:// (encrypted transport required).")
	}
	host := u.Hostname()
	if host == "" || u.Host == "" {
		return "", errors.New("Peer URL must specify a host.")
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("Peer URL contains an invalid port.")
		}
	}
	if !allowLocal {
		lh := strings.ToLower(host)
		if lh == "localhost" || strings.HasSuffix(lh, ".localhost") {
			return "", errors.New("Peer URL cannot point to localhost.")
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
				return "", errors.New("Peer URL cannot target loopback or link-local metadata addresses.")
			}
		}
	}
	return fmt.Sprintf("%s://%s", scheme, u.Host), nil
}

func normalizeHexSHA256(raw string) (string, error) {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	cleaned = strings.ReplaceAll(cleaned, ":", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	if cleaned == "" {
		return "", nil
	}
	if len(cleaned) != 64 {
		return "", errors.New("TLS SHA-256 fingerprint must be 64 hexadecimal characters.")
	}
	if _, err := hex.DecodeString(cleaned); err != nil {
		return "", errors.New("TLS SHA-256 fingerprint must be valid hexadecimal.")
	}
	return cleaned, nil
}

func (s *Server) localCertSHA256() string {
	if s.cfg.CertPath == "" {
		return ""
	}
	raw, err := os.ReadFile(s.cfg.CertPath)
	if err != nil {
		return ""
	}
	for {
		block, rest := pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" && len(block.Bytes) > 0 {
			sum := sha256.Sum256(block.Bytes)
			return hex.EncodeToString(sum[:])
		}
		raw = rest
	}
	return ""
}

func generatePeerTokenHex() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func buildPeerHTTPClient(cfg PeerHubConfig, timeout time.Duration) (*http.Client, *string) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var observedFP string
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	switch {
	case cfg.PinnedCertSHA256 != "":
		// Self-signed hub certs cannot rely on system CAs, so pin the exact leaf SHA-256 here.
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("peer presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			fp := hex.EncodeToString(sum[:])
			observedFP = fp
			if subtle.ConstantTimeCompare([]byte(fp), []byte(cfg.PinnedCertSHA256)) != 1 {
				return errors.New("peer TLS certificate fingerprint mismatch")
			}
			return nil
		}
	case cfg.AllowInsecureTLS:
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) > 0 {
				sum := sha256.Sum256(rawCerts[0])
				observedFP = hex.EncodeToString(sum[:])
			}
			return nil
		}
	default:
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
				observedFP = hex.EncodeToString(sum[:])
			}
			return nil
		}
	}

	tr := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Never follow redirects so X-IPsecVPN-Peer-Token cannot leak off-origin.
			return http.ErrUseLastResponse
		},
	}
	return client, &observedFP
}

func (s *Server) requirePeerToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clientIP := extractClientIP(r.RemoteAddr)
		now := time.Now()
		if s.guard.IsBanned(clientIP, now) {
			writeJSONResp(w, http.StatusTooManyRequests, map[string]any{"error": "Too many failed peer requests. IP temporarily locked."})
			return
		}
		peerCfg, err := s.loadPeerHubConfig()
		if err != nil || !peerCfg.Enabled || len(peerCfg.SharedToken) < 32 {
			writeJSONResp(w, http.StatusForbidden, map[string]any{"error": "Peer hub linking is disabled on this gateway."})
			return
		}
		provided := strings.TrimSpace(r.Header.Get(peerTokenHeader))
		if len(provided) == 0 || subtle.ConstantTimeCompare([]byte(provided), []byte(peerCfg.SharedToken)) != 1 {
			banned := s.guard.RecordFailure(clientIP, now)
			_ = s.store.RecordAudit("peer-hub", clientIP, "peer_auth", "peer-sync", "FAIL", map[string]any{"banned": banned})
			writeJSONResp(w, http.StatusUnauthorized, map[string]any{"error": "Invalid peer pairing token."})
			return
		}
		s.guard.Reset(clientIP)
		next(w, r)
	}
}

func (s *Server) findActiveProfile() (*storage.ProfileRecord, []storage.ProfileRecord) {
	profiles, _ := s.store.ListProfiles()
	for i := range profiles {
		if profiles[i].Active {
			return &profiles[i], profiles
		}
	}
	return nil, profiles
}

func (s *Server) buildLocalPeerStatus(ctx context.Context) PeerStatusPayload {
	return s.buildLocalPeerStatusAt(ctx, time.Now())
}

func (s *Server) buildLocalPeerStatusAt(ctx context.Context, now time.Time) PeerStatusPayload {
	active, _ := s.findActiveProfile()
	foState, _ := failover.LoadState(s.cfg.FailoverStateFile)
	hubRole := foState.HubRole
	if hubRole != "backup" {
		hubRole = "primary"
	}

	nowMs := now.UnixMilli()
	samples, _ := s.store.QueryMetricSamples("", nowMs-60*60_000, nowMs+1000, 1000)
	events, _ := s.store.QueryTimelineEvents("", nowMs-60*60_000, nowMs+1000, 50)
	latestBySite := make(map[string]storage.MetricSample)
	for _, sm := range samples {
		latestBySite[sm.SiteID] = sm
	}

	var orderedActiveSites []string
	siteDisplay := make(map[string]string)
	sitePeerIP := make(map[string]string)
	hubPublicIP := ""
	activeID := ""
	activeSHA := ""
	if active != nil {
		activeID = active.ID
		activeSHA = active.SHA256
		if strings.TrimSpace(active.YAMLContent) != "" {
			if parsed, err := profile.ParseProfile([]byte(active.YAMLContent)); err == nil && parsed != nil {
				hubPublicIP = parsed.Hub.PublicEndpoint
				for _, st := range parsed.Sites {
					orderedActiveSites = append(orderedActiveSites, st.ID)
					siteDisplay[st.ID] = st.DisplayName
					sitePeerIP[st.ID] = st.PublicEndpoint
				}
			}
		}
	}

	var siteIDs []string
	if len(orderedActiveSites) > 0 {
		siteIDs = orderedActiveSites
	} else {
		for sid := range latestBySite {
			siteIDs = append(siteIDs, sid)
		}
		sort.Strings(siteIDs)
	}

	sites := make([]PeerSiteSummary, 0, len(siteIDs))
	onlineTunnels := 0
	for _, sid := range siteIDs {
		sm, ok := latestBySite[sid]
		if !ok {
			sm = storage.MetricSample{
				SiteID:       sid,
				L1OuterState: telemetry.StateUnknown,
				L2IKEState:   telemetry.StateUnknown,
				L2ChildState: telemetry.StateUnknown,
				L4UDPState:   telemetry.StateUnknown,
			}
		}
		diag := telemetry.Diagnose(sm, events)
		ageMs := int64(-1)
		if ok && sm.TsMs > 0 {
			ageMs = nowMs - sm.TsMs
			if ageMs < 0 {
				ageMs = 0
			}
		}
		sites = append(sites, PeerSiteSummary{
			SiteID:            sid,
			DisplayName:       siteDisplay[sid],
			PeerPublicIP:      sitePeerIP[sid],
			L1OuterState:      sm.L1OuterState,
			L2IKEState:        sm.L2IKEState,
			L2ChildState:      sm.L2ChildState,
			L4UDPState:        sm.L4UDPState,
			L1OuterRTTMs:      sm.L1OuterRTTMs,
			L1OuterLoss:       sm.L1OuterLoss,
			L4UDPRTTMs:        sm.L4UDPRTTMs,
			L4UDPP95Ms:        sm.L4UDPP95Ms,
			L4UDPLoss:         sm.L4UDPLoss,
			L4UDPJitterMs:     telemetry.SampleJitterMs(sm),
			SampleAgeMs:       ageMs,
			DiagnosisCode:     diag.Code,
			DiagnosisSeverity: diag.Severity,
		})
		if sm.L2IKEState == 1 && sm.L2ChildState == 1 && (sm.L4UDPState < 0 || sm.L4UDPState == 1) {
			onlineTunnels++
		}
	}

	agentOK := false
	if s.agent != nil {
		var ping map[string]any
		if err := s.agent.Call(ctx, rpc.MethodPing, nil, &ping); err == nil {
			agentOK = true
		}
	}
	collectErr, _, _ := s.store.GetKV("collect_error")
	totalTunnels := len(sites)
	healthy := agentOK && foState.Mode != "BACKUP_LOCKED" && totalTunnels > 0 && onlineTunnels == totalTunnels

	return PeerStatusPayload{
		Status:              "PASS",
		HubRole:             hubRole,
		FailoverMode:        foState.Mode,
		ActivePath:          foState.ActivePath,
		ActiveProfileID:     activeID,
		ActiveProfileSHA256: activeSHA,
		HubPublicIP:         hubPublicIP,
		CollectError:        collectErr,
		AgentOnline:         agentOK,
		HealthyForTakeover:  healthy,
		TotalTunnels:        totalTunnels,
		OnlineTunnels:       onlineTunnels,
		Sites:               sites,
		CheckedAtMs:         nowMs,
	}
}

func (s *Server) queryPeerStatus(ctx context.Context, cfg PeerHubConfig) PeerCheckResult {
	res := PeerCheckResult{
		Configured: strings.TrimSpace(cfg.PeerURL) != "" && strings.TrimSpace(cfg.SharedToken) != "",
		Enabled:    cfg.Enabled,
		PeerName:   cfg.PeerName,
		PeerURL:    cfg.PeerURL,
	}
	if !cfg.Enabled || !res.Configured {
		return res
	}
	client, observedFP := buildPeerHTTPClient(cfg, 5*time.Second)
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.PeerURL, "/")+"/api/v1/peer-sync/status", nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set(peerTokenHeader, cfg.SharedToken)

	start := time.Now()
	resp, err := client.Do(req)
	res.LatencyMs = time.Since(start).Milliseconds()
	res.PeerCertSHA256 = *observedFP
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode != http.StatusOK {
		var errPayload struct {
			Error  string `json:"error"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(body, &errPayload)
		msg := errPayload.Error
		if msg == "" {
			msg = errPayload.Detail
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		res.Error = msg
		return res
	}
	var payload PeerStatusPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		res.Error = fmt.Sprintf("Invalid peer status response: %v", err)
		return res
	}
	res.Reachable = true
	res.Peer = &payload
	return res
}

func (s *Server) peerConfigSummary(cfg PeerHubConfig) map[string]any {
	pol := effectiveAutoFailoverPolicy(cfg)
	out := map[string]any{
		"enabled":                       cfg.Enabled,
		"peer_name":                     cfg.PeerName,
		"peer_url":                      cfg.PeerURL,
		"has_token":                     strings.TrimSpace(cfg.SharedToken) != "",
		"masked_token":                  maskToken(cfg.SharedToken),
		"allow_insecure_tls":            cfg.AllowInsecureTLS,
		"pinned_cert_sha256":            cfg.PinnedCertSHA256,
		"local_cert_sha256":             s.localCertSHA256(),
		"auto_failover_enabled":         cfg.AutoFailoverEnabled,
		"auto_failover_interval_sec":    pol.IntervalSec,
		"auto_failover_threshold":       pol.Threshold,
		"auto_failover_apply_gate":      pol.ApplyGate,
		"auto_failover_degrade_enabled": pol.DegradeEnabled,
		"auto_failover_max_loss_pct":    pol.MaxLossPct,
		"auto_failover_max_rtt_ms":      pol.MaxRTTMs,
		"auto_failover_max_jitter_ms":   pol.MaxJitterMs,
		"updated_at":                    cfg.UpdatedAt,
	}
	if rt := s.getLastAutoStatus(); rt != nil {
		out["auto_failover_runtime"] = rt
	}
	return out
}

func (s *Server) handleGetPeerHub(w http.ResponseWriter, _ *http.Request, _ sessionEntry) {
	cfg, err := s.loadPeerHubConfig()
	if err != nil {
		writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSONResp(w, http.StatusOK, s.peerConfigSummary(cfg))
}

func (s *Server) handlePutPeerHub(w http.ResponseWriter, r *http.Request, sess sessionEntry) {
	var req struct {
		Enabled                    bool     `json:"enabled"`
		PeerName                   string   `json:"peer_name"`
		PeerURL                    string   `json:"peer_url"`
		SharedToken                string   `json:"shared_token"`
		KeepToken                  bool     `json:"keep_token"`
		GenerateToken              bool     `json:"generate_token"`
		AllowInsecureTLS           *bool    `json:"allow_insecure_tls"`
		PinnedCertSHA256           string   `json:"pinned_cert_sha256"`
		AutoFailoverEnabled        *bool    `json:"auto_failover_enabled"`
		AutoFailoverInterval       *int     `json:"auto_failover_interval_sec"`
		AutoFailoverThreshold      *int     `json:"auto_failover_threshold"`
		AutoFailoverApplyGate      *bool    `json:"auto_failover_apply_gate"`
		AutoFailoverDegradeEnabled *bool    `json:"auto_failover_degrade_enabled"`
		AutoFailoverMaxLossPct     *float64 `json:"auto_failover_max_loss_pct"`
		AutoFailoverMaxRTTMs       *float64 `json:"auto_failover_max_rtt_ms"`
		AutoFailoverMaxJitterMs    *float64 `json:"auto_failover_max_jitter_ms"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON."})
		return
	}

	cur, err := s.loadPeerHubConfig()
	if err != nil {
		writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	allowLocal := s.cfg.DemoMode || s.cfg.InsecureHTTP
	normalizedURL := strings.TrimSpace(req.PeerURL)
	if normalizedURL != "" || req.Enabled {
		normalizedURL, err = validatePeerURL(normalizedURL, allowLocal)
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}

	pinnedFP, err := normalizeHexSHA256(req.PinnedCertSHA256)
	if err != nil {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	token := ""
	generatedToken := ""
	if req.GenerateToken {
		generatedToken, err = generatePeerTokenHex()
		if err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		token = generatedToken
	} else if trimmed := strings.TrimSpace(req.SharedToken); trimmed != "" {
		if len(trimmed) < 32 {
			writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "Pairing token must be at least 32 characters."})
			return
		}
		token = trimmed
	} else if req.KeepToken {
		token = cur.SharedToken
	}

	if req.Enabled && len(token) < 32 {
		writeJSONResp(w, http.StatusBadRequest, map[string]any{"error": "Pairing token (min 32 chars) is required when dual-hub linking is enabled."})
		return
	}

	allowInsecure := cur.AllowInsecureTLS
	if req.AllowInsecureTLS != nil {
		allowInsecure = *req.AllowInsecureTLS
	}

	autoEnabled := cur.AutoFailoverEnabled
	if req.AutoFailoverEnabled != nil {
		autoEnabled = *req.AutoFailoverEnabled
	}
	autoInterval := cur.AutoFailoverInterval
	if req.AutoFailoverInterval != nil {
		autoInterval = *req.AutoFailoverInterval
	}
	autoThreshold := cur.AutoFailoverThreshold
	if req.AutoFailoverThreshold != nil {
		autoThreshold = *req.AutoFailoverThreshold
	}
	autoApplyGate := cur.AutoFailoverApplyGate
	if req.AutoFailoverApplyGate != nil {
		v := *req.AutoFailoverApplyGate
		autoApplyGate = &v
	}
	autoDegrade := cur.AutoFailoverDegradeEnabled
	if req.AutoFailoverDegradeEnabled != nil {
		v := *req.AutoFailoverDegradeEnabled
		autoDegrade = &v
	}
	autoMaxLoss := cur.AutoFailoverMaxLossPct
	if req.AutoFailoverMaxLossPct != nil {
		autoMaxLoss = *req.AutoFailoverMaxLossPct
	}
	autoMaxRTT := cur.AutoFailoverMaxRTTMs
	if req.AutoFailoverMaxRTTMs != nil {
		autoMaxRTT = *req.AutoFailoverMaxRTTMs
	}
	autoMaxJitter := cur.AutoFailoverMaxJitterMs
	if req.AutoFailoverMaxJitterMs != nil {
		autoMaxJitter = *req.AutoFailoverMaxJitterMs
	}

	next := PeerHubConfig{
		Enabled:                    req.Enabled,
		PeerName:                   strings.TrimSpace(req.PeerName),
		PeerURL:                    normalizedURL,
		SharedToken:                token,
		AllowInsecureTLS:           allowInsecure,
		PinnedCertSHA256:           pinnedFP,
		AutoFailoverEnabled:        autoEnabled,
		AutoFailoverInterval:       autoInterval,
		AutoFailoverThreshold:      autoThreshold,
		AutoFailoverApplyGate:      autoApplyGate,
		AutoFailoverDegradeEnabled: autoDegrade,
		AutoFailoverMaxLossPct:     autoMaxLoss,
		AutoFailoverMaxRTTMs:       autoMaxRTT,
		AutoFailoverMaxJitterMs:    autoMaxJitter,
		UpdatedAt:                  time.Now().UnixMilli(),
	}
	pol := effectiveAutoFailoverPolicy(next)
	next.AutoFailoverInterval = pol.IntervalSec
	next.AutoFailoverThreshold = pol.Threshold
	next.AutoFailoverApplyGate = &pol.ApplyGate
	next.AutoFailoverDegradeEnabled = &pol.DegradeEnabled
	next.AutoFailoverMaxLossPct = pol.MaxLossPct
	next.AutoFailoverMaxRTTMs = pol.MaxRTTMs
	next.AutoFailoverMaxJitterMs = pol.MaxJitterMs

	if err := s.savePeerHubConfig(next); err != nil {
		writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	_ = s.store.RecordAudit(sess.Username, extractClientIP(r.RemoteAddr), "save_peer_hub", next.PeerURL, "PASS", map[string]any{
		"enabled":                       next.Enabled,
		"peer_name":                     next.PeerName,
		"allow_insecure_tls":            next.AllowInsecureTLS,
		"has_pinned_cert":               next.PinnedCertSHA256 != "",
		"auto_failover_enabled":         next.AutoFailoverEnabled,
		"auto_failover_interval_sec":    next.AutoFailoverInterval,
		"auto_failover_threshold":       next.AutoFailoverThreshold,
		"auto_failover_apply_gate":      pol.ApplyGate,
		"auto_failover_degrade_enabled": pol.DegradeEnabled,
		"auto_failover_max_loss_pct":    pol.MaxLossPct,
		"auto_failover_max_rtt_ms":      pol.MaxRTTMs,
		"auto_failover_max_jitter_ms":   pol.MaxJitterMs,
	})

	resp := s.peerConfigSummary(next)
	resp["status"] = "PASS"
	if generatedToken != "" {
		resp["generated_token"] = generatedToken
	}
	writeJSONResp(w, http.StatusOK, resp)
}

func (s *Server) handleGetPeerHubStatus(w http.ResponseWriter, r *http.Request, _ sessionEntry) {
	cfg, err := s.loadPeerHubConfig()
	if err != nil {
		writeJSONResp(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSONResp(w, http.StatusOK, s.queryPeerStatus(r.Context(), cfg))
}

func (s *Server) handlePeerSyncStatus(w http.ResponseWriter, r *http.Request) {
	writeJSONResp(w, http.StatusOK, s.buildLocalPeerStatus(r.Context()))
}
