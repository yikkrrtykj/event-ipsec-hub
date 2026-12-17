package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/failover"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/profile"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/rpc"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/storage"
)

type recordingAgent struct {
	mu        sync.Mutex
	pskBySite map[string]string
	written   []rpc.WriteSecretParams
	applied   []rpc.ApplyParams
	gates     []rpc.FailoverGateParams
	notifies  []rpc.NotifyFailoverParams
}

func (a *recordingAgent) Call(_ context.Context, method string, params any, out any) error {
	switch method {
	case rpc.MethodPing:
		b, _ := json.Marshal(map[string]any{"status": "PASS"})
		return json.Unmarshal(b, out)
	case rpc.MethodReadSecretAudit:
		p, _ := params.(rpc.ReadSecretAuditParams)
		a.mu.Lock()
		psk := a.pskBySite[p.SiteID]
		a.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"psk": psk})
		return json.Unmarshal(b, out)
	case rpc.MethodWriteSecret:
		p, _ := params.(rpc.WriteSecretParams)
		a.mu.Lock()
		a.written = append(a.written, p)
		a.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"status": "PASS"})
		return json.Unmarshal(b, out)
	case rpc.MethodApplyProfile:
		p, _ := params.(rpc.ApplyParams)
		a.mu.Lock()
		a.applied = append(a.applied, p)
		a.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"status": "PASS", "decision": "APPLY"})
		return json.Unmarshal(b, out)
	case rpc.MethodFailoverGate:
		p, _ := params.(rpc.FailoverGateParams)
		a.mu.Lock()
		a.gates = append(a.gates, p)
		a.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"status": "PASS", "gate": map[string]any{"locked": p.Locked}})
		return json.Unmarshal(b, out)
	case rpc.MethodNotifyFailover:
		p, _ := params.(rpc.NotifyFailoverParams)
		a.mu.Lock()
		a.notifies = append(a.notifies, p)
		a.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"status": "PASS", "delivered": true})
		return json.Unmarshal(b, out)
	default:
		b, _ := json.Marshal(map[string]any{"status": "PASS"})
		return json.Unmarshal(b, out)
	}
}

func TestMergeSyncedProfileYAMLPreservesBackupHostAndShiftsNewSubnet(t *testing.T) {
	sourceYAML := `schema_version: "2.0"
event:
  id: prod-event
  name: Live Tournament
hub:
  id: hub-primary-tx
  platform: ubuntu-24.04
  public_endpoint: 198.51.100.10
  ike_identity: "@hub-primary.example"
  provider_label: Tencent-CVM
  location_label: Guangzhou
  country: CN
sites:
  - id: venue-1
    display_name: Venue Alpha
    role: venue
    public_endpoint: 203.0.113.50
    ike_identity: 203.0.113.50
    lan_cidrs:
      - 10.101.10.0/24
      - 10.101.20.0/24
    firewall:
      vendor: Hillstone
  - id: venue-2
    display_name: Venue Beta
    role: ob
    public_endpoint: 203.0.113.51
    ike_identity: 203.0.113.51
    lan_cidrs:
      - 10.102.10.0/24
    firewall:
      vendor: Hillstone
security:
  ike_version: 1
  start_action: start
  dpd_action: restart
  close_action: start
site_links:
  - site_id: venue-1
    secret_ref: file:/etc/ipsecvpn/secrets/venue-1.psk
    if_id: 201
    selector_mode: route_based
    route_priority: 10
    tunnel_local_cidr: 169.254.201.1/30
    outer_path:
      interface: eth0
      isp_label: CVM-Main
      source_ip: 10.0.1.10
  - site_id: venue-2
    secret_ref: file:/etc/ipsecvpn/secrets/venue-2.psk
    if_id: 202
    selector_mode: route_based
    route_priority: 10
    tunnel_local_cidr: 169.254.205.1/30
    outer_path:
      interface: eth0
      isp_label: CVM-Main
      source_ip: 10.0.1.10
traffic_policy:
  allowed_site_pairs:
    - a: venue-1
      b: venue-2
monitoring:
  enabled: true
  probes:
    - site_id: venue-1
      protocol: icmp
      target: 169.254.201.2
      path: primary
    - site_id: venue-2
      protocol: icmp
      target: 169.254.205.2
      path: primary
backup:
  enabled: false
`

	targetYAML := `schema_version: "2.0"
event:
  id: prod-event
  name: Live Tournament
hub:
  id: hub-backup-ali
  platform: ubuntu-24.04
  public_endpoint: 203.0.113.20
  ike_identity: "@hub-backup.example"
  provider_label: Alibaba-ECS
  location_label: Shanghai
  country: CN
sites:
  - id: venue-1
    display_name: Venue Alpha
    role: venue
    public_endpoint: 203.0.113.50
    ike_identity: 203.0.113.50
    lan_cidrs:
      - 10.101.10.0/24
    firewall:
      vendor: Hillstone
site_links:
  - site_id: venue-1
    secret_ref: file:/etc/ipsecvpn/secrets/venue-1.psk
    if_id: 201
    selector_mode: route_based
    route_priority: 10
    tunnel_local_cidr: 169.254.202.1/30
    outer_path:
      interface: ens3
      isp_label: Backup-BGP
      source_ip: 10.0.2.20
traffic_policy:
  allowed_site_pairs: []
monitoring:
  enabled: true
  probes:
    - site_id: venue-1
      protocol: icmp
      target: 169.254.202.2
      path: primary
backup:
  enabled: false
`

	mergedYAML, summary, err := MergeSyncedProfileYAML(sourceYAML, targetYAML)
	if err != nil {
		t.Fatalf("MergeSyncedProfileYAML: %v", err)
	}
	parsed, err := profile.ParseProfile([]byte(mergedYAML))
	if err != nil {
		t.Fatalf("merged YAML failed ParseProfile: %v\n%s", err, mergedYAML)
	}

	if parsed.Hub.ID != "hub-backup-ali" || parsed.Hub.PublicEndpoint != "203.0.113.20" {
		t.Fatalf("expected backup hub identity/IP preserved, got %+v", parsed.Hub)
	}
	if len(parsed.Sites) != 2 || len(parsed.TrafficPolicy.AllowedSitePairs) != 1 {
		t.Fatalf("expected 2 synced sites and 1 pair, got sites=%d pairs=%d", len(parsed.Sites), len(parsed.TrafficPolicy.AllowedSitePairs))
	}
	if !slices.Contains(parsed.Sites[0].LANCIDRs, "10.101.20.0/24") {
		t.Fatalf("expected synced updated LAN CIDRs on venue-1, got %v", parsed.Sites[0].LANCIDRs)
	}

	linkBySite := map[string]profile.SiteLink{}
	for _, sl := range parsed.SiteLinks {
		linkBySite[sl.SiteID] = sl
	}
	v1 := linkBySite["venue-1"]
	if v1.OuterPath.Interface != "ens3" || v1.OuterPath.SourceIP != "10.0.2.20" || v1.TunnelLocalCIDR != "169.254.202.1/30" {
		t.Fatalf("expected venue-1 backup outer_path & /30 preserved, got %+v", v1)
	}
	v2 := linkBySite["venue-2"]
	if v2.OuterPath.Interface != "ens3" || v2.OuterPath.SourceIP != "10.0.2.20" {
		t.Fatalf("expected venue-2 to inherit backup outer_path, got %+v", v2.OuterPath)
	}
	if v2.TunnelLocalCIDR == "" || v2.TunnelLocalCIDR == "169.254.205.1/30" || v2.TunnelLocalCIDR == "169.254.202.1/30" {
		t.Fatalf("expected non-overlapping shifted /30 on venue-2, got %q", v2.TunnelLocalCIDR)
	}

	probeBySite := map[string]string{}
	for _, pr := range parsed.Monitoring.Probes {
		probeBySite[pr.SiteID] = pr.Target
	}
	if probeBySite["venue-1"] != "169.254.202.2" {
		t.Fatalf("expected venue-1 backup probe target preserved, got %q", probeBySite["venue-1"])
	}
	wantV2Peer := peerIPv4OfSlash30(v2.TunnelLocalCIDR)
	if probeBySite["venue-2"] != wantV2Peer {
		t.Fatalf("expected venue-2 probe target %q matching shifted /30, got %q", wantV2Peer, probeBySite["venue-2"])
	}
	if summary["preserved_hub_ip"] != "203.0.113.20" {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestValidatePeerURLBlocksSSRFAndAllowsVPCPrivateIP(t *testing.T) {
	bad := []string{
		"http://203.0.113.20:18443",
		"https://127.0.0.1:18443",
		"https://169.254.169.254/latest/meta-data",
		"https://localhost:18443",
		"https://user:pass@203.0.113.20:18443",
		"https://203.0.113.20:99999",
	}
	for _, raw := range bad {
		if _, err := validatePeerURL(raw, false); err == nil {
			t.Fatalf("expected validatePeerURL(%q, false) to fail", raw)
		}
	}

	good := map[string]string{
		"https://10.0.4.8:18443/some/path": "https://10.0.4.8:18443",
		"HTTPS://203.0.113.20:18443/":      "https://203.0.113.20:18443",
	}
	for raw, want := range good {
		got, err := validatePeerURL(raw, false)
		if err != nil || got != want {
			t.Fatalf("validatePeerURL(%q, false) = (%q, %v), want %q", raw, got, err, want)
		}
	}
}

func TestDualHubLinkingStatusGuardAndSyncEndToEnd(t *testing.T) {
	newHub := func(t *testing.T, agent *recordingAgent) (*Server, *storage.Store, *httptest.Server, *http.Client, string) {
		t.Helper()
		dir := t.TempDir()
		st, err := storage.Open(filepath.Join(dir, "web.db"))
		if err != nil {
			t.Fatalf("storage.Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })

		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		cert, err := EnsureTLSKeypair(certPath, keyPath, []string{"127.0.0.1"})
		if err != nil {
			t.Fatalf("EnsureTLSKeypair: %v", err)
		}

		srv := NewServer(Config{
			CertPath:          certPath,
			KeyPath:           keyPath,
			FailoverStateFile: filepath.Join(dir, "failover.json"),
			DemoMode:          true,
		}, st, agent)
		pass, _, err := srv.BootstrapAdmin()
		if err != nil {
			t.Fatalf("BootstrapAdmin: %v", err)
		}

		ts := httptest.NewUnstartedServer(srv.Handler())
		ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		ts.StartTLS()
		t.Cleanup(ts.Close)

		jar, _ := cookiejar.New(nil)
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		t.Cleanup(tr.CloseIdleConnections)
		client := &http.Client{Jar: jar, Transport: tr}

		body, _ := json.Marshal(map[string]any{"username": "admin", "password": pass})
		resp, err := client.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("login failed: status=%v err=%v", resp, err)
		}
		_ = resp.Body.Close()

		sum := sha256.Sum256(cert.Certificate[0])
		return srv, st, ts, client, hex.EncodeToString(sum[:])
	}

	reqJSON := func(t *testing.T, client *http.Client, method, u string, payload any) (int, map[string]any) {
		t.Helper()
		var r io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			r = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, u, r)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, u, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	pskHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	agentA := &recordingAgent{pskBySite: map[string]string{"venue-1": pskHex}}
	agentB := &recordingAgent{}
	_, stB, tsB, clientB, fpB := newHub(t, agentB)
	_, _, tsA, clientA, _ := newHub(t, agentA)

	// Unpaired peer endpoint must reject unauthenticated / disabled requests.
	unpairedCode, _ := reqJSON(t, clientA, http.MethodGet, tsB.URL+"/api/v1/peer-sync/status", nil)
	if unpairedCode != http.StatusForbidden {
		t.Fatalf("expected 403 when peer linking disabled, got %d", unpairedCode)
	}

	// Seed profiles on Primary A (198.51.100.10, 169.254.201.1/30) and Backup B (203.0.113.20, 169.254.202.1/30)
	yamlA := `schema_version: "2.0"
event:
  id: event-dual
  name: Dual Hub Event
hub:
  id: hub-a
  platform: ubuntu-24.04
  public_endpoint: 198.51.100.10
  provider_label: Tencent-CVM
  location_label: Guangzhou
sites:
  - id: venue-1
    display_name: Venue 1
    public_endpoint: 203.0.113.50
    ike_identity: 203.0.113.50
    lan_cidrs:
      - 10.101.10.0/24
      - 10.101.20.0/24
    firewall:
      vendor: Hillstone
site_links:
  - site_id: venue-1
    secret_ref: file:/etc/ipsecvpn/secrets/venue-1.psk
    if_id: 201
    selector_mode: route_based
    tunnel_local_cidr: 169.254.201.1/30
    outer_path:
      interface: eth0
      isp_label: Primary-BGP
      source_ip: 10.0.1.10
traffic_policy:
  allowed_site_pairs: []
monitoring:
  enabled: true
  probes:
    - site_id: venue-1
      protocol: icmp
      target: 169.254.201.2
      path: primary
backup:
  enabled: false
`
	yamlB := `schema_version: "2.0"
event:
  id: event-dual
  name: Dual Hub Event
hub:
  id: hub-b
  platform: ubuntu-24.04
  public_endpoint: 203.0.113.20
  provider_label: Alibaba-ECS
  location_label: Shanghai
sites:
  - id: venue-1
    display_name: Venue 1
    public_endpoint: 203.0.113.50
    ike_identity: 203.0.113.50
    lan_cidrs:
      - 10.101.10.0/24
    firewall:
      vendor: Hillstone
site_links:
  - site_id: venue-1
    secret_ref: file:/etc/ipsecvpn/secrets/venue-1.psk
    if_id: 201
    selector_mode: route_based
    tunnel_local_cidr: 169.254.202.1/30
    outer_path:
      interface: ens3
      isp_label: Backup-BGP
      source_ip: 10.0.2.20
traffic_policy:
  allowed_site_pairs: []
monitoring:
  enabled: true
  probes:
    - site_id: venue-1
      protocol: icmp
      target: 169.254.202.2
      path: primary
backup:
  enabled: false
`
	if c, out := reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/profiles", map[string]any{"yaml_content": yamlA, "hub_role": "primary", "activate": true}); c != 200 {
		t.Fatalf("save profile A failed: %d %+v", c, out)
	}
	if c, out := reqJSON(t, clientB, http.MethodPost, tsB.URL+"/api/v1/profiles", map[string]any{"yaml_content": yamlB, "hub_role": "backup", "activate": true}); c != 200 {
		t.Fatalf("save profile B failed: %d %+v", c, out)
	}
	_, _ = reqJSON(t, clientB, http.MethodPost, tsB.URL+"/api/v1/failover/set-role", map[string]any{"role": "backup"})

	// Pair A -> B with generated token and pinned TLS leaf cert SHA-256 of B
	code, putA := reqJSON(t, clientA, http.MethodPut, tsA.URL+"/api/v1/peer-hub", map[string]any{
		"enabled":            true,
		"peer_name":          "Backup-Ali",
		"peer_url":           tsB.URL,
		"generate_token":     true,
		"pinned_cert_sha256": fpB,
	})
	tok, _ := putA["generated_token"].(string)
	if code != 200 || len(tok) != 64 {
		t.Fatalf("PUT peer-hub on A unexpected: code=%d %+v", code, putA)
	}
	if _, leaked := putA["shared_token"]; leaked {
		t.Fatal("shared_token field must not be exposed")
	}
	code, _ = reqJSON(t, clientB, http.MethodPut, tsB.URL+"/api/v1/peer-hub", map[string]any{
		"enabled":      true,
		"peer_name":    "Primary-Tencent",
		"peer_url":     tsA.URL,
		"shared_token": tok,
	})
	if code != 200 {
		t.Fatalf("PUT peer-hub on B failed: %d", code)
	}

	// Ensure GET /api/v1/peer-hub masks token
	_, gotCfgA := reqJSON(t, clientA, http.MethodGet, tsA.URL+"/api/v1/peer-hub", nil)
	if gotCfgA["has_token"] != true || gotCfgA["shared_token"] != nil {
		t.Fatalf("expected masked config without raw token, got %+v", gotCfgA)
	}

	// Wrong peer token rejected with 401
	badReq, _ := http.NewRequest(http.MethodGet, tsB.URL+"/api/v1/peer-sync/status", nil)
	badReq.Header.Set(peerTokenHeader, "wrong-token-value")
	badResp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}).Do(badReq)
	if err != nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong peer token, got %v err=%v", badResp, err)
	}
	_ = badResp.Body.Close()

	// Backup B has offline tunnel -> switch-backup on A must block with 409 REJECT_PEER_NOT_READY
	_ = stB.InsertMetricSample(storage.MetricSample{
		TsMs:         time.Now().UnixMilli(),
		SiteID:       "venue-1",
		L1OuterState: 1, L1OuterRTTMs: 25,
		L2IKEState:   0, L2ChildState: 0,
		L4UDPState:   0,
	})
	_, peerSt := reqJSON(t, clientA, http.MethodGet, tsA.URL+"/api/v1/peer-hub/status", nil)
	if peerSt["reachable"] != true || peerSt["peer"].(map[string]any)["healthy_for_takeover"] != false {
		t.Fatalf("expected reachable unhealthy peer status, got %+v", peerSt)
	}
	swBlockCode, swBlockBody := reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/failover/switch-backup", map[string]any{
		"reason": "test_guard", "apply_gate": true,
	})
	if swBlockCode != http.StatusConflict || swBlockBody["action"] != "REJECT_PEER_NOT_READY" {
		t.Fatalf("expected 409 REJECT_PEER_NOT_READY, got %d %+v", swBlockCode, swBlockBody)
	}

	// Backup B becomes healthy -> switch-backup on A succeeds (200)
	_ = stB.InsertMetricSample(storage.MetricSample{
		TsMs:         time.Now().UnixMilli(),
		SiteID:       "venue-1",
		L1OuterState: 1, L1OuterRTTMs: 22,
		L2IKEState:   1, L2ChildState: 1,
		L4UDPState:   1, L4UDPRTTMs: 23,
	})
	swOKCode, swOKBody := reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/failover/switch-backup", map[string]any{
		"reason": "backup_verified", "apply_gate": false,
	})
	if swOKCode != http.StatusOK || swOKBody["action"] != "SWITCH_TO_BACKUP" {
		t.Fatalf("expected 200 SWITCH_TO_BACKUP, got %d %+v", swOKCode, swOKBody)
	}

	// Smart Config Sync Primary A -> Backup B (with PSK sync + live apply)
	syncCode, syncBody := reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/peer-hub/sync-profile", map[string]any{
		"sync_psks":  true,
		"apply_live": true,
	})
	if syncCode != http.StatusOK || syncBody["applied_live"] != true || int(syncBody["psks_synced"].(float64)) != 1 {
		t.Fatalf("expected sync success with 1 PSK & live apply, got %d %+v", syncCode, syncBody)
	}
	if len(agentB.written) != 1 || agentB.written[0].PSKHex != pskHex || len(agentB.applied) != 1 {
		t.Fatalf("expected backup agent to receive PSK & apply RPC, written=%+v applied=%+v", agentB.written, agentB.applied)
	}
	profsB, err := stB.ListProfiles()
	if err != nil || len(profsB) == 0 {
		t.Fatalf("expected synced profile saved on B: %v", err)
	}
	parsedB, err := profile.ParseProfile([]byte(profsB[0].YAMLContent))
	if err != nil {
		t.Fatalf("synced profile on B invalid: %v", err)
	}
	if parsedB.Hub.PublicEndpoint != "203.0.113.20" || parsedB.SiteLinks[0].TunnelLocalCIDR != "169.254.202.1/30" {
		t.Fatalf("backup host fields overwritten during sync: hub=%+v link=%+v", parsedB.Hub, parsedB.SiteLinks[0])
	}
	if !slices.Contains(parsedB.Sites[0].LANCIDRs, "10.101.20.0/24") {
		t.Fatalf("expected updated LAN CIDRs synced to backup, got %v", parsedB.Sites[0].LANCIDRs)
	}
}

func TestAutoFailoverWatcherSwitchesAfterThresholdAndLocksGate(t *testing.T) {
	newHub := func(t *testing.T, agent *recordingAgent) (*Server, *storage.Store, *httptest.Server, *http.Client, string) {
		t.Helper()
		dir := t.TempDir()
		st, err := storage.Open(filepath.Join(dir, "web.db"))
		if err != nil {
			t.Fatalf("storage.Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })

		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		cert, err := EnsureTLSKeypair(certPath, keyPath, []string{"127.0.0.1"})
		if err != nil {
			t.Fatalf("EnsureTLSKeypair: %v", err)
		}

		srv := NewServer(Config{
			CertPath:          certPath,
			KeyPath:           keyPath,
			FailoverStateFile: filepath.Join(dir, "failover.json"),
			DemoMode:          true,
		}, st, agent)
		pass, _, err := srv.BootstrapAdmin()
		if err != nil {
			t.Fatalf("BootstrapAdmin: %v", err)
		}

		ts := httptest.NewUnstartedServer(srv.Handler())
		ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		ts.StartTLS()
		t.Cleanup(ts.Close)

		jar, _ := cookiejar.New(nil)
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		t.Cleanup(tr.CloseIdleConnections)
		client := &http.Client{Jar: jar, Transport: tr}

		body, _ := json.Marshal(map[string]any{"username": "admin", "password": pass})
		resp, err := client.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("login failed: %v %v", resp, err)
		}
		_ = resp.Body.Close()

		sum := sha256.Sum256(cert.Certificate[0])
		return srv, st, ts, client, hex.EncodeToString(sum[:])
	}

	reqJSON := func(t *testing.T, client *http.Client, method, u string, payload any) (int, map[string]any) {
		t.Helper()
		var r io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			r = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, u, r)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, u, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	agentA := &recordingAgent{}
	agentB := &recordingAgent{}
	srvA, stA, tsA, clientA, _ := newHub(t, agentA)
	_, stB, tsB, clientB, fpB := newHub(t, agentB)

	yamlBase := func(hubID, hubIP, tunCIDR, probeTarget string) string {
		return `schema_version: "2.0"
event:
  id: auto-fo-test
  name: Auto Failover Test
hub:
  id: ` + hubID + `
  platform: ubuntu-24.04
  public_endpoint: ` + hubIP + `
  provider_label: Cloud
  location_label: Region
sites:
  - id: venue-1
    display_name: Venue 1
    public_endpoint: 203.0.113.50
    ike_identity: 203.0.113.50
    lan_cidrs:
      - 10.101.10.0/24
    firewall:
      vendor: Hillstone
site_links:
  - site_id: venue-1
    secret_ref: file:/etc/ipsecvpn/secrets/venue-1.psk
    if_id: 201
    selector_mode: route_based
    tunnel_local_cidr: ` + tunCIDR + `
    outer_path:
      interface: eth0
      isp_label: ISP
traffic_policy:
  allowed_site_pairs: []
monitoring:
  enabled: true
  probes:
    - site_id: venue-1
      protocol: icmp
      target: ` + probeTarget + `
      path: primary
backup:
  enabled: false
`
	}
	if c, _ := reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/profiles", map[string]any{"yaml_content": yamlBase("hub-a", "198.51.100.10", "169.254.201.1/30", "169.254.201.2"), "hub_role": "primary", "activate": true}); c != 200 {
		t.Fatal("save A profile failed")
	}
	if c, _ := reqJSON(t, clientB, http.MethodPost, tsB.URL+"/api/v1/profiles", map[string]any{"yaml_content": yamlBase("hub-b", "203.0.113.20", "169.254.202.1/30", "169.254.202.2"), "hub_role": "backup", "activate": true}); c != 200 {
		t.Fatal("save B profile failed")
	}
	_, _ = reqJSON(t, clientB, http.MethodPost, tsB.URL+"/api/v1/failover/set-role", map[string]any{"role": "backup"})

	// Pair A -> B with Auto-Failover enabled (threshold 3, interval 10s, apply gate true)
	cPut, putA := reqJSON(t, clientA, http.MethodPut, tsA.URL+"/api/v1/peer-hub", map[string]any{
		"enabled":                   true,
		"peer_name":                 "Backup-Cloud",
		"peer_url":                  tsB.URL,
		"generate_token":            true,
		"pinned_cert_sha256":        fpB,
		"auto_failover_enabled":     true,
		"auto_failover_interval_sec": 10,
		"auto_failover_threshold":   3,
		"auto_failover_apply_gate":  true,
	})
	tok, _ := putA["generated_token"].(string)
	if cPut != 200 || tok == "" || putA["auto_failover_enabled"] != true {
		t.Fatalf("PUT peer-hub auto-failover failed: %d %+v", cPut, putA)
	}
	if cB, _ := reqJSON(t, clientB, http.MethodPut, tsB.URL+"/api/v1/peer-hub", map[string]any{
		"enabled":      true,
		"peer_name":    "Primary-Cloud",
		"peer_url":     tsA.URL,
		"shared_token": tok,
	}); cB != 200 {
		t.Fatalf("PUT peer-hub on B failed: %d", cB)
	}

	seedSample := func(st *storage.Store, ts time.Time, up bool) {
		v := 0
		if up {
			v = 1
		}
		_ = st.InsertMetricSample(storage.MetricSample{
			TsMs:         ts.UnixMilli(),
			SiteID:       "venue-1",
			L1OuterState: 1, L1OuterRTTMs: 20,
			L2IKEState:   v, L2ChildState: v,
			L4UDPState:   v, L4UDPRTTMs: 22,
		})
	}

	baseT := time.Now().Add(-5 * time.Minute)
	// Before samples arrive (all -1), watcher must SKIP_UNVERIFIED instead of false-triggering.
	if out, err := srvA.runAutoFailoverOnce(context.Background(), baseT); err != nil || out["action"] != "SKIP_UNVERIFIED" {
		t.Fatalf("expected SKIP_UNVERIFIED before samples, got %+v err=%v", out, err)
	}

	// Case 1: Brief glitch (1 failure) then primary recovers -> resets failures, no switch.
	seedSample(stA, baseT.Add(time.Second), false)
	if out, err := srvA.runAutoFailoverOnce(context.Background(), baseT.Add(time.Second)); err != nil || out["action"] != "DEGRADED_OBSERVING" {
		t.Fatalf("expected DEGRADED_OBSERVING on tick 1, got %+v err=%v", out, err)
	}
	seedSample(stA, baseT.Add(2*time.Second), true)
	if out, err := srvA.runAutoFailoverOnce(context.Background(), baseT.Add(2*time.Second)); err != nil || out["action"] != "KEEP_PRIMARY" {
		t.Fatalf("expected KEEP_PRIMARY after recovery, got %+v err=%v", out, err)
	}

	// Case 2: Both Primary AND Backup unhealthy for 3 ticks -> ALERT_BOTH_UNHEALTHY, XFRM gate NOT locked.
	seedSample(stA, baseT.Add(10*time.Second), false)
	seedSample(stB, baseT.Add(10*time.Second), false)
	_, _ = srvA.runAutoFailoverOnce(context.Background(), baseT.Add(10*time.Second))
	_, _ = srvA.runAutoFailoverOnce(context.Background(), baseT.Add(20*time.Second))
	bothOut, err := srvA.runAutoFailoverOnce(context.Background(), baseT.Add(30*time.Second))
	if err != nil || bothOut["action"] != "ALERT_BOTH_UNHEALTHY" {
		t.Fatalf("expected ALERT_BOTH_UNHEALTHY when both unhealthy, got %+v err=%v", bothOut, err)
	}
	if len(agentA.gates) != 0 || len(agentA.notifies) != 1 || agentA.notifies[0].AlertName != "BothPathsUnhealthy" {
		t.Fatalf("expected 0 gates & 1 BothPathsUnhealthy notify, gates=%+v notifies=%+v", agentA.gates, agentA.notifies)
	}

	// Reset Primary back to PRIMARY_ACTIVE via force failback.
	if fbCode, _ := reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/failover/failback", map[string]any{"force": true, "apply_gate": false}); fbCode != 200 {
		t.Fatalf("reset failback failed: %d", fbCode)
	}

	// Case 3: Backup B healthy, Primary stays down past reconnect threshold (3 checks) -> AUTO_FAILOVER_TO_BACKUP + Gate lock + Feishu notify.
	seedSample(stB, baseT.Add(40*time.Second), true)
	seedSample(stA, baseT.Add(40*time.Second), false)
	_, _ = srvA.runAutoFailoverOnce(context.Background(), baseT.Add(40*time.Second))
	_, _ = srvA.runAutoFailoverOnce(context.Background(), baseT.Add(50*time.Second))
	swOut, err := srvA.runAutoFailoverOnce(context.Background(), baseT.Add(60*time.Second))
	if err != nil || swOut["action"] != "SWITCH_TO_BACKUP" {
		t.Fatalf("expected SWITCH_TO_BACKUP on threshold 3, got %+v err=%v", swOut, err)
	}
	foState, _ := failover.LoadState(srvA.cfg.FailoverStateFile)
	if foState.Mode != "BACKUP_LOCKED" || foState.ActivePath != "backup" {
		t.Fatalf("expected BACKUP_LOCKED after auto failover, got %+v", foState)
	}
	if len(agentA.gates) != 1 || !agentA.gates[0].Locked || agentA.gates[0].Operator != "auto_failover" {
		t.Fatalf("expected XFRM gate locked by auto_failover, got %+v", agentA.gates)
	}
	if len(agentA.notifies) != 2 || agentA.notifies[1].AlertName != "AutoFailoverToBackup" {
		t.Fatalf("expected AutoFailoverToBackup notify, got %+v", agentA.notifies)
	}

	// Subsequent tick stays locked without flapping.
	afterOut, _ := srvA.runAutoFailoverOnce(context.Background(), baseT.Add(70*time.Second))
	if afterOut["action"] != "SKIP_NOT_PRIMARY_ACTIVE" {
		t.Fatalf("expected SKIP_NOT_PRIMARY_ACTIVE once locked, got %+v", afterOut)
	}
}

func TestAutoFailoverSoftDegradationAndBackupQualityGuard(t *testing.T) {
	newHub := func(t *testing.T, agent *recordingAgent) (*Server, *storage.Store, *httptest.Server, *http.Client, string) {
		t.Helper()
		dir := t.TempDir()
		st, err := storage.Open(filepath.Join(dir, "web.db"))
		if err != nil {
			t.Fatalf("storage.Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })

		certPath := filepath.Join(dir, "cert.pem")
		keyPath := filepath.Join(dir, "key.pem")
		cert, err := EnsureTLSKeypair(certPath, keyPath, []string{"127.0.0.1"})
		if err != nil {
			t.Fatalf("EnsureTLSKeypair: %v", err)
		}
		srv := NewServer(Config{
			CertPath:          certPath,
			KeyPath:           keyPath,
			FailoverStateFile: filepath.Join(dir, "failover.json"),
			DemoMode:          true,
		}, st, agent)
		pass, _, err := srv.BootstrapAdmin()
		if err != nil {
			t.Fatalf("BootstrapAdmin: %v", err)
		}
		ts := httptest.NewUnstartedServer(srv.Handler())
		ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		ts.StartTLS()
		t.Cleanup(ts.Close)

		jar, _ := cookiejar.New(nil)
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		t.Cleanup(tr.CloseIdleConnections)
		client := &http.Client{Jar: jar, Transport: tr}

		body, _ := json.Marshal(map[string]any{"username": "admin", "password": pass})
		resp, err := client.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("login failed: %v %v", resp, err)
		}
		_ = resp.Body.Close()

		sum := sha256.Sum256(cert.Certificate[0])
		return srv, st, ts, client, hex.EncodeToString(sum[:])
	}

	reqJSON := func(t *testing.T, client *http.Client, method, u string, payload any) (int, map[string]any) {
		t.Helper()
		var r io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			r = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, u, r)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, u, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	agentA := &recordingAgent{}
	agentB := &recordingAgent{}
	srvA, stA, tsA, clientA, _ := newHub(t, agentA)
	_, stB, tsB, clientB, fpB := newHub(t, agentB)

	yamlBase := func(hubID, hubIP, tunCIDR, probeTarget string) string {
		return `schema_version: "2.0"
event:
  id: soft-fo-test
  name: Soft Failover Test
hub:
  id: ` + hubID + `
  platform: ubuntu-24.04
  public_endpoint: ` + hubIP + `
  provider_label: Cloud
  location_label: Region
sites:
  - id: venue-1
    display_name: Venue 1
    public_endpoint: 203.0.113.50
    ike_identity: 203.0.113.50
    lan_cidrs:
      - 10.101.10.0/24
    firewall:
      vendor: Hillstone
site_links:
  - site_id: venue-1
    secret_ref: file:/etc/ipsecvpn/secrets/venue-1.psk
    if_id: 201
    selector_mode: route_based
    tunnel_local_cidr: ` + tunCIDR + `
    outer_path:
      interface: eth0
      isp_label: ISP
traffic_policy:
  allowed_site_pairs: []
monitoring:
  enabled: true
  probes:
    - site_id: venue-1
      protocol: icmp
      target: ` + probeTarget + `
      path: primary
backup:
  enabled: false
`
	}
	_, _ = reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/profiles", map[string]any{"yaml_content": yamlBase("hub-a", "198.51.100.10", "169.254.201.1/30", "169.254.201.2"), "hub_role": "primary", "activate": true})
	_, _ = reqJSON(t, clientB, http.MethodPost, tsB.URL+"/api/v1/profiles", map[string]any{"yaml_content": yamlBase("hub-b", "203.0.113.20", "169.254.202.1/30", "169.254.202.2"), "hub_role": "backup", "activate": true})
	_, _ = reqJSON(t, clientB, http.MethodPost, tsB.URL+"/api/v1/failover/set-role", map[string]any{"role": "backup"})

	// Pair A -> B with soft degradation enabled (loss >= 15%, rtt >= 200ms, jitter >= 60ms, threshold 2)
	cPut, putA := reqJSON(t, clientA, http.MethodPut, tsA.URL+"/api/v1/peer-hub", map[string]any{
		"enabled":                       true,
		"peer_name":                     "Backup-Cloud",
		"peer_url":                      tsB.URL,
		"generate_token":                true,
		"pinned_cert_sha256":            fpB,
		"auto_failover_enabled":         true,
		"auto_failover_interval_sec":    10,
		"auto_failover_threshold":       2,
		"auto_failover_apply_gate":      true,
		"auto_failover_degrade_enabled": true,
		"auto_failover_max_loss_pct":    15,
		"auto_failover_max_rtt_ms":      200,
		"auto_failover_max_jitter_ms":   60,
	})
	tok, _ := putA["generated_token"].(string)
	if cPut != 200 || tok == "" || putA["auto_failover_degrade_enabled"] != true {
		t.Fatalf("PUT peer-hub soft-degrade failed: %d %+v", cPut, putA)
	}
	_, _ = reqJSON(t, clientB, http.MethodPut, tsB.URL+"/api/v1/peer-hub", map[string]any{
		"enabled":      true,
		"peer_name":    "Primary-Cloud",
		"peer_url":     tsA.URL,
		"shared_token": tok,
	})

	seedQuality := func(st *storage.Store, ts time.Time, loss, rtt, p95 float64) {
		_ = st.InsertMetricSample(storage.MetricSample{
			TsMs:         ts.UnixMilli(),
			SiteID:       "venue-1",
			L1Mode:       "icmp",
			L1OuterState: 1, L1OuterRTTMs: 20, L1OuterLoss: 0,
			L2IKEState:   1, L2ChildState: 1,
			L4UDPState:   1, L4UDPRTTMs: rtt, L4UDPP95Ms: p95, L4UDPLoss: loss,
		})
	}

	now := time.Now()
	// Case 1: Primary has 25% loss, Backup ALSO has 23% loss -> relative quality guard MUST block switch!
	seedQuality(stA, now.Add(-15*time.Second), 0.25, 30, 35)
	seedQuality(stB, now.Add(-15*time.Second), 0.23, 30, 35)
	if out, _ := srvA.runAutoFailoverOnce(context.Background(), now.Add(-15*time.Second)); out["action"] != "DEGRADED_OBSERVING" {
		t.Fatalf("expected DEGRADED_OBSERVING on tick 1, got %+v", out)
	}
	outGuard, err := srvA.runAutoFailoverOnce(context.Background(), now.Add(-5*time.Second))
	if err != nil || outGuard["action"] != "ALERT_BOTH_UNHEALTHY" {
		t.Fatalf("expected ALERT_BOTH_UNHEALTHY when backup is also degraded, got %+v err=%v", outGuard, err)
	}
	if len(agentA.gates) != 0 {
		t.Fatalf("must not lock XFRM gate when backup is equally degraded, gates=%+v", agentA.gates)
	}

	// Reset Primary back to PRIMARY_ACTIVE
	_, _ = reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/failover/failback", map[string]any{"force": true, "apply_gate": false})

	// Case 2: Primary has 25% loss, Backup is clean (1% loss) -> switches to Backup + locks XFRM gate!
	seedQuality(stA, now.Add(-4*time.Second), 0.25, 30, 35)
	seedQuality(stB, now.Add(-4*time.Second), 0.01, 22, 25)
	_, _ = srvA.runAutoFailoverOnce(context.Background(), now.Add(-4*time.Second))
	outLossSw, err := srvA.runAutoFailoverOnce(context.Background(), now.Add(-3*time.Second))
	if err != nil || outLossSw["action"] != "SWITCH_TO_BACKUP" {
		t.Fatalf("expected SWITCH_TO_BACKUP on sustained 25%% loss vs clean backup, got %+v err=%v", outLossSw, err)
	}
	if len(agentA.gates) != 1 || !agentA.gates[0].Locked {
		t.Fatalf("expected XFRM gate locked on soft-degrade failover, gates=%+v", agentA.gates)
	}

	// Reset Primary back to PRIMARY_ACTIVE
	_, _ = reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/failover/failback", map[string]any{"force": true, "apply_gate": false})

	// Case 3: Primary has high jitter (avg 30ms, P95 110ms -> jitter 80ms >= 60ms), Backup steady (jitter 5ms) -> switches!
	seedQuality(stA, now.Add(-2*time.Second), 0, 30, 110)
	seedQuality(stB, now.Add(-2*time.Second), 0, 25, 30)
	_, _ = srvA.runAutoFailoverOnce(context.Background(), now.Add(-2*time.Second))
	outJitterSw, err := srvA.runAutoFailoverOnce(context.Background(), now.Add(-1*time.Second))
	if err != nil || outJitterSw["action"] != "SWITCH_TO_BACKUP" {
		t.Fatalf("expected SWITCH_TO_BACKUP on sustained high jitter, got %+v err=%v", outJitterSw, err)
	}

	// Case 4: Disable soft-degradation option -> 25% loss with UP tunnel must KEEP_PRIMARY!
	_, _ = reqJSON(t, clientA, http.MethodPost, tsA.URL+"/api/v1/failover/failback", map[string]any{"force": true, "apply_gate": false})
	_, _ = reqJSON(t, clientA, http.MethodPut, tsA.URL+"/api/v1/peer-hub", map[string]any{
		"enabled":                       true,
		"peer_name":                     "Backup-Cloud",
		"peer_url":                      tsB.URL,
		"keep_token":                    true,
		"pinned_cert_sha256":            fpB,
		"auto_failover_enabled":         true,
		"auto_failover_interval_sec":    10,
		"auto_failover_threshold":       2,
		"auto_failover_apply_gate":      true,
		"auto_failover_degrade_enabled": false,
	})
	seedQuality(stA, now, 0.25, 30, 35)
	if outKeep, err := srvA.runAutoFailoverOnce(context.Background(), now); err != nil || outKeep["action"] != "KEEP_PRIMARY" {
		t.Fatalf("expected KEEP_PRIMARY when soft degradation disabled, got %+v err=%v", outKeep, err)
	}
}
