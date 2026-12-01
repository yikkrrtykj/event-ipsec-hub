package sa

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yikkrrtykj/event-ipsec-hub/internal/manifest"
	"github.com/yikkrrtykj/event-ipsec-hub/internal/profile"
)

func TestParseVICIRouteBasedAndPerPairCorrelation(t *testing.T) {
	p, err := profile.LoadProfile(filepath.Join("..", "..", "config", "esports-multi-ob-hillstone.example.yaml"))
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	// Give ob-venue-2 (per_pair) 2 server CIDRs so it spawns 2 CHILD SAs
	p.TrafficPolicy.AllowedSitePairs[1].BCIDRs = []string{"10.100.10.0/24", "10.100.20.0/24"}
	m, err := manifest.BuildManifest(p)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}

	var ob1, ob2 manifest.Link
	for _, l := range m.Links {
		if l.SiteID == "ob-venue-1" {
			ob1 = l
		}
		if l.SiteID == "ob-venue-2" {
			ob2 = l
		}
	}

	// 1. route_based wildcard 0.0.0.0/0 acceptance and mismatch rejection
	rbChild := map[string]any{
		"name":         ob1.Child(),
		"uniqueid":     "21",
		"reqid":        "9",
		"state":        "INSTALLED",
		"protocol":     "ESP",
		"mode":         "TUNNEL",
		"spi-in":       "0x11223344",
		"spi-out":      "55667788",
		"if-id-in":     fmt.Sprintf("0x%08x", ob1.IfID),
		"if-id-out":    fmt.Sprintf("0x%08x", ob1.IfID),
		"local-ts":     []string{"0.0.0.0/0"},
		"remote-ts":    []string{"0.0.0.0/0"},
		"encr-alg":     "AES_CBC",
		"encr-keysize": "256",
		"integ-alg":    "HMAC_SHA2_256_128",
		"bytes-in":     "0",
		"bytes-out":    "0",
		"packets-in":   "0",
		"packets-out":  "0",
	}
	rbEvent := map[string]any{
		ob1.Name(): map[string]any{
			"version":       "2",
			"uniqueid":      "2",
			"state":         "ESTABLISHED",
			"local-host":    ob1.Source,
			"remote-host":   ob1.Peer,
			"local-id":      ob1.LocalID,
			"remote-id":     ob1.RemoteID,
			"initiator-spi": "1122334455667788",
			"responder-spi": "8877665544332211",
			"encr-alg":      "AES_CBC",
			"encr-keysize":  "256",
			"integ-alg":     "HMAC_SHA2_256_128",
			"prf-alg":       "PRF_HMAC_SHA2_256",
			"dh-group":      "MODP_2048",
			"child-sas":     map[string]any{ob1.Child(): rbChild},
		},
	}
	snap, err := ParseVICI([]map[string]any{rbEvent}, m)
	if err != nil {
		t.Fatalf("ParseVICI route_based: %v", err)
	}
	if snap.Get(ob1.Name()).Child.UniqueID != 21 {
		t.Fatalf("unexpected child uniqueid: %+v", snap.Get(ob1.Name()))
	}

	rbChild["remote-ts"] = []string{"10.101.10.0/24"}
	if _, err := ParseVICI([]map[string]any{rbEvent}, m); err == nil || !strings.Contains(err.Error(), "CHILD selector") {
		t.Fatalf("expected CHILD selector mismatch, got %v", err)
	}

	// 2. per_pair multi-child correlation + count aggregation
	specs := ob2.ChildSpecs()
	if len(specs) != 2 {
		t.Fatalf("expected 2 per_pair child specs, got %d", len(specs))
	}
	children := make(map[string]any)
	var states []State
	var policies []PolicyEntry
	for idx, sp := range specs {
		reqID := uint32(30 + idx)
		spiIn := uint32(0x11000001 + idx)
		spiOut := uint32(0x22000001 + idx)
		children[sp.Name] = map[string]any{
			"name":         sp.Name,
			"uniqueid":     fmt.Sprintf("%d", 50+idx),
			"reqid":        fmt.Sprintf("%d", reqID),
			"state":        "INSTALLED",
			"protocol":     "ESP",
			"mode":         "TUNNEL",
			"spi-in":       fmt.Sprintf("%08x", spiIn),
			"spi-out":      fmt.Sprintf("%08x", spiOut),
			"if-id-in":     fmt.Sprintf("%08x", ob2.IfID),
			"if-id-out":    fmt.Sprintf("%08x", ob2.IfID),
			"local-ts":     sp.LocalTS,
			"remote-ts":    sp.RemoteTS,
			"encr-alg":     "AES_CBC",
			"encr-keysize": "256",
			"integ-alg":    "HMAC_SHA2_256_128",
			"bytes-in":     "10",
			"bytes-out":    "10",
			"packets-in":   "10",
			"packets-out":  "10",
		}
		inSt := State{ob2.Peer, ob2.Source, spiIn, reqID, ob2.IfID}
		outSt := State{ob2.Source, ob2.Peer, spiOut, reqID, ob2.IfID}
		states = append(states, inSt, outSt)
		spiInCopy, spiOutCopy := spiIn, spiOut
		policies = append(policies,
			PolicyEntry{Policy{sp.LocalTS[0], sp.RemoteTS[0], "out", outSt.Source, outSt.Destination, reqID, ob2.IfID}, &spiOutCopy},
			PolicyEntry{Policy{sp.RemoteTS[0], sp.LocalTS[0], "in", inSt.Source, inSt.Destination, reqID, ob2.IfID}, &spiInCopy},
			PolicyEntry{Policy{sp.RemoteTS[0], sp.LocalTS[0], "fwd", inSt.Source, inSt.Destination, reqID, ob2.IfID}, &spiInCopy},
		)
	}
	ppEvent := map[string]any{
		ob2.Name(): map[string]any{
			"version":       "2",
			"uniqueid":      "9",
			"state":         "ESTABLISHED",
			"local-host":    ob2.Source,
			"remote-host":   ob2.Peer,
			"local-id":      ob2.LocalID,
			"remote-id":     ob2.RemoteID,
			"initiator-spi": "1122334455667788",
			"responder-spi": "8877665544332211",
			"encr-alg":      "AES_CBC",
			"encr-keysize":  "256",
			"integ-alg":     "HMAC_SHA2_256_128",
			"prf-alg":       "PRF_HMAC_SHA2_256",
			"dh-group":      "MODP_2048",
			"child-sas":     children,
		},
	}
	snap2, err := ParseVICI([]map[string]any{ppEvent}, m)
	if err != nil {
		t.Fatalf("ParseVICI per_pair: %v", err)
	}
	if snap2.Get(ob2.Name()).Child.Counts != [4]uint64{20, 20, 20, 20} {
		t.Fatalf("expected aggregated counts [20 20 20 20], got %v", snap2.Get(ob2.Name()).Child.Counts)
	}
	if err := Correlate(snap2, m, states, policies); err != nil {
		t.Fatalf("Correlate per_pair: %v", err)
	}
}

func TestParseKernelStatesAndPoliciesUbuntu2404(t *testing.T) {
	stateOut := "" +
		"src 198.51.100.10 dst 198.51.100.22 \\\tproto esp spi 0xc1234567 reqid 1 mode tunnel \\\treplay-window 32 flag af-unspec \\\tencap type espinudp sport 4500 dport 4500 addr 0.0.0.0 \\\tanti-replay context: seq 0x0, oseq 0x0, bitmap 0x00000000 \\\tif_id 0xca\n" +
		"src 198.51.100.22 dst 198.51.100.10 \\\tproto esp spi 0xc7654321 reqid 1 mode tunnel \\\treplay-window 32 flag af-unspec \\\tencap type espinudp sport 4500 dport 4500 addr 0.0.0.0 \\\tanti-replay context: seq 0x0, oseq 0x0, bitmap 0x00000000 \\\tif_id 0xca\n"
	states, err := ParseKernelStates(stateOut)
	if err != nil {
		t.Fatalf("ParseKernelStates: %v", err)
	}
	if len(states) != 2 || states[0].IfID != 202 || states[0].SPI != 0xc1234567 || states[1].SPI != 0xc7654321 {
		t.Fatalf("unexpected parsed states: %+v", states)
	}

	policyOut := "" +
		"src 0.0.0.0/0 dst 0.0.0.0/0 \\\tdir out priority 399999 ptype main \\\tif_id 0xca \\\ttmpl src 198.51.100.10 dst 198.51.100.22 \\\t\tproto esp reqid 1 mode tunnel\n" +
		"src 0.0.0.0/0 dst 0.0.0.0/0 \\\tdir fwd priority 399999 ptype main \\\tif_id 0xca \\\ttmpl src 198.51.100.22 dst 198.51.100.10 \\\t\tproto esp reqid 1 mode tunnel\n" +
		"src 0.0.0.0/0 dst 0.0.0.0/0 \\\tdir in priority 399999 ptype main \\\tif_id 0xca \\\ttmpl src 198.51.100.22 dst 198.51.100.10 \\\t\tproto esp reqid 1 mode tunnel\n"
	policies, err := ParseKernelPolicies(policyOut)
	if err != nil {
		t.Fatalf("ParseKernelPolicies: %v", err)
	}
	if len(policies) != 3 || policies[0].Policy.IfID != 202 || policies[0].Policy.Source != "0.0.0.0/0" {
		t.Fatalf("unexpected parsed policies: %+v", policies)
	}
}

func TestParseVICIAndCorrelateIKEv1RekeyedChildCoexistence(t *testing.T) {
	p, err := profile.LoadProfile(filepath.Join("..", "..", "config", "esports-multi-ob-hillstone.example.yaml"))
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	one := 1
	if p.Security == nil {
		t.Fatal("expected security block")
	}
	p.Security.IKEVersion = &one
	m, err := manifest.BuildManifest(p)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}

	var ob1 manifest.Link
	for _, l := range m.Links {
		if l.SiteID == "ob-venue-1" {
			ob1 = l
			break
		}
	}

	mkChild := func(uid, state, spiIn, spiOut string, bytesIn, bytesOut uint64) map[string]any {
		return map[string]any{
			"name":         ob1.Child(),
			"uniqueid":     uid,
			"reqid":        "1",
			"state":        state,
			"protocol":     "ESP",
			"mode":         "TUNNEL",
			"spi-in":       spiIn,
			"spi-out":      spiOut,
			"if-id-in":     fmt.Sprintf("%08x", ob1.IfID),
			"if-id-out":    fmt.Sprintf("%08x", ob1.IfID),
			"local-ts":     []string{"0.0.0.0/0"},
			"remote-ts":    []string{"0.0.0.0/0"},
			"encr-alg":     "AES_CBC",
			"encr-keysize": "256",
			"integ-alg":    "HMAC_SHA2_256_128",
			"dh-group":     "MODP_2048",
			"bytes-in":     fmt.Sprintf("%d", bytesIn),
			"bytes-out":    fmt.Sprintf("%d", bytesOut),
			"packets-in":   "3",
			"packets-out":  "4",
		}
	}

	ev := map[string]any{
		ob1.Name(): map[string]any{
			"version":       "1",
			"uniqueid":      "75",
			"state":         "ESTABLISHED",
			"local-host":    ob1.Source,
			"remote-host":   ob1.Peer,
			"local-id":      ob1.LocalID,
			"remote-id":     ob1.RemoteID,
			"initiator-spi": "c8fdadcd5bd41b7e",
			"responder-spi": "251f20287b673e4d",
			"encr-alg":      "AES_CBC",
			"encr-keysize":  "256",
			"integ-alg":     "HMAC_SHA2_256_128",
			"prf-alg":       "PRF_HMAC_SHA2_256",
			"dh-group":      "MODP_2048",
			"child-sas": map[string]any{
				ob1.Child() + "-8": mkChild("8", "REKEYED", "c28446e2", "74d2bd41", 0, 0),
				ob1.Child() + "-9": mkChild("9", "INSTALLED", "c56c12cf", "78d2bd41", 120, 240),
			},
		},
	}

	snap, err := ParseVICI([]map[string]any{ev}, m)
	if err != nil {
		t.Fatalf("expected REKEYED + INSTALLED coexistence to parse cleanly, got: %v", err)
	}
	ike := snap.Get(ob1.Name())
	if ike == nil || ike.Child == nil || ike.Child.UniqueID != 9 || ike.Child.Counts != [4]uint64{120, 240, 3, 4} {
		t.Fatalf("unexpected parsed active IKEv1 child: %+v", ike)
	}
	if len(ike.RetiredStates) != 2 {
		t.Fatalf("expected 2 retired XFRM states from REKEYED child, got %d", len(ike.RetiredStates))
	}

	stActiveIn := State{ob1.Peer, ob1.Source, 0xc56c12cf, 1, ob1.IfID}
	stActiveOut := State{ob1.Source, ob1.Peer, 0x78d2bd41, 1, ob1.IfID}
	stOldIn := State{ob1.Peer, ob1.Source, 0xc28446e2, 1, ob1.IfID}
	stOldOut := State{ob1.Source, ob1.Peer, 0x74d2bd41, 1, ob1.IfID}
	spiIn, spiOut := stActiveIn.SPI, stActiveOut.SPI
	policies := []PolicyEntry{
		{Policy{"0.0.0.0/0", "0.0.0.0/0", "out", ob1.Source, ob1.Peer, 1, ob1.IfID}, &spiOut},
		{Policy{"0.0.0.0/0", "0.0.0.0/0", "in", ob1.Peer, ob1.Source, 1, ob1.IfID}, &spiIn},
		{Policy{"0.0.0.0/0", "0.0.0.0/0", "fwd", ob1.Peer, ob1.Source, 1, ob1.IfID}, &spiIn},
	}

	for _, states := range [][]State{
		{stOldIn, stOldOut, stActiveIn, stActiveOut},
		{stOldIn, stActiveIn, stActiveOut},
		{stActiveIn, stActiveOut},
	} {
		if err := Correlate(snap, m, states, policies); err != nil {
			t.Fatalf("expected Correlate to pass for %d kernel states, got: %v", len(states), err)
		}
	}

	// Missing required active state must still fail.
	if err := Correlate(snap, m, []State{stOldIn, stOldOut, stActiveIn}, policies); err == nil {
		t.Fatal("expected Correlate failure when active outbound SPI is missing")
	}

	// Foreign/unknown SPI in kernel must still fail.
	foreign := State{ob1.Source, ob1.Peer, 0xdeadbeef, 1, ob1.IfID}
	if err := Correlate(snap, m, []State{stActiveIn, stActiveOut, foreign}, policies); err == nil {
		t.Fatal("expected Correlate failure when unknown SPI is present")
	}

	// In IKEv1, parallel Quick Mode INSTALLED children merge cleanly (winner #9, #8 in RetiredStates, summed counts).
	ev[ob1.Name()].(map[string]any)["child-sas"] = map[string]any{
		ob1.Child() + "-8": mkChild("8", "INSTALLED", "c28446e2", "74d2bd41", 30, 60),
		ob1.Child() + "-9": mkChild("9", "INSTALLED", "c56c12cf", "78d2bd41", 120, 240),
	}
	snapMerged, err := ParseVICI([]map[string]any{ev}, m)
	if err != nil {
		t.Fatalf("expected IKEv1 parallel INSTALLED children to merge cleanly, got: %v", err)
	}
	mergedIKE := snapMerged.Get(ob1.Name())
	if mergedIKE == nil || mergedIKE.Child == nil || mergedIKE.Child.UniqueID != 9 || mergedIKE.Child.Counts != [4]uint64{150, 300, 6, 8} || len(mergedIKE.RetiredStates) != 2 {
		t.Fatalf("unexpected merged parallel IKEv1 child result: %+v", mergedIKE)
	}
	if err := Correlate(snapMerged, m, []State{stOldIn, stOldOut, stActiveIn, stActiveOut}, policies); err != nil {
		t.Fatalf("expected Correlate to pass with 4 states for merged IKEv1 parallel children: %v", err)
	}

	// IKEv2 must STILL reject duplicate INSTALLED children and duplicate IKE SAs.
	two := 2
	p.Security.IKEVersion = &two
	mV2, err := manifest.BuildManifest(p)
	if err != nil {
		t.Fatalf("BuildManifest v2: %v", err)
	}
	var ob1V2 manifest.Link
	for _, l := range mV2.Links {
		if l.SiteID == "ob-venue-1" {
			ob1V2 = l
			break
		}
	}
	evV2 := map[string]any{
		ob1V2.Name(): map[string]any{
			"version":       "2",
			"uniqueid":      "75",
			"state":         "ESTABLISHED",
			"local-host":    ob1V2.Source,
			"remote-host":   ob1V2.Peer,
			"local-id":      ob1V2.LocalID,
			"remote-id":     ob1V2.RemoteID,
			"initiator-spi": "c8fdadcd5bd41b7e",
			"responder-spi": "251f20287b673e4d",
			"encr-alg":      "AES_CBC",
			"encr-keysize":  "256",
			"integ-alg":     "HMAC_SHA2_256_128",
			"prf-alg":       "PRF_HMAC_SHA2_256",
			"dh-group":      "MODP_2048",
			"child-sas": map[string]any{
				ob1V2.Child() + "-8": mkChild("8", "INSTALLED", "c28446e2", "74d2bd41", 0, 0),
				ob1V2.Child() + "-9": mkChild("9", "INSTALLED", "c56c12cf", "78d2bd41", 120, 240),
			},
		},
	}
	if _, err := ParseVICI([]map[string]any{evV2}, mV2); err == nil || !strings.Contains(err.Error(), "Multiple CHILD generations") {
		t.Fatalf("expected IKEv2 duplicate INSTALLED children to fail, got %v", err)
	}
	evV2[ob1V2.Name()].(map[string]any)["child-sas"] = map[string]any{
		ob1V2.Child() + "-9": mkChild("9", "INSTALLED", "c56c12cf", "78d2bd41", 120, 240),
	}
	if _, err := ParseVICI([]map[string]any{evV2, evV2}, mV2); err == nil || !strings.Contains(err.Error(), "Multiple IKE generations") {
		t.Fatalf("expected IKEv2 duplicate IKE SAs to fail, got %v", err)
	}
	oneBack := 1
	p.Security.IKEVersion = &oneBack
	ev[ob1.Name()].(map[string]any)["child-sas"] = map[string]any{
		ob1.Child() + "-8": mkChild("8", "REKEYED", "c28446e2", "74d2bd41", 0, 0),
		ob1.Child() + "-9": mkChild("9", "INSTALLED", "c56c12cf", "78d2bd41", 120, 240),
	}

	// Transient REKEYING state must trigger transition retry.
	rekeying := mkChild("8", "REKEYING", "c28446e2", "74d2bd41", 0, 0)
	ev[ob1.Name()].(map[string]any)["child-sas"] = map[string]any{
		ob1.Child() + "-8": rekeying,
		ob1.Child() + "-9": mkChild("9", "INSTALLED", "c56c12cf", "78d2bd41", 120, 240),
	}
	if _, err := ParseVICI([]map[string]any{ev}, m); err == nil || !strings.Contains(err.Error(), "stable installed state") {
		t.Fatalf("expected REKEYING child to return transition error, got %v", err)
	}

	// Ownership/selector tampering even on REKEYED child must still be rejected.
	badRekeyed := mkChild("8", "REKEYED", "c28446e2", "74d2bd41", 0, 0)
	badRekeyed["remote-ts"] = []string{"10.101.10.0/24"}
	ev[ob1.Name()].(map[string]any)["child-sas"] = map[string]any{
		ob1.Child() + "-8": badRekeyed,
		ob1.Child() + "-9": mkChild("9", "INSTALLED", "c56c12cf", "78d2bd41", 120, 240),
	}
	if _, err := ParseVICI([]map[string]any{ev}, m); err == nil || !strings.Contains(err.Error(), "CHILD selector") {
		t.Fatalf("expected tampered selector on REKEYED child to fail, got %v", err)
	}
}

func TestParseVICIAndCorrelateIKEv1MultiIKEGenerations(t *testing.T) {
	p, err := profile.LoadProfile(filepath.Join("..", "..", "config", "esports-multi-ob-hillstone.example.yaml"))
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	one := 1
	p.Security.IKEVersion = &one
	m, err := manifest.BuildManifest(p)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}

	var ob1 manifest.Link
	for _, l := range m.Links {
		if l.SiteID == "ob-venue-1" {
			ob1 = l
			break
		}
	}

	mkChild := func(uid, state, spiIn, spiOut string, bytesIn, bytesOut uint64) map[string]any {
		return map[string]any{
			"name":         ob1.Child(),
			"uniqueid":     uid,
			"reqid":        "1",
			"state":        state,
			"protocol":     "ESP",
			"mode":         "TUNNEL",
			"spi-in":       spiIn,
			"spi-out":      spiOut,
			"if-id-in":     fmt.Sprintf("%08x", ob1.IfID),
			"if-id-out":    fmt.Sprintf("%08x", ob1.IfID),
			"local-ts":     []string{"0.0.0.0/0"},
			"remote-ts":    []string{"0.0.0.0/0"},
			"encr-alg":     "AES_CBC",
			"encr-keysize": "256",
			"integ-alg":    "HMAC_SHA2_256_128",
			"dh-group":     "MODP_2048",
			"bytes-in":     fmt.Sprintf("%d", bytesIn),
			"bytes-out":    fmt.Sprintf("%d", bytesOut),
			"packets-in":   "1",
			"packets-out":  "2",
		}
	}
	mkIKE := func(uid, state string, children map[string]any) map[string]any {
		return map[string]any{
			ob1.Name(): map[string]any{
				"version":       "1",
				"uniqueid":      uid,
				"state":         state,
				"local-host":    ob1.Source,
				"remote-host":   ob1.Peer,
				"local-id":      ob1.LocalID,
				"remote-id":     ob1.RemoteID,
				"initiator-spi": "c8fdadcd5bd41b7e",
				"responder-spi": "251f20287b673e4d",
				"encr-alg":      "AES_CBC",
				"encr-keysize":  "256",
				"integ-alg":     "HMAC_SHA2_256_128",
				"dh-group":      "MODP_2048",
				"child-sas":     children,
			},
		}
	}

	// Case 1: Two ESTABLISHED IKEv1 SAs (#75 with #8 REKEYED + #9 INSTALLED, #76 with #10 INSTALLED).
	ev75 := mkIKE("75", "ESTABLISHED", map[string]any{
		ob1.Child() + "-8": mkChild("8", "REKEYED", "c28446e2", "74d2bd41", 0, 0),
		ob1.Child() + "-9": mkChild("9", "INSTALLED", "c56c12cf", "78d2bd41", 100, 200),
	})
	ev76 := mkIKE("76", "ESTABLISHED", map[string]any{
		ob1.Child() + "-10": mkChild("10", "INSTALLED", "d1111111", "81111111", 50, 80),
	})

	snap, err := ParseVICI([]map[string]any{ev75, ev76}, m)
	if err != nil {
		t.Fatalf("expected multi-generation IKEv1 ParseVICI to pass, got: %v", err)
	}
	ike := snap.Get(ob1.Name())
	if ike == nil || ike.UniqueID != 76 || ike.Child == nil || ike.Child.UniqueID != 10 {
		t.Fatalf("expected primary IKE #76 / CHILD #10, got %+v", ike)
	}
	if len(ike.AllUniqueIDs()) != 2 || ike.AllUniqueIDs()[0] != 76 || ike.AllUniqueIDs()[1] != 75 {
		t.Fatalf("unexpected AllUniqueIDs: %v", ike.AllUniqueIDs())
	}
	if ike.Child.Counts != [4]uint64{150, 280, 2, 4} {
		t.Fatalf("expected summed counters [150 280 2 4], got %v", ike.Child.Counts)
	}
	if len(ike.RetiredStates) != 4 {
		t.Fatalf("expected 4 retired XFRM states (#8 + #9), got %d", len(ike.RetiredStates))
	}

	st10In := State{ob1.Peer, ob1.Source, 0xd1111111, 1, ob1.IfID}
	st10Out := State{ob1.Source, ob1.Peer, 0x81111111, 1, ob1.IfID}
	st9In := State{ob1.Peer, ob1.Source, 0xc56c12cf, 1, ob1.IfID}
	st9Out := State{ob1.Source, ob1.Peer, 0x78d2bd41, 1, ob1.IfID}
	st8In := State{ob1.Peer, ob1.Source, 0xc28446e2, 1, ob1.IfID}
	st8Out := State{ob1.Source, ob1.Peer, 0x74d2bd41, 1, ob1.IfID}
	spiIn, spiOut := st10In.SPI, st10Out.SPI
	policies := []PolicyEntry{
		{Policy{"0.0.0.0/0", "0.0.0.0/0", "out", ob1.Source, ob1.Peer, 1, ob1.IfID}, &spiOut},
		{Policy{"0.0.0.0/0", "0.0.0.0/0", "in", ob1.Peer, ob1.Source, 1, ob1.IfID}, &spiIn},
		{Policy{"0.0.0.0/0", "0.0.0.0/0", "fwd", ob1.Peer, ob1.Source, 1, ob1.IfID}, &spiIn},
	}

	for _, states := range [][]State{
		{st8In, st8Out, st9In, st9Out, st10In, st10Out},
		{st9In, st9Out, st10In, st10Out},
		{st10In, st10Out},
	} {
		if err := Correlate(snap, m, states, policies); err != nil {
			t.Fatalf("expected Correlate to pass for %d states, got: %v", len(states), err)
		}
	}
	if err := Correlate(snap, m, []State{st9In, st9Out, st10In}, policies); err == nil {
		t.Fatal("expected Correlate failure when primary active SPI is missing")
	}
	if err := Correlate(snap, m, []State{st10In, st10Out, {ob1.Source, ob1.Peer, 0xdeadbeef, 1, ob1.IfID}}, policies); err == nil {
		t.Fatal("expected Correlate failure when unknown SPI is present")
	}

	// Case 2: One ESTABLISHED IKEv1 SA (#75 with #9) + one CONNECTING IKEv1 SA (#77) -> succeeds with #75 primary.
	ev75Simple := mkIKE("75", "ESTABLISHED", map[string]any{
		ob1.Child() + "-9": mkChild("9", "INSTALLED", "c56c12cf", "78d2bd41", 100, 200),
	})
	ev77Conn := mkIKE("77", "CONNECTING", nil)
	snapConn, err := ParseVICI([]map[string]any{ev75Simple, ev77Conn}, m)
	if err != nil {
		t.Fatalf("expected ESTABLISHED + CONNECTING IKEv1 coexistence to pass, got: %v", err)
	}
	ikeConn := snapConn.Get(ob1.Name())
	if ikeConn.UniqueID != 75 || len(ikeConn.AllUniqueIDs()) != 2 || ikeConn.AllUniqueIDs()[1] != 77 {
		t.Fatalf("unexpected ESTABLISHED+CONNECTING merge result: %+v", ikeConn)
	}

	// Case 3: Only CONNECTING IKEv1 SA -> must still fail with transition.
	if _, err := ParseVICI([]map[string]any{ev77Conn}, m); err == nil || !strings.Contains(err.Error(), "established state") {
		t.Fatalf("expected solitary CONNECTING IKEv1 SA to fail transition, got %v", err)
	}

	// Case 4: One ESTABLISHED + one wrong-proposal IKEv1 SA -> must fail UNOWNED_SA immediately.
	evBad := mkIKE("78", "ESTABLISHED", nil)
	evBad[ob1.Name()].(map[string]any)["dh-group"] = "MODP_1024"
	if _, err := ParseVICI([]map[string]any{ev75Simple, evBad}, m); err == nil || !strings.Contains(err.Error(), "differs from the active manifest") {
		t.Fatalf("expected unowned secondary IKEv1 SA to be rejected, got %v", err)
	}
}
