package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

func buildTestOpaqueNLRI(rd uint32, ipv4 [4]byte, qfi uint8, arg uint32, extra []byte) []byte {
	payloadLen := 8 + 1 + 4 + 1 + 4 + len(extra)
	buf := make([]byte, 0, 2+payloadLen)
	buf = append(buf, 1, byte(payloadLen))
	var rdBytes [8]byte
	binary.BigEndian.PutUint16(rdBytes[2:4], 65000)
	binary.BigEndian.PutUint32(rdBytes[4:8], rd)
	buf = append(buf, rdBytes[:]...)
	buf = append(buf, 24)
	buf = append(buf, ipv4[:]...)
	buf = append(buf, qfi)
	var argBytes [4]byte
	binary.BigEndian.PutUint32(argBytes[:], arg)
	buf = append(buf, argBytes[:]...)
	buf = append(buf, extra...)
	return buf
}

func startTestBgpSpeaker(t *testing.T, asn uint32, routerID string, port int32) *BgpServer {
	t.Helper()
	s := NewBgpServer()
	go s.Serve()
	t.Cleanup(func() {
		_ = s.StopBgp(context.Background(), &api.StopBgpRequest{})
		s.Stop()
	})
	if err := s.StartBgp(context.Background(), &api.StartBgpRequest{
		Global: &api.Global{
			Asn:        asn,
			RouterId:   routerID,
			ListenPort: port,
		},
	}); err != nil {
		t.Fatalf("StartBgp(%s): %v", routerID, err)
	}
	return s
}

func waitOpaquePeersEstablished(t *testing.T, s *BgpServer, wantPeers int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		established := 0
		_ = s.ListPeer(context.Background(), &api.ListPeerRequest{}, func(p *api.Peer) {
			if p.GetState().GetSessionState() == api.PeerState_SESSION_STATE_ESTABLISHED {
				established++
			}
		})
		if established >= wantPeers {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d established peers", wantPeers)
}

func TestOpaqueFamilyRouteReflectorE2E(t *testing.T) {
	fam := bgp.NewFamily(bgp.AFI_IP, 220)
	framer, err := bgp.NewOpaqueFramer(bgp.OpaqueFramingSpec{
		HeaderBeforeLen: 1,
		LengthFieldLen:  1,
		KeyBytes:        15,
	})
	if err != nil {
		t.Fatalf("NewOpaqueFramer: %v", err)
	}
	if err := bgp.RegisterOpaqueFamily(bgp.OpaqueFamilyRegistration{
		Family: fam,
		Name:   "slice_session_v4",
		Framer: framer,
		IsVPN:  true,
	}); err != nil {
		t.Fatalf("RegisterOpaqueFamily: %v", err)
	}
	defer bgp.UnregisterOpaqueFamily(fam)

	const (
		rrPort  = 17920
		pe1Port = 17921
		pe2Port = 17922
	)
	rr := startTestBgpSpeaker(t, 65000, "10.0.0.10", rrPort)
	pe1 := startTestBgpSpeaker(t, 65000, "10.0.0.1", pe1Port)
	pe2 := startTestBgpSpeaker(t, 65000, "10.0.0.2", pe2Port)

	afiSafis := []*api.AfiSafi{
		{Config: &api.AfiSafiConfig{Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_MPLS_VPN}, Enabled: true}},
		{Config: &api.AfiSafiConfig{Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_Safi(220)}, Enabled: true}},
	}
	addPeer := func(s *BgpServer, addr string, remotePort uint32, passive, rrClient bool) {
		p := &api.Peer{
			Conf:      &api.PeerConf{NeighborAddress: addr, PeerAsn: 65000},
			Transport: &api.Transport{RemotePort: remotePort, PassiveMode: passive},
			Timers:    &api.Timers{Config: &api.TimersConfig{ConnectRetry: 1, HoldTime: 30, KeepaliveInterval: 10}},
			AfiSafis:  afiSafis,
		}
		if rrClient {
			p.RouteReflector = &api.RouteReflector{RouteReflectorClient: true, RouteReflectorClusterId: "10.0.0.10"}
		}
		if err := s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p}); err != nil {
			t.Fatalf("AddPeer(%s): %v", addr, err)
		}
	}

	addPeer(rr, "127.0.0.1", pe1Port, true, true)
	addPeer(rr, "127.0.0.2", pe2Port, true, true)
	// PE1 dials RR from 127.0.0.1, PE2 dials RR from 127.0.0.2.
	p1 := &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65000},
		Transport: &api.Transport{LocalAddress: "127.0.0.1", RemotePort: rrPort},
		Timers:    &api.Timers{Config: &api.TimersConfig{ConnectRetry: 1, HoldTime: 30, KeepaliveInterval: 10}},
		AfiSafis:  afiSafis,
	}
	if err := pe1.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p1}); err != nil {
		t.Fatalf("pe1 AddPeer: %v", err)
	}
	p2 := &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65000},
		Transport: &api.Transport{LocalAddress: "127.0.0.2", RemotePort: rrPort},
		Timers:    &api.Timers{Config: &api.TimersConfig{ConnectRetry: 1, HoldTime: 30, KeepaliveInterval: 10}},
		AfiSafis:  afiSafis,
	}
	if err := pe2.AddPeer(context.Background(), &api.AddPeerRequest{Peer: p2}); err != nil {
		t.Fatalf("pe2 AddPeer: %v", err)
	}

	waitOpaquePeersEstablished(t, rr, 2)
	waitOpaquePeersEstablished(t, pe1, 1)
	waitOpaquePeersEstablished(t, pe2, 1)

	nh := netip.MustParseAddr("fd00:1::1")
	originate := func(raw []byte) uuid.UUID {
		nlri, err := bgp.NewPluginOpaqueNLRI(fam, raw)
		if err != nil {
			t.Fatalf("NewPluginOpaqueNLRI: %v", err)
		}
		rt, _ := bgp.ParseRouteTarget("65000:100")
		mpReach, err := bgp.NewPathAttributeMpReachNLRI(fam, []bgp.PathNLRI{{NLRI: nlri}}, nh)
		if err != nil {
			t.Fatalf("NewPathAttributeMpReachNLRI: %v", err)
		}
		resps, err := pe1.AddPath(apiutil.AddPathRequest{
			Paths: []*apiutil.Path{{
				Family: fam,
				Nlri:   nlri,
				Attrs: []bgp.PathAttributeInterface{
					bgp.NewPathAttributeOrigin(0),
					bgp.NewPathAttributeExtendedCommunities([]bgp.ExtendedCommunityInterface{rt}),
					mpReach,
				},
			}},
		})
		if err != nil || len(resps) != 1 || resps[0].Error != nil {
			t.Fatalf("pe1.AddPath: err=%v resps=%+v", err, resps)
		}
		return resps[0].UUID
	}

	waitPE2 := func(wantCount int, wantRaw []byte) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var got [][]byte
			_ = pe2.ListPath(apiutil.ListPathRequest{TableType: api.TableType_TABLE_TYPE_GLOBAL, Family: fam}, func(_ bgp.NLRI, paths []*apiutil.Path) {
				for _, p := range paths {
					if o, ok := p.Nlri.(*bgp.PluginOpaqueNLRI); ok {
						got = append(got, o.RawBytes())
					}
				}
			})
			if len(got) == wantCount && (wantCount == 0 || bytes.Equal(got[0], wantRaw)) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("PE2 RIB did not converge to count=%d raw=%x", wantCount, wantRaw)
	}

	// 1. Originate initial session [QFI=5, Arg=0x11112222].
	raw1 := buildTestOpaqueNLRI(100, [4]byte{10, 200, 1, 0}, 5, 0x11112222, nil)
	_ = originate(raw1)
	waitPE2(1, raw1)

	// 2. Update non-key session fields [QFI=9, Arg=0x33334444, extra=0xAABB] for same (RD, 10.200.1.0/24).
	// GoBGP RIB MUST replace the single destination in-place (count == 1, no duplicate).
	raw2 := buildTestOpaqueNLRI(100, [4]byte{10, 200, 1, 0}, 9, 0x33334444, []byte{0xAA, 0xBB})
	uuid2 := originate(raw2)
	waitPE2(1, raw2)

	// 3. Withdraw by UUID -> PE2 RIB must become empty (0 destinations).
	if err := pe1.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{uuid2}}); err != nil {
		t.Fatalf("pe1.DeletePath: %v", err)
	}
	waitPE2(0, nil)
}
