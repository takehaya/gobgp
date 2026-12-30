package server

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// seq < 0 leaves the MAC Mobility community out.
func mobilityTestPath(t *testing.T, src *table.PeerInfo, rd uint16, esi bgp.EthernetSegmentIdentifier, seq int64, nh string) *table.Path {
	ecs := []bgp.ExtendedCommunityInterface{bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 1, true)}
	if seq >= 0 {
		ecs = append(ecs, bgp.NewMacMobilityExtended(uint32(seq), false))
	}
	p := newEVPNMacRoutePath(t, src, rd, esi, evpnMac, netip.Addr{}, ecs, false)
	p.SetNexthop(netip.MustParseAddr(nh))
	return p
}

func mobilityTestSequence(p *table.Path) int64 {
	for _, ec := range p.GetExtCommunities() {
		if m, ok := ec.(*bgp.MacMobilityExtended); ok {
			return int64(m.Sequence)
		}
	}
	return -1
}

// A local route and a received one with equal sequence and different ESI.
func TestLocalMACSurvivesEqualSequence(t *testing.T) {
	var zero bgp.EthernetSegmentIdentifier
	for _, tc := range []struct {
		name            string
		localESI, peer  bgp.EthernetSegmentIdentifier
		seq             int64
		localNH, peerNH string
	}{
		{"zero local, segment peer, none, peer lower v6", zero, evpnESI1, -1, "2001:db8::2", "2001:db8::1"},
		{"zero local, segment peer, none, peer higher v6", zero, evpnESI1, -1, "2001:db8::2", "2001:db8::3"},
		{"zero local, segment peer, seq 5, peer lower v6", zero, evpnESI1, 5, "2001:db8::2", "2001:db8::1"},
		{"segment local, zero peer, none, peer lower v6", evpnESI1, zero, -1, "2001:db8::2", "2001:db8::1"},
		{"two segments, none, peer lower v4", evpnESI1, evpnESI2, -1, "10.0.0.2", "10.0.0.1"},
		{"two segments, none, local unspecified", evpnESI1, evpnESI2, -1, "::", "2001:db8::1"},
		{"zero both, none, peer lower", zero, zero, -1, "2001:db8::2", "2001:db8::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startEVPNTestServer(t)
			p := newEVPNTestPeer(t, s, "10.1.142.66")
			id := addForUUID(t, s, "", toPathApiUtil(mobilityTestPath(t, nil, 1, tc.localESI, tc.seq, tc.localNH)))
			require.NotNil(t, s.uuidMap.get(id))
			s.propagateUpdate(p, []*table.Path{mobilityTestPath(t, p.peerInfo.Load(), 2, tc.peer, tc.seq, tc.peerNH)})
			require.NotNil(t, s.uuidMap.get(id))
		})
	}
}

// AddPath of a local route while a peer's route for the MAC is in the table.
func TestAddPathMACCompatibility(t *testing.T) {
	var zero bgp.EthernetSegmentIdentifier
	for _, tc := range []struct {
		name                string
		localESI, peer      bgp.EthernetSegmentIdentifier
		local, remote, want int64 // -1 means refused
	}{
		{"zero/zero, explicit 3 under peer 5", zero, zero, 3, 5, -1},
		{"zero/zero, explicit 6 over peer 5", zero, zero, 6, 5, 6},
		{"zero/zero, none, peer 5", zero, zero, -1, 5, 6},
		{"same segment, none, peer 5", evpnESI1, evpnESI1, -1, 5, 6},
		{"same segment, explicit 5, peer 5", evpnESI1, evpnESI1, 5, 5, -1},
		{"other segment, none, peer 5", evpnESI1, evpnESI2, -1, 5, 6},
		{"other segment, explicit 3, peer 5", evpnESI1, evpnESI2, 3, 5, -1},
		{"zero/zero, none, peer max", zero, zero, -1, 4294967295, 0},
		{"zero/zero, none, peer none", zero, zero, -1, -1, 0},
		{"zero/segment, none, peer none", zero, evpnESI1, -1, -1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startEVPNTestServer(t)
			p := newEVPNTestPeer(t, s, "10.1.142.66")
			s.propagateUpdate(p, []*table.Path{mobilityTestPath(t, p.peerInfo.Load(), 2, tc.peer, tc.remote, "2001:db8::1")})
			r, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{toPathApiUtil(mobilityTestPath(t, nil, 1, tc.localESI, tc.local, "2001:db8::2"))}})
			if tc.want < 0 {
				require.EqualError(t, err, "invalid MAC mobility sequence number")
				return
			}
			require.NoError(t, err)
			require.Len(t, r, 1)
			require.NoError(t, r[0].Error)
			installed := s.uuidMap.get(r[0].UUID)
			require.NotNil(t, installed)
			require.Equal(t, tc.want, mobilityTestSequence(installed))
		})
	}
}

// Both PEs see a transit next hop below either origin. Repeated updates
// must not delete both UUIDs, which would let each PE try to restore.
func TestRewrittenNextHopKeepsBothLocalMACs(t *testing.T) {
	for i, own := range []bgp.EthernetSegmentIdentifier{evpnESI1, evpnESI2} {
		s := startEVPNTestServer(t)
		peer := newEVPNTestPeer(t, s, "10.1.142.66")
		local := mobilityTestPath(t, nil, uint16(1+i), own, 5, []string{"2001:db8::2", "2001:db8::3"}[i])
		r, err := s.AddEVPNMacPathOnSegment(toPathApiUtil(local))
		require.NoError(t, err)
		require.NotNil(t, r)
		for range 3 {
			remote := mobilityTestPath(t, peer.peerInfo.Load(), uint16(2-i), []bgp.EthernetSegmentIdentifier{evpnESI2, evpnESI1}[i], 5, "2001:db8::1")
			s.propagateUpdate(peer, []*table.Path{remote})
			require.True(t, s.HasLocalPath(r.UUID))
			s.propagateUpdate(peer, []*table.Path{remote.Clone(true)})
			restored, err := s.RestoreEVPNMacPathOnSegment(toPathApiUtil(local), table.WireESI(own))
			require.NoError(t, err)
			require.Nil(t, restored)
			require.True(t, s.HasLocalPath(r.UUID))
		}
	}
}

func TestAddEVPNMacPathOnSegment(t *testing.T) {
	for _, tc := range []struct {
		name  string
		other bgp.EthernetSegmentIdentifier
		seq   int64
		want  int64
	}{
		{"shared", evpnESI1, 5, 5},
		{"move", evpnESI2, 5, 6},
		{"exhausted", evpnESI2, 4294967295, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startEVPNTestServer(t)
			peer := newEVPNTestPeer(t, s, "10.1.142.66")
			remote := mobilityTestPath(t, peer.peerInfo.Load(), 2, tc.other, tc.seq, "2001:db8::1")
			s.propagateUpdate(peer, []*table.Path{remote})
			local := mobilityTestPath(t, nil, 1, evpnESI1, 3, "2001:db8::2")
			r, err := s.AddEVPNMacPathOnSegment(toPathApiUtil(local))
			require.NoError(t, err)
			if tc.want < 0 {
				require.Nil(t, r)
				return
			}
			require.NotNil(t, r)
			require.Equal(t, uint32(tc.want), r.Sequence)
			require.Equal(t, tc.want, mobilityTestSequence(s.uuidMap.get(r.UUID)))
		})
	}
}

// The previous publication is still indexed during a rewrite. It must
// neither hide a real move nor raise the next IP sibling a second time.
func TestSegmentRewriteMinimum(t *testing.T) {
	peer := &table.PeerInfo{Address: netip.MustParseAddr("10.1.142.66")}
	local := newEVPNMacPath(t, nil, 1, evpnESI1, 6, false)
	remote := newEVPNMacPath(t, peer, 2, evpnESI1, 6, false)
	var zero bgp.EthernetSegmentIdentifier
	fallback := newEVPNMacPath(t, nil, 1, zero, 6, false)
	want := fallback.GetNlri().(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute)
	for _, paths := range [][]*table.Path{{local, remote}, {remote, local}, {local}, {local, remote, fallback}} {
		m, ok := macMobilityMinimum(want, paths)
		require.True(t, ok)
		expected := uint32(6)
		if len(paths) == 2 {
			expected++
		}
		require.Equal(t, expected, m.Sequence)
	}
}
