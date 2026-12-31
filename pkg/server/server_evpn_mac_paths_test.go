// Copyright (C) 2026 Nippon Telegraph and Telephone Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"math"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

func newEVPNMacRoutePath(
	t testing.TB,
	source *table.PeerInfo,
	rdAdmin uint16,
	esi bgp.EthernetSegmentIdentifier,
	mac string,
	ip netip.Addr,
	rts []bgp.ExtendedCommunityInterface,
	isWithdraw bool,
) *table.Path {
	t.Helper()
	nh := netip.MustParseAddr("10.0.0.1")
	nlri, err := bgp.NewEVPNMacIPAdvertisementRoute(bgp.NewRouteDistinguisherTwoOctetAS(rdAdmin, 1), esi, 0, mac, ip, []uint32{100})
	require.NoError(t, err)
	mp, err := bgp.NewPathAttributeMpReachNLRI(bgp.RF_EVPN, []bgp.PathNLRI{{NLRI: nlri}}, nh)
	require.NoError(t, err)
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		mp,
		bgp.NewPathAttributeExtendedCommunities(rts),
	}
	return table.NewPath(bgp.RF_EVPN, source, bgp.PathNLRI{NLRI: nlri}, isWithdraw, attrs, time.Now(), false)
}

func TestListEVPNMacPaths(t *testing.T) {
	s := startEVPNTestServer(t)
	p1 := newEVPNTestPeer(t, s, "10.1.142.66")
	p2 := newEVPNTestPeer(t, s, "10.1.142.67")

	rt100 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 100, true)
	rt200 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 200, true)
	rt900 := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 900, true)

	const targetMAC, otherMAC = "02:01:00:00:00:01", "02:01:00:00:00:02"
	hw, err := net.ParseMAC(targetMAC)
	require.NoError(t, err)

	// Matching MAC-only path on rt100 from p1, matching MAC+IP path on both
	// rt100 and rt900 from p2, unrelated MAC on rt100, and same MAC in rt200.
	s.propagateUpdate(p1, []*table.Path{
		newEVPNMacRoutePath(t, p1.peerInfo.Load(), 1, evpnESI1, targetMAC, netip.Addr{}, []bgp.ExtendedCommunityInterface{rt100}, false),
		newEVPNMacRoutePath(t, p1.peerInfo.Load(), 3, evpnESI1, otherMAC, netip.Addr{}, []bgp.ExtendedCommunityInterface{rt100}, false),
	})
	s.propagateUpdate(p2, []*table.Path{
		newEVPNMacRoutePath(t, p2.peerInfo.Load(), 2, evpnESI2, targetMAC, netip.MustParseAddr("10.0.0.9"), []bgp.ExtendedCommunityInterface{rt100, rt900}, false),
		newEVPNMacRoutePath(t, p2.peerInfo.Load(), 4, evpnESI3, targetMAC, netip.Addr{}, []bgp.ExtendedCommunityInterface{rt200}, false),
	})

	var got []*apiutil.Path
	err = s.ListEVPNMacPaths([]bgp.ExtendedCommunityInterface{rt100, rt900}, hw, func(p *apiutil.Path) bool {
		got = append(got, p)
		return true
	})
	require.NoError(t, err)
	require.Len(t, got, 2, "path carrying both queried RTs must be reported once")

	stoppedAfterOne := 0
	err = s.ListEVPNMacPaths([]bgp.ExtendedCommunityInterface{rt100, rt900}, hw, func(*apiutil.Path) bool {
		stoppedAfterOne++
		return false
	})
	require.NoError(t, err)
	require.Equal(t, 1, stoppedAfterOne)

	// Replacing p1's path onto rt200 removes it from rt100's MAC index bucket.
	s.propagateUpdate(p1, []*table.Path{
		newEVPNMacRoutePath(t, p1.peerInfo.Load(), 1, evpnESI1, targetMAC, netip.Addr{}, []bgp.ExtendedCommunityInterface{rt200}, false),
	})
	got = nil
	err = s.ListEVPNMacPaths([]bgp.ExtendedCommunityInterface{rt100}, hw, func(p *apiutil.Path) bool {
		got = append(got, p)
		return true
	})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, p2.peerInfo.Load().Address, got[0].PeerAddress)

	// Withdrawing p2's path empties rt100's result.
	s.propagateUpdate(p2, []*table.Path{
		newEVPNMacRoutePath(t, p2.peerInfo.Load(), 2, evpnESI2, targetMAC, netip.MustParseAddr("10.0.0.9"), []bgp.ExtendedCommunityInterface{rt100, rt900}, true),
	})
	got = nil
	err = s.ListEVPNMacPaths([]bgp.ExtendedCommunityInterface{rt100, rt900}, hw, func(p *apiutil.Path) bool {
		got = append(got, p)
		return true
	})
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestListEVPNMacPathsUnstartedServer(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	t.Cleanup(func() { s.Stop() })

	hw, err := net.ParseMAC("02:01:00:00:00:01")
	require.NoError(t, err)
	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 100, true)
	err = s.ListEVPNMacPaths([]bgp.ExtendedCommunityInterface{rt}, hw, func(*apiutil.Path) bool { return true })
	require.Error(t, err)

	ctx := context.Background()
	require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{Asn: 1111, RouterId: "1.1.1.1", ListenPort: -1},
	}))
	require.NoError(t, s.StopBgp(ctx, &api.StopBgpRequest{}))
}

func TestListEVPNMacPathsSharedDestination(t *testing.T) {
	s := startEVPNTestServer(t)
	p1 := newEVPNTestPeer(t, s, "10.1.142.66")
	p2 := newEVPNTestPeer(t, s, "10.1.142.67")
	a := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 100, true)
	b := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 200, true)
	makePath := func(p *peer, rt bgp.ExtendedCommunityInterface, withdraw bool) *table.Path {
		return newEVPNMacRoutePath(t, p.peerInfo.Load(), 1, evpnESI1, evpnMac, netip.Addr{}, []bgp.ExtendedCommunityInterface{rt}, withdraw)
	}
	s.propagateUpdate(p1, []*table.Path{makePath(p1, a, false)})
	s.propagateUpdate(p2, []*table.Path{makePath(p2, b, false)})
	hw, err := net.ParseMAC(evpnMac)
	require.NoError(t, err)
	var got []netip.Addr
	err = s.ListEVPNMacPaths([]bgp.ExtendedCommunityInterface{nil, a, a}, hw, func(path *apiutil.Path) bool {
		got = append(got, path.PeerAddress)
		// The callback runs outside the server and table locks.
		s.propagateUpdate(p1, []*table.Path{makePath(p1, a, true)})
		return true
	})
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{p1.peerInfo.Load().Address}, got)
}

func TestRestoreEVPNMacPath(t *testing.T) {
	s := startEVPNTestServer(t)
	peer := newEVPNTestPeer(t, s, "10.1.142.66")
	local := toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, 0, false))
	_, err := s.RestoreEVPNMacPath(nil)
	require.Error(t, err)
	// A different IP on the same MAC can veto a restore. This peer
	// differs only in the ESI type and returns after the initial lookup.
	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 1, true)
	other := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 2, true)
	esi := evpnESI1
	esi.Type = bgp.ESI_MAC
	push := func(rt bgp.ExtendedCommunityInterface) {
		p := newEVPNMacRoutePath(t, peer.peerInfo.Load(), 2, esi, evpnMac, netip.MustParseAddr("192.0.2.9"), []bgp.ExtendedCommunityInterface{rt}, false)
		s.propagateUpdate(peer, []*table.Path{p})
	}
	push(rt)
	r, err := s.RestoreEVPNMacPath(local)
	require.NoError(t, err)
	require.Nil(t, r)
	push(other)
	r, err = s.RestoreEVPNMacPath(local)
	require.NoError(t, err)
	require.NotNil(t, r)
	r, err = s.RestoreEVPNMacPath(local)
	require.NoError(t, err)
	require.Nil(t, r, "already present")
}

func TestRestoreEVPNMacPathSegment(t *testing.T) {
	zero := bgp.EthernetSegmentIdentifier{Value: make([]byte, 9)}
	one := bgp.EthernetSegmentIdentifier{Value: []byte{1, 0, 0, 0, 0, 0, 0, 0, 0}}
	typed := bgp.EthernetSegmentIdentifier{Type: bgp.ESI_MAC, Value: zero.Value}
	for _, tc := range []struct {
		name        string
		local, peer bgp.EthernetSegmentIdentifier
		shared      bool
	}{
		{name: "single-homed", local: zero, peer: zero},
		{name: "implicit zero", peer: zero},
		{name: "short value", local: bgp.EthernetSegmentIdentifier{Value: []byte{1}}, peer: one, shared: true},
		{name: "nonzero type", local: typed, peer: typed, shared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startEVPNTestServer(t)
			p := newEVPNTestPeer(t, s, "10.1.142.66")
			remote := newEVPNMacPath(t, p.peerInfo.Load(), 2, tc.peer, 2, false)
			s.propagateUpdate(p, []*table.Path{remote})
			local := toPathApiUtil(newEVPNMacPath(t, nil, 1, tc.local, 0, false))
			r, err := s.RestoreEVPNMacPath(local)
			require.NoError(t, err)
			if tc.shared {
				require.NotNil(t, r)
				require.Equal(t, uint32(3), r.Sequence)
				return
			}
			require.Nil(t, r)
			mac, err := net.ParseMAC(evpnMac)
			require.NoError(t, err)
			paths := s.globalRib.GetPathListWithMac(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_EVPN}, remote.GetRouteTargets()[0], mac)
			require.Len(t, paths, 1)
			require.False(t, paths[0].IsLocal())
			s.propagateUpdate(p, []*table.Path{remote.Clone(true)})
			r, err = s.RestoreEVPNMacPath(local)
			require.NoError(t, err)
			require.NotNil(t, r, "the peer withdrew its MAC")
		})
	}
}

// A peer with the same RD may already own best when mobility removes
// the local path. The local producer still needs the precise withdrawal.
func TestEVPNMacWithdrawNonBest(t *testing.T) {
	s := startEVPNTestServer(t)
	p1 := newEVPNTestPeer(t, s, "10.1.142.66")
	p2 := newEVPNTestPeer(t, s, "10.1.142.67")
	local := newEVPNMacPath(t, nil, 1, evpnESI1, 5, false)
	other := newEVPNMacPath(t, p1.peerInfo.Load(), 1, evpnESI1, 6, false)
	other = table.NewPath(bgp.RF_EVPN, other.GetSource(), bgp.PathNLRI{NLRI: other.GetNlri()}, false, append(other.GetPathAttrs(), bgp.NewPathAttributeLocalPref(200)), time.Now(), false)
	s.propagateUpdate(nil, []*table.Path{local})
	s.propagateUpdate(p1, []*table.Path{other})
	best := s.globalRib.GetBestPathList(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_EVPN})
	require.Len(t, best, 1)
	require.False(t, best[0].IsLocal())
	mac, err := net.ParseMAC(evpnMac)
	require.NoError(t, err)
	paths := func() []*table.Path {
		return s.globalRib.GetPathListWithMac(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_EVPN}, local.GetRouteTargets()[0], mac)
	}
	require.Len(t, paths(), 2)
	events := make(chan *apiutil.Path, 8)
	record := func(paths []*apiutil.Path, _ time.Time) {
		for _, p := range paths {
			events <- p
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, s.WatchEvent(ctx, WatchEventMessageCallbacks{OnPathUpdate: record, OnBestPath: record}, WatchBestPath(false), WatchEVPNMacWithdraw()))
	s.propagateUpdate(p2, []*table.Path{newEVPNMacPath(t, p2.peerInfo.Load(), 2, evpnESI2, 7, false), newEVPNMacPath(t, p2.peerInfo.Load(), 2, evpnESI2, 7, true)})
	require.Len(t, paths(), 1)
	require.False(t, paths()[0].IsLocal())
	// The trigger's withdrawal follows the local withdrawal in this stream.
	var sawLocal bool
	for {
		select {
		case p := <-events:
			if !p.Withdrawal {
				continue
			}
			if p.PeerAddress == p2.peerInfo.Load().Address {
				require.True(t, sawLocal, "lost the local withdrawal while the same-RD peer stayed best")
				return
			}
			if !p.PeerAddress.IsValid() && p.Nlri.String() == local.GetNlri().String() {
				sawLocal = true
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing trigger withdrawal")
		}
	}
}

func TestRestoreEVPNMacSequence(t *testing.T) {
	s := startEVPNTestServer(t)
	p := newEVPNTestPeer(t, s, "10.1.142.66")
	local := newEVPNMacPath(t, nil, 1, evpnESI1, 5, false)
	s.propagateUpdate(p, []*table.Path{newEVPNMacPath(t, p.peerInfo.Load(), 2, evpnESI1, 6, false)})
	r, err := s.RestoreEVPNMacPath(toPathApiUtil(local))
	require.NoError(t, err)
	require.NotNil(t, r)
	mac, err := net.ParseMAC(evpnMac)
	require.NoError(t, err)
	for _, p := range s.globalRib.GetPathListWithMac(table.GLOBAL_RIB_NAME, 0, []bgp.Family{bgp.RF_EVPN}, local.GetRouteTargets()[0], mac) {
		if p.IsLocal() {
			require.Equal(t, uint32(7), getMacMobilityExtendedCommunity(0, mac, []*table.Path{p}).Sequence)
			return
		}
	}
	t.Fatal("no local route")
}

func TestRestoreEVPNMacImportPolicy(t *testing.T) {
	s := startEVPNTestServer(t)
	p := newEVPNTestPeer(t, s, "10.1.142.66")
	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 2, true)
	peerRoute := func(withdraw bool) *table.Path {
		return newEVPNMacRoutePath(t, p.peerInfo.Load(), 2, evpnESI2, evpnMac, netip.Addr{},
			[]bgp.ExtendedCommunityInterface{rt, bgp.NewMacMobilityExtended(7, false)}, withdraw)
	}
	s.propagateUpdate(p, []*table.Path{peerRoute(false)})
	local := toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, 5, false))
	a := &api.PolicyAssignment{
		Name: table.GLOBAL_RIB_NAME, Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT,
		DefaultAction: api.RouteAction_ROUTE_ACTION_REJECT,
	}
	ctx := context.Background()
	require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: a}))
	r, err := s.RestoreEVPNMacPath(local)
	require.NoError(t, err)
	require.Nil(t, r, "rejected by policy")

	pol := &api.Policy{Name: "additional-target", Statements: []*api.Statement{{
		Name: "add-target",
		Actions: &api.Actions{
			RouteAction:  api.RouteAction_ROUTE_ACTION_ACCEPT,
			ExtCommunity: &api.CommunityAction{Type: api.CommunityAction_TYPE_ADD, Communities: []string{"rt:65000:2"}},
		},
	}}}
	require.NoError(t, s.AddPolicy(ctx, &api.AddPolicyRequest{Policy: pol}))
	a.Policies = []*api.Policy{{Name: pol.Name}}
	require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: a}))
	r, err = s.RestoreEVPNMacPath(local)
	require.NoError(t, err)
	require.Nil(t, r, "competing path on the additional target")

	s.propagateUpdate(p, []*table.Path{peerRoute(true)})
	s.propagateUpdate(p, []*table.Path{newEVPNMacRoutePath(t, p.peerInfo.Load(), 3, evpnESI1, evpnMac, netip.Addr{},
		[]bgp.ExtendedCommunityInterface{rt, bgp.NewMacMobilityExtended(7, false)}, false)})
	r, err = s.RestoreEVPNMacPath(local)
	require.NoError(t, err)
	require.NotNil(t, r)
	require.Equal(t, uint32(8), r.Sequence)
	restored := s.uuidMap.get(r.UUID)
	require.True(t, restored.HasRouteTarget(rt))
	mac, err := net.ParseMAC(evpnMac)
	require.NoError(t, err)
	require.Equal(t, uint32(8), getMacMobilityExtendedCommunity(0, mac, []*table.Path{restored}).Sequence)
}

func TestRestoreEVPNMacMaxSequence(t *testing.T) {
	s := startEVPNTestServer(t)
	p := newEVPNTestPeer(t, s, "10.1.142.66")
	local := newEVPNMacPath(t, nil, 1, evpnESI1, 5, false)
	s.propagateUpdate(p, []*table.Path{newEVPNMacPath(t, p.peerInfo.Load(), 2, evpnESI1, math.MaxUint32, false)})
	r, err := s.RestoreEVPNMacPath(toPathApiUtil(local))
	require.Nil(t, r, "cannot advance beyond the largest sequence")
	require.NoError(t, err)
}

func TestRestoreEVPNMacPathOnSegment(t *testing.T) {
	var zero bgp.EthernetSegmentIdentifier
	id := table.WireESI(evpnESI1)
	s := startEVPNTestServer(t)
	for _, bad := range [][10]byte{{}, {255}, {1, 9: 1}, table.WireESI(evpnESI2)} {
		_, err := s.RestoreEVPNMacPathOnSegment(toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, 5, false)), bad)
		require.Error(t, err)
	}
	for _, tc := range []struct {
		name          string
		wire, remote  bgp.EthernetSegmentIdentifier
		seq           uint32
		sticky, allow bool
	}{
		{"both zero", zero, zero, 6, false, true},
		{"shared", evpnESI1, evpnESI1, 6, false, true},
		{"peer zero", evpnESI1, zero, 1, false, false},
		{"local zero", zero, evpnESI1, 1, false, false},
		{"other", evpnESI1, evpnESI2, 1, false, false},
		{"sticky", zero, zero, 0, true, false},
		{"maximum", zero, zero, math.MaxUint32, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startEVPNTestServer(t)
			peer := newEVPNTestPeer(t, s, "10.1.142.66")
			rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 1, true)
			remote := newEVPNMacRoutePath(t, peer.peerInfo.Load(), 2, tc.remote, evpnMac, netip.MustParseAddr("192.0.2.9"), []bgp.ExtendedCommunityInterface{rt, bgp.NewMacMobilityExtended(tc.seq, tc.sticky)}, false)
			s.propagateUpdate(peer, []*table.Path{remote})
			local := toPathApiUtil(newEVPNMacPath(t, nil, 1, tc.wire, 5, false))
			r, err := s.RestoreEVPNMacPathOnSegment(local, id)
			require.NoError(t, err)
			require.Equal(t, tc.allow, r != nil)
			if r != nil {
				want := uint32(7)
				if table.WireESI(tc.wire) != [10]byte{} {
					want = 6
				}
				require.Equal(t, want, r.Sequence)
				require.True(t, s.HasLocalPath(r.UUID))
				again, err := s.RestoreEVPNMacPathOnSegment(local, id)
				require.NoError(t, err)
				require.Nil(t, again)
			}
		})
	}
}

func TestEVPNMacMinimum(t *testing.T) {
	rt := bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, 1, true)
	source := &table.PeerInfo{Address: netip.MustParseAddr("10.0.0.2")}
	none := newEVPNMacRoutePath(t, source, 2, evpnESI1, evpnMac, netip.Addr{}, []bgp.ExtendedCommunityInterface{rt}, false)
	want := none.GetNlri().(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute)
	minimum, ok := macMobilityMinimum(want, []*table.Path{none})
	require.True(t, ok)
	require.Nil(t, minimum)
	same := newEVPNMacPath(t, source, 2, evpnESI1, 9, false)
	other := newEVPNMacPath(t, source, 3, evpnESI2, 9, false)
	for _, paths := range [][]*table.Path{{same, other}, {other, same}, {other}} {
		minimum, ok = macMobilityMinimum(want, paths)
		require.True(t, ok)
		require.Equal(t, uint32(11-len(paths)), minimum.Sequence)
	}
	_, ok = macMobilityMinimum(want, []*table.Path{newEVPNMacPath(t, source, 3, evpnESI2, math.MaxUint32, false)})
	require.False(t, ok)
}

func mobilityRT(n uint32) bgp.ExtendedCommunityInterface {
	return bgp.NewTwoOctetAsSpecificExtended(bgp.EC_SUBTYPE_ROUTE_TARGET, 65000, n, true)
}

func TestEVPNMACScopeWire(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ip     netip.Addr
		peerRT uint32
		sticky bool
	}{
		{"mac", netip.Addr{}, 0, false},
		{"ipv4", netip.MustParseAddr("192.0.2.1"), 0, false},
		{"ipv6-move", netip.MustParseAddr("2001:db8::1"), 150, false},
		{"sticky", netip.Addr{}, 150, true},
		{"l3-match", netip.MustParseAddr("192.0.2.2"), 900, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startEVPNTestServer(t)
			if tc.peerRT != 0 {
				p := newEVPNTestPeer(t, s, "10.1.142.66")
				remote := newEVPNMacRoutePath(t, p.peerInfo.Load(), 3, evpnESI2, evpnMac, netip.Addr{},
					[]bgp.ExtendedCommunityInterface{mobilityRT(tc.peerRT), bgp.NewMacMobilityExtended(7, false)}, false)
				s.propagateUpdate(p, []*table.Path{remote})
			}
			exts := []bgp.ExtendedCommunityInterface{mobilityRT(150)}
			if tc.ip.IsValid() {
				exts = append(exts, mobilityRT(900))
			}
			if tc.sticky {
				exts = append(exts, bgp.NewMacMobilityExtended(0, true))
			}
			local := toPathApiUtil(newEVPNMacRoutePath(t, nil, 1, evpnESI1, evpnMac, tc.ip, exts, false))
			added, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{local}})
			require.NoError(t, err)
			path := s.uuidMap.get(added[0].UUID)
			require.NotNil(t, path)
			require.NoError(t, s.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{added[0].UUID}}))
			local.MACScope = mobilityScope(t, 150)
			added, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{local}})
			require.NoError(t, err)
			scoped := s.uuidMap.get(added[0].UUID)
			require.NotNil(t, scoped)
			serialize := func(p *table.Path) []byte {
				msgs := table.CreateUpdateMsgFromPaths([]*table.Path{p})
				require.Len(t, msgs, 1)
				wire, err := msgs[0].Serialize()
				require.NoError(t, err)
				return wire
			}
			for _, withdraw := range []bool{false, true} {
				wire := serialize(path.Clone(withdraw))
				t.Logf("UPDATE %s %t %x", tc.name, withdraw, wire)
				if tc.peerRT != 900 || withdraw {
					require.Equal(t, wire, serialize(scoped.Clone(withdraw)))
				} else {
					require.Equal(t, uint32(8), mobilityCommunity(path).Sequence)
					require.Nil(t, mobilityCommunity(scoped))
				}
			}
		})
	}
}

func mobilityScope(t *testing.T, ids ...uint32) *apiutil.EVPNMACScope {
	t.Helper()
	scope := &apiutil.EVPNMACScope{}
	for _, id := range ids {
		b, err := mobilityRT(id).Serialize()
		require.NoError(t, err)
		scope.L2RTs = append(scope.L2RTs, [8]byte(b))
	}
	return scope
}

func TestEVPNMACScope(t *testing.T) {
	for _, tc := range []struct {
		name             string
		other, seq, want uint32
		mode             string
	}{
		{"automatic", 900, 41, 0, "add"},
		{"explicit", 900, 41, 5, "add"},
		{"shared", 150, 7, 8, "add"},
		{"restore", 900, 41, 5, "restore"},
		{"attached", 900, math.MaxUint32, 5, "attached"},
		{"segment", 900, 41, 5, "segment"},
		{"segment maximum", 900, math.MaxUint32, 5, "segment"},
		{"real move", 150, 7, 8, "segment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startEVPNTestServer(t)
			p := newEVPNTestPeer(t, s, "10.1.142.66")
			remote := newEVPNMacRoutePath(t, p.peerInfo.Load(), 2, evpnESI2, evpnMac, netip.MustParseAddr("192.0.2.1"), []bgp.ExtendedCommunityInterface{mobilityRT(tc.other), bgp.NewMacMobilityExtended(tc.seq, false)}, false)
			s.propagateUpdate(p, []*table.Path{remote})
			exts := []bgp.ExtendedCommunityInterface{mobilityRT(900), mobilityRT(150)}
			if tc.want == 5 || tc.mode == "segment" {
				exts = append(exts, bgp.NewMacMobilityExtended(5, false))
			}
			want := toPathApiUtil(newEVPNMacRoutePath(t, nil, 1, evpnESI1, evpnMac, netip.MustParseAddr("2001:db8::9"), exts, false))
			want.MACScope = mobilityScope(t, 150)
			var r *RestoreEVPNMacResponse
			var err error
			switch tc.mode {
			case "restore":
				r, err = s.RestoreEVPNMacPath(want)
			case "attached":
				r, err = s.RestoreEVPNMacPathOnSegment(want, table.WireESI(evpnESI1))
			case "segment":
				r, err = s.AddEVPNMacPathOnSegment(want)
			default:
				a, e := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{want}})
				require.NoError(t, e)
				r = &RestoreEVPNMacResponse{UUID: a[0].UUID}
			}
			require.NoError(t, err)
			require.NotNil(t, r)
			if tc.mode != "add" {
				require.Equal(t, tc.want, r.Sequence)
			}
			installed := s.uuidMap.get(r.UUID)
			require.NotNil(t, installed)
			require.Len(t, installed.GetRouteTargets(), 2)
			if tc.want == 0 {
				require.Nil(t, mobilityCommunity(installed))
			} else {
				require.Equal(t, tc.want, mobilityCommunity(installed).Sequence)
			}
		})
	}
}

func TestEVPNMACScopeLocalOwnership(t *testing.T) {
	s := startEVPNTestServer(t)
	first := toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, 41, false))
	first.MACScope = mobilityScope(t)
	r, err := s.RestoreEVPNMacPath(first)
	require.NoError(t, err)
	require.NotNil(t, r)
	// The exact local NLRI remains owned after a target change.
	other := toPathApiUtil(newEVPNMacRoutePath(t, nil, 1, evpnESI2, evpnMac, netip.Addr{}, []bgp.ExtendedCommunityInterface{mobilityRT(2)}, false))
	other.MACScope = mobilityScope(t, 2)
	again, err := s.RestoreEVPNMacPath(other)
	require.NoError(t, err)
	require.Nil(t, again)
	again, err = s.RestoreEVPNMacPathOnSegment(other, table.WireESI(evpnESI2))
	require.NoError(t, err)
	require.Nil(t, again)
	require.True(t, s.HasLocalPath(r.UUID))
	// Another local path carrying the first path's L3 RT has no floor.
	next := toPathApiUtil(newEVPNMacPath(t, nil, 2, evpnESI2, 5, false))
	next.MACScope = mobilityScope(t, 1)
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{next}})
	require.NoError(t, err)
}

func TestEVPNMACScopePolicy(t *testing.T) {
	for _, tc := range []struct {
		name         string
		action       api.CommunityAction_Type
		target       string
		peer         uint32
		scope        []uint32
		block, floor bool
	}{
		{"declared alias", api.CommunityAction_TYPE_ADD, "rt:65000:2", 2, []uint32{1, 2}, true, true},
		{"other VPN", api.CommunityAction_TYPE_ADD, "rt:65000:2", 2, []uint32{1}, false, false},
		{"empty", api.CommunityAction_TYPE_ADD, "rt:65000:2", 1, nil, false, false},
		{"removed", api.CommunityAction_TYPE_REMOVE, "rt:65000:1", 1, []uint32{1}, true, false},
		{"replaced", api.CommunityAction_TYPE_REPLACE, "rt:65000:2", 1, []uint32{1}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startEVPNTestServer(t)
			p := newEVPNTestPeer(t, s, "10.1.142.66")
			remote := newEVPNMacRoutePath(t, p.peerInfo.Load(), 2, evpnESI2, evpnMac, netip.Addr{}, []bgp.ExtendedCommunityInterface{mobilityRT(tc.peer), bgp.NewMacMobilityExtended(7, false)}, false)
			s.propagateUpdate(p, []*table.Path{remote})
			ctx := context.Background()
			pol := &api.Policy{Name: "modify", Statements: []*api.Statement{{
				Name: "target", Actions: &api.Actions{RouteAction: api.RouteAction_ROUTE_ACTION_ACCEPT, ExtCommunity: &api.CommunityAction{Type: tc.action, Communities: []string{tc.target}}},
			}}}
			require.NoError(t, s.AddPolicy(ctx, &api.AddPolicyRequest{Policy: pol}))
			a := &api.PolicyAssignment{Name: table.GLOBAL_RIB_NAME, Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT, Policies: []*api.Policy{{Name: pol.Name}}}
			require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: a}))
			local := toPathApiUtil(newEVPNMacRoutePath(t, nil, 1, evpnESI1, evpnMac, netip.Addr{}, []bgp.ExtendedCommunityInterface{mobilityRT(1), mobilityRT(900), bgp.NewMacMobilityExtended(5, false)}, false))
			local.MACScope = mobilityScope(t, tc.scope...)
			r, err := s.RestoreEVPNMacPath(local)
			require.NoError(t, err)
			if tc.block {
				require.Nil(t, r)
			} else {
				require.NotNil(t, r)
				require.Equal(t, uint32(5), r.Sequence)
			}
			paths, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{local}})
			if tc.floor {
				require.ErrorContains(t, err, "invalid MAC mobility sequence")
				tbl, _ := s.globalRib.GetTable(bgp.RF_EVPN)
				require.Nil(t, tbl.GetDestination(local.Nlri))
				return
			}
			require.NoError(t, err)
			installed := s.uuidMap.get(paths[0].UUID)
			require.NotNil(t, installed)
			require.Equal(t, tc.action == api.CommunityAction_TYPE_ADD, installed.HasRouteTarget(mobilityRT(1)))
			s.propagateUpdate(p, []*table.Path{remote})
			require.True(t, s.HasLocalPath(paths[0].UUID))
		})
	}
}

func TestEVPNMACScopeValidation(t *testing.T) {
	for _, mutate := range []func(*apiutil.Path){
		func(p *apiutil.Path) { p.PeerASN = 65000 },
		func(p *apiutil.Path) { p.PeerAddress = netip.MustParseAddr("192.0.2.1") },
		func(p *apiutil.Path) { p.Family = bgp.RF_IPv4_UC },
		func(p *apiutil.Path) { p.MACScope.L2RTs[0][0] = 0x40 },
		func(p *apiutil.Path) { p.MACScope.L2RTs[0][1] = 3 },
	} {
		local := toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, 0, false))
		local.MACScope = mobilityScope(t, 1)
		mutate(local)
		_, err := apiutil2Path(local, false)
		require.Error(t, err)
	}
}

// Stop the winner during publication, while it still holds the MAC
// bucket. A peer in another BD must not interfere in either order.
func TestEVPNMACScopeRestoreOrder(t *testing.T) {
	for _, order := range []string{"peer first", "local first"} {
		t.Run(order, func(t *testing.T) {
			s := startEVPNTestServer(t)
			peer := newEVPNTestPeer(t, s, "10.1.142.66")
			route := func(rd uint16, target, seq uint32) *table.Path {
				return newEVPNMacRoutePath(t, peer.peerInfo.Load(), rd, evpnESI2, evpnMac, netip.Addr{},
					[]bgp.ExtendedCommunityInterface{mobilityRT(target), mobilityRT(900), bgp.NewMacMobilityExtended(seq, false)}, false)
			}
			s.propagateUpdate(peer, []*table.Path{route(3, 200, 41)})
			move := route(2, 150, 7)
			local := toPathApiUtil(newEVPNMacRoutePath(t, nil, 1, bgp.EthernetSegmentIdentifier{}, evpnMac, netip.MustParseAddr("192.0.2.1"),
				[]bgp.ExtendedCommunityInterface{mobilityRT(150), mobilityRT(900)}, false))
			local.MACScope = mobilityScope(t, 150)
			w, err := s.watch(WatchBestPath(false))
			require.NoError(t, err)
			t.Cleanup(w.Stop)
			first, release := make(chan struct{}), make(chan struct{})
			var published []uuid.UUID
			var events int
			s.watcherMu.Lock()
			w.filters[watchEventTypeBestPath] = func(ev watchEvent) bool {
				for _, p := range ev.(*watchEventBestPath).PathList {
					if p.IsLocal() && !p.IsWithdraw {
						if p.UUID() == nil || !s.HasLocalPath(*p.UUID()) {
							t.Error("local announcement without a live UUID")
						} else {
							published = append(published, *p.UUID())
						}
					}
				}
				events++
				if events == 1 {
					close(first)
					<-release
				}
				return false
			}
			s.watcherMu.Unlock()
			var result *RestoreEVPNMacResponse
			var restoreErr error
			runFirst := func() { s.propagateUpdate(peer, []*table.Path{move}) }
			runSecond := func() { result, restoreErr = s.RestoreEVPNMacPath(local) }
			if order == "local first" {
				runFirst, runSecond = runSecond, runFirst
			}
			done := make(chan struct{}, 2)
			go func() { runFirst(); done <- struct{}{} }()
			select {
			case <-first:
			case <-time.After(5 * time.Second):
				close(release)
				t.Fatal("first update did not publish")
			}
			started := make(chan struct{})
			go func() { close(started); runSecond(); done <- struct{}{} }()
			<-started
			close(release)
			<-done
			<-done
			require.NoError(t, restoreErr)
			if order == "peer first" {
				require.Nil(t, result)
				require.Empty(t, published)
			} else {
				require.Len(t, published, 1)
				require.NotNil(t, result)
				require.Equal(t, result.UUID, published[0])
				require.False(t, s.HasLocalPath(result.UUID))
			}
		})
	}
}

func TestEVPNMACScopeReplacement(t *testing.T) {
	s := startEVPNTestServer(t)
	p := newEVPNTestPeer(t, s, "10.1.142.66")
	local := toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, 5, false))
	local.MACScope = mobilityScope(t, 1)
	req := apiutil.AddPathRequest{Paths: []*apiutil.Path{local}}
	first, err := s.AddPath(req)
	require.NoError(t, err)
	local.MACScope = mobilityScope(t)
	second, err := s.AddPath(req)
	require.NoError(t, err)
	require.False(t, s.HasLocalPath(first[0].UUID))
	peer := newEVPNMacPath(t, p.peerInfo.Load(), 2, evpnESI2, 7, false)
	s.propagateUpdate(p, []*table.Path{peer})
	require.True(t, s.HasLocalPath(second[0].UUID))
	local.MACScope = mobilityScope(t, 1)
	_, err = s.AddPath(req)
	require.ErrorContains(t, err, "invalid MAC mobility sequence")
	require.True(t, s.HasLocalPath(second[0].UUID))
	// A delete must not perform an advertisement's sequence check.
	require.NoError(t, s.DeletePath(apiutil.DeletePathRequest{Paths: []*apiutil.Path{local}}))
	require.False(t, s.HasLocalPath(second[0].UUID))
}

func TestEVPNMACScopeNoTargets(t *testing.T) {
	s := startEVPNTestServer(t)
	local := toPathApiUtil(newEVPNMacRoutePath(t, nil, 1, evpnESI1, evpnMac, netip.Addr{}, nil, false))
	local.MACScope = mobilityScope(t, 1)
	_, err := s.RestoreEVPNMacPath(local)
	require.ErrorContains(t, err, "missing route target")
	a, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{local}})
	require.NoError(t, err)
	require.Nil(t, mobilityCommunity(s.uuidMap.get(a[0].UUID)))

	pol := &api.Policy{Name: "strip", Statements: []*api.Statement{{
		Name: "remove", Actions: &api.Actions{RouteAction: api.RouteAction_ROUTE_ACTION_ACCEPT, ExtCommunity: &api.CommunityAction{Type: api.CommunityAction_TYPE_REMOVE, Communities: []string{"rt:65000:1"}}},
	}}}
	ctx := context.Background()
	require.NoError(t, s.AddPolicy(ctx, &api.AddPolicyRequest{Policy: pol}))
	assignment := &api.PolicyAssignment{Name: table.GLOBAL_RIB_NAME, Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT, Policies: []*api.Policy{{Name: pol.Name}}}
	require.NoError(t, s.SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: assignment}))
	local = toPathApiUtil(newEVPNMacPath(t, nil, 2, evpnESI1, 5, false))
	local.MACScope = mobilityScope(t, 1)
	r, err := s.RestoreEVPNMacPath(local)
	require.NoError(t, err)
	require.Nil(t, r)
}

func TestEVPNMACScopeVRF(t *testing.T) {
	s := startEVPNTestServer(t)
	addVrf(t, s, "blue", "65000:150", []string{"65000:3"}, []string{"65000:1"}, 1)
	p := newEVPNTestPeer(t, s, "10.1.142.66")
	s.propagateUpdate(p, []*table.Path{
		newEVPNMacPath(t, p.peerInfo.Load(), 2, evpnESI2, 7, false),
		newEVPNMacRoutePath(t, p.peerInfo.Load(), 3, evpnESI2, evpnMac, netip.Addr{},
			[]bgp.ExtendedCommunityInterface{mobilityRT(3), mobilityRT(900), bgp.NewMacMobilityExtended(41, false)}, false),
	})
	local := toPathApiUtil(newEVPNMacRoutePath(t, nil, 1, evpnESI1, evpnMac, netip.Addr{},
		[]bgp.ExtendedCommunityInterface{mobilityRT(900)}, false))
	local.Nlri.(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute).RD = nil
	local.MACScope = mobilityScope(t, 1)
	// The global APIs need an RD. A VRF supplies its RD and export RTs
	// before mobility resolution, independently of its import RTs.
	_, err := s.RestoreEVPNMacPath(local)
	require.Error(t, err)
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{local}})
	require.Error(t, err)
	a, err := s.AddPath(apiutil.AddPathRequest{VRFID: "blue", Paths: []*apiutil.Path{local}})
	require.NoError(t, err)
	path := s.uuidMap.get(a[0].UUID)
	require.NotNil(t, path)
	require.Equal(t, "65000:150", path.GetNlri().(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute).RD.String())
	require.True(t, path.HasRouteTarget(mobilityRT(1)))
	require.True(t, path.HasRouteTarget(mobilityRT(900)))
	require.Equal(t, uint32(8), mobilityCommunity(path).Sequence)
}

// A withdrawal submitted through AddPath runs the post-import callback.
// It must not have to exceed the sequence of a same-segment peer.
func TestEVPNMACScopeWithdraw(t *testing.T) {
	s := startEVPNTestServer(t)
	peer := newEVPNTestPeer(t, s, "10.1.142.66")
	local := toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, 5, false))
	local.MACScope = mobilityScope(t, 1)
	req := apiutil.AddPathRequest{Paths: []*apiutil.Path{local}}
	a, err := s.AddPath(req)
	require.NoError(t, err)
	s.propagateUpdate(peer, []*table.Path{newEVPNMacPath(t, peer.peerInfo.Load(), 2, evpnESI1, 7, false)})
	require.True(t, s.HasLocalPath(a[0].UUID))
	local.Withdrawal = true
	_, err = s.AddPath(req)
	require.NoError(t, err)
	require.False(t, s.HasLocalPath(a[0].UUID))
}

func TestEVPNMACScopeRemovedMinimum(t *testing.T) {
	s := startEVPNTestServer(t)
	peer := newEVPNTestPeer(t, s, "10.1.142.66")
	// The peer on the removed target shares our segment. It cannot
	// veto the restore and its sequence must not raise ours.
	s.propagateUpdate(peer, []*table.Path{newEVPNMacPath(t, peer.peerInfo.Load(), 2, evpnESI1, 41, false)})
	tbl, _ := s.globalRib.GetTable(bgp.RF_EVPN)
	path := newEVPNMacRoutePath(t, nil, 1, evpnESI1, evpnMac, netip.Addr{},
		[]bgp.ExtendedCommunityInterface{mobilityRT(2), bgp.NewMacMobilityExtended(5, false)}, false)
	require.NoError(t, path.SetMACScope(mobilityScope(t, 1, 2).L2RTs))
	mac := path.GetNlri().(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute)
	require.True(t, prepareMACInstall(tbl, mac, path, []bgp.ExtendedCommunityInterface{mobilityRT(1)}, restoreMAC))
	require.Equal(t, uint32(5), mobilityCommunity(path).Sequence)
}

func TestEVPNMACScopeWinner(t *testing.T) {
	s := startEVPNTestServer(t)
	peer := newEVPNTestPeer(t, s, "10.1.142.66")
	move := newEVPNMacPath(t, peer.peerInfo.Load(), 2, evpnESI2, 7, false)
	local := toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, 5, false))
	local.MACScope = mobilityScope(t, 1)
	w, err := s.watch(WatchBestPath(false))
	require.NoError(t, err)
	t.Cleanup(w.Stop)
	var published uuid.UUID
	s.watcherMu.Lock()
	w.filters[watchEventTypeBestPath] = func(ev watchEvent) bool {
		// Model the next bucket owner's RIB and UUID updates synchronously
		// after publication, so a late UUID lookup always misses. The
		// concurrent ordering itself is covered by TestEVPNMACScopeRestoreOrder.
		for _, p := range ev.(*watchEventBestPath).PathList {
			if p.IsLocal() && !p.IsWithdraw && p.UUID() != nil {
				published = *p.UUID()
				s.uuidMap.update(move, s.globalRib.Update(move))
			}
		}
		return false
	}
	s.watcherMu.Unlock()
	r, err := s.RestoreEVPNMacPath(local)
	require.NoError(t, err)
	require.NotEqual(t, uuid.Nil, published)
	require.False(t, s.HasLocalPath(published))
	require.NotNil(t, r)
	require.Equal(t, published, r.UUID)
	require.Equal(t, uint32(5), r.Sequence)
}

func TestEVPNMACScopeBatchError(t *testing.T) {
	s := startEVPNTestServer(t)
	peer := newEVPNTestPeer(t, s, "10.1.142.66")
	s.propagateUpdate(peer, []*table.Path{newEVPNMacPath(t, peer.peerInfo.Load(), 2, evpnESI2, 7, false)})
	low := newEVPNMacPath(t, nil, 1, evpnESI1, 5, false)
	valid := newEVPNMacPath(t, nil, 3, evpnESI1, 8, false)
	for _, p := range []*table.Path{low, valid} {
		require.NoError(t, p.SetMACScope(mobilityScope(t, 1).L2RTs))
	}
	err := s.addPathStream(context.Background(), "", []*table.Path{low, valid})
	require.ErrorContains(t, err, "invalid MAC mobility sequence")
	tbl, _ := s.globalRib.GetTable(bgp.RF_EVPN)
	require.Nil(t, tbl.GetDestination(low.GetNlri()))
	require.NotNil(t, tbl.GetDestination(valid.GetNlri()))
}

func TestEVPNMACScopeConfiguredTargets(t *testing.T) {
	s := startEVPNTestServer(t)
	tbl, _ := s.globalRib.GetTable(bgp.RF_EVPN)
	path := newEVPNMacPath(t, nil, 1, evpnESI1, 5, false)
	require.NoError(t, path.SetMACScope(mobilityScope(t, 1, 2).L2RTs))
	mac := path.GetNlri().(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute)
	configured := []bgp.ExtendedCommunityInterface{mobilityRT(1), mobilityRT(2)}
	require.True(t, prepareMACInstall(tbl, mac, path, configured, restoreMAC))
	require.Equal(t, []bgp.ExtendedCommunityInterface{mobilityRT(1), mobilityRT(2)}, configured)
}

func TestEVPNMACScopeZebraRefresh(t *testing.T) {
	s := startEVPNTestServer(t)
	peer := newEVPNTestPeer(t, s, "10.1.142.66")
	local := toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, 5, false))
	local.MACScope = mobilityScope(t, 1)
	a, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{local}})
	require.NoError(t, err)
	id := a[0].UUID
	installed := s.uuidMap.get(id)
	require.NotNil(t, installed)
	cache := nexthopStateCache{installed.GetNexthop(): 15}
	refresh := func() error {
		return s.updatePath("", cache.applyToPathList([]*table.Path{installed}))
	}
	// The local path survives a sequence advance on its own segment.
	remote := newEVPNMacPath(t, peer.peerInfo.Load(), 2, evpnESI1, 7, false)
	s.propagateUpdate(peer, []*table.Path{remote})
	require.ErrorContains(t, refresh(), "invalid MAC mobility sequence")
	require.Same(t, installed, s.uuidMap.get(id))
	// An unreachable nexthop must be invalidated even when the path
	// could no longer be advertised at its current sequence.
	cache[installed.GetNexthop()] = math.MaxUint32
	require.NoError(t, refresh())
	require.True(t, s.uuidMap.get(id).IsNexthopInvalid)
	cache[installed.GetNexthop()] = 15
	s.propagateUpdate(peer, []*table.Path{remote.Clone(true)})
	require.NoError(t, refresh())
	med, err := s.uuidMap.get(id).GetMed()
	require.NoError(t, err)
	require.Equal(t, uint32(15), med)

	// A delayed metric change cannot recreate a path that moved away,
	// even if the peer has since withdrawn its route.
	move := newEVPNMacPath(t, peer.peerInfo.Load(), 2, evpnESI2, 7, false)
	s.propagateUpdate(peer, []*table.Path{move, move.Clone(true)})
	require.False(t, s.HasLocalPath(id))
	require.NoError(t, refresh())
	require.False(t, s.HasLocalPath(id))
}

// Feed both orders directly. The RT/MAC index returns destinations in
// map order, so a single lookup can hide a first-maximum tie breaker.
func TestEVPNMACSequenceTie(t *testing.T) {
	peer := &table.PeerInfo{Address: netip.MustParseAddr("192.0.2.2")}
	for _, tc := range []struct {
		name   string
		seq    uint32
		absent bool
	}{
		{"missing", 0, true},
		{"zero", 0, false},
		{"ordinary", 7, false},
		{"maximum", math.MaxUint32, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targets := []bgp.ExtendedCommunityInterface{mobilityRT(1)}
			candidate := func(source *table.PeerInfo, rd uint16) *table.Path {
				if tc.absent {
					return newEVPNMacRoutePath(t, source, rd, evpnESI1, evpnMac, netip.Addr{}, targets, false)
				}
				return newEVPNMacPath(t, source, rd, evpnESI1, tc.seq, false)
			}
			local, remote := candidate(nil, 1), candidate(peer, 2)
			for _, scoped := range []bool{false, true} {
				p := newEVPNMacRoutePath(t, nil, 3, evpnESI1, evpnMac, netip.Addr{}, targets, false)
				if scoped {
					require.NoError(t, p.SetMACScope(mobilityScope(t, 1).L2RTs))
				}
				mac := p.GetNlri().(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute)
				for _, known := range [][]*table.Path{{remote, local}, {local, remote}} {
					add, restore := p.Clone(false), p.Clone(false)
					require.NoError(t, fixupMACSequence(add, mac, known))
					require.Equal(t, mobilityCommunity(local), mobilityCommunity(add))
					require.True(t, applyMACMinimum(mac, restore, known, restoreMAC))
					require.Equal(t, mobilityCommunity(local), mobilityCommunity(restore))
				}
			}
		})
	}
}

func TestEVPNMACSequenceOverflow(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		s := startEVPNTestServer(t)
		peer := newEVPNTestPeer(t, s, "10.1.142.66")
		s.propagateUpdate(peer, []*table.Path{newEVPNMacPath(t, peer.peerInfo.Load(), 2, evpnESI2, math.MaxUint32, false)})
		local := func(esi bgp.EthernetSegmentIdentifier) *apiutil.Path {
			p := toPathApiUtil(newEVPNMacRoutePath(t, nil, 1, esi, evpnMac, netip.Addr{}, []bgp.ExtendedCommunityInterface{mobilityRT(1)}, false))
			if scoped {
				p.MACScope = mobilityScope(t, 1)
			}
			return p
		}
		// Restores decline even on the same segment. Originating a
		// real move needs an increment, while a shared segment can reuse.
		r, err := s.RestoreEVPNMacPath(local(evpnESI2))
		require.NoError(t, err)
		require.Nil(t, r)
		r, err = s.RestoreEVPNMacPathOnSegment(local(evpnESI2), table.WireESI(evpnESI2))
		require.NoError(t, err)
		require.Nil(t, r)
		r, err = s.AddEVPNMacPathOnSegment(local(evpnESI1))
		require.NoError(t, err)
		require.Nil(t, r)
		p := local(evpnESI1)
		added, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{p}})
		if scoped {
			require.ErrorContains(t, err, "MAC mobility sequence overflow")
			// An explicit sequence cannot satisfy the minimum either.
			explicit := toPathApiUtil(newEVPNMacPath(t, nil, 1, evpnESI1, math.MaxUint32, false))
			explicit.MACScope = p.MACScope
			_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{explicit}})
			require.ErrorContains(t, err, "MAC mobility sequence overflow")
			tbl, _ := s.globalRib.GetTable(bgp.RF_EVPN)
			require.Nil(t, tbl.GetDestination(p.Nlri))
		} else {
			// The unscoped ordinary API retains its legacy wire result.
			require.NoError(t, err)
			require.Equal(t, bgp.NewMacMobilityExtended(0, false), mobilityCommunity(s.uuidMap.get(added[0].UUID)))
			require.NoError(t, s.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{added[0].UUID}}))
		}
		r, err = s.AddEVPNMacPathOnSegment(local(evpnESI2))
		require.NoError(t, err)
		require.NotNil(t, r)
		require.Equal(t, uint32(math.MaxUint32), r.Sequence)
	}
}

// Record the order in which the MAC lookup checks the two destinations.
// A separate lookup could visit them in a different order.
type tracedMACRT struct {
	bgp.ExtendedCommunityInterface
	rd     uint16
	visits *[]uint16
}

func (rt tracedMACRT) GetTypes() (bgp.ExtendedCommunityAttrType, bgp.ExtendedCommunityAttrSubType) {
	*rt.visits = append(*rt.visits, rt.rd)
	return rt.ExtendedCommunityInterface.GetTypes()
}

func TestUnscopedMACSequenceOrder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		localRD uint16
		localRT uint32
		targets []uint32
		wantAdd uint32
	}{
		{"peer RT first", 1, 2, []uint32{1, 2}, 8},
		{"local RT first", 1, 2, []uint32{2, 1}, 7},
		{"peer best in same destination", 2, 1, []uint32{1}, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startEVPNTestServer(t)
			peer := newEVPNTestPeer(t, s, "10.1.142.66")
			local := newEVPNMacRoutePath(t, nil, tc.localRD, evpnESI1, evpnMac, netip.Addr{},
				[]bgp.ExtendedCommunityInterface{mobilityRT(tc.localRT), bgp.NewMacMobilityExtended(7, false)}, false)
			s.propagateUpdate(nil, []*table.Path{local})
			remote := newEVPNMacPath(t, peer.peerInfo.Load(), 2, evpnESI1, 7, false)
			attrs := append(remote.GetFullPathAttrs(), bgp.NewPathAttributeLocalPref(200))
			remote = table.NewPath(bgp.RF_EVPN, peer.peerInfo.Load(), bgp.PathNLRI{NLRI: remote.GetNlri()}, false, attrs, time.Now(), false)
			s.propagateUpdate(peer, []*table.Path{remote})
			var targets []bgp.ExtendedCommunityInterface
			for _, id := range tc.targets {
				targets = append(targets, mobilityRT(id))
			}
			p := toPathApiUtil(newEVPNMacRoutePath(t, nil, 3, evpnESI1, evpnMac, netip.Addr{}, targets, false))
			added, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{p}})
			require.NoError(t, err)
			require.Equal(t, tc.wantAdd, mobilityCommunity(s.uuidMap.get(added[0].UUID)).Sequence)
			require.NoError(t, s.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{added[0].UUID}}))

			// Restore a stale sequence against the same two siblings.
			// A local tie keeps the segment at 7 even when AddPath chose 8.
			targets = append(targets, bgp.NewMacMobilityExtended(5, false))
			p = toPathApiUtil(newEVPNMacRoutePath(t, nil, 3, evpnESI1, evpnMac, netip.Addr{}, targets, false))
			restored, err := s.RestoreEVPNMacPath(p)
			require.NoError(t, err)
			require.NotNil(t, restored)
			require.Equal(t, uint32(7), restored.Sequence)
			require.Equal(t, uint32(7), mobilityCommunity(s.uuidMap.get(restored.UUID)).Sequence)
		})
	}

	t.Run("different destinations", func(t *testing.T) {
		s := startEVPNTestServer(t)
		var visits []uint16
		install := func(rd uint16, source *table.PeerInfo) {
			rt := tracedMACRT{mobilityRT(1), rd, &visits}
			s.globalRib.Update(newEVPNMacRoutePath(t, source, rd, evpnESI1, evpnMac, netip.Addr{},
				[]bgp.ExtendedCommunityInterface{rt, bgp.NewMacMobilityExtended(7, false)}, false))
		}
		install(1, nil)
		install(2, &table.PeerInfo{Address: netip.MustParseAddr("192.0.2.2")})

		// Never pass on local-first lookups alone. Bound the loop in
		// case the index stops returning both traversal orders.
		first := make(map[uint16]bool)
		for range 512 {
			visits = visits[:0]
			p := newEVPNMacRoutePath(t, nil, 3, evpnESI1, evpnMac, netip.Addr{}, []bgp.ExtendedCommunityInterface{mobilityRT(1)}, false)
			added, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{toPathApiUtil(p)}})
			require.NoError(t, err)
			require.ElementsMatch(t, []uint16{1, 2}, visits)
			require.Equal(t, uint32(7), mobilityCommunity(s.uuidMap.get(added[0].UUID)).Sequence, "RD order %v", visits)
			first[visits[0]] = true
			if len(first) == 2 {
				return
			}
			require.NoError(t, s.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{added[0].UUID}}))
		}
		t.Fatalf("only saw these destinations first: %v", first)
	})
}
