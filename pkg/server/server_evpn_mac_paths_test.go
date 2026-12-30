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
				if table.WireESI(tc.wire) != ([10]byte{}) {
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
