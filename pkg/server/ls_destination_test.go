package server

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/internal/pkg/table"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// These nodes have the same display string. Only an optional descriptor
// differs. Value zero denotes the node without that descriptor.
func lsNodePath(t *testing.T, value byte) *apiutil.Path {
	t.Helper()
	raw := []byte{
		0, 1, 0, 37, 3, 0, 0, 0, 0, 0, 0, 0, 0,
		1, 0, 0, 24, // local node descriptors
		2, 1, 0, 4, 0, 0, 0, 0,
		2, 2, 0, 4, 0, 0, 0, 1,
		2, 3, 0, 4, 10, 0, 0, 1,
	}
	if value != 0 {
		raw[3] += 5
		raw = append(raw, 0xee, 0xff, 0, 1, value)
	}
	return lsPathFromWire(t, raw)
}

func lsPathFromWire(t *testing.T, raw []byte) *apiutil.Path {
	t.Helper()
	n, err := bgp.NLRIFromSlice(bgp.RF_LS, raw)
	require.NoError(t, err)
	reach, err := bgp.NewPathAttributeMpReachNLRI(bgp.RF_LS, []bgp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	return &apiutil.Path{Family: bgp.RF_LS, Nlri: n, Attrs: []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), reach}}
}

func TestLSSentDestinations(t *testing.T) {
	families := []bgp.Family{bgp.RF_LS}
	rib := table.NewTableManager(logger, families, oc.RouteSelectionOptionsConfig{}, oc.UseMultiplePathsConfig{})
	p := newPeerandInfo(t, 65001, 65002, "192.0.2.1", rib)
	a, err := apiutil2Path(lsNodePath(t, 1), false)
	require.NoError(t, err)
	b, err := apiutil2Path(lsNodePath(t, 2), false)
	require.NoError(t, err)
	require.Equal(t, a.GetPrefix(), b.GetPrefix())
	p.updateRoutes(a, b)
	require.Equal(t, 2, p.advertisedRoutes(families))
	p.updateRoutes(a.Clone(true))
	require.False(t, p.hasPathAlreadyBeenSent(a))
	require.True(t, p.hasPathAlreadyBeenSent(b))
	require.Equal(t, uint8(1), p.getRoutesCount(bgp.RF_LS, b.GetDestLocalKey().Prefix))
	p.setPathSendMaxFiltered(a)
	require.False(t, p.isPathSendMaxFiltered(b))
	require.True(t, p.unsetPathSendMaxFiltered(a))
}

func addLSNode(t *testing.T, rpc *server, value byte) *api.AddPathResponse {
	t.Helper()
	path := toPathApi(lsNodePath(t, value), true, true, true)
	res, err := rpc.AddPath(context.Background(), &api.AddPathRequest{Path: path})
	require.NoError(t, err)
	return res
}

func listLSNodes(t *testing.T, rpc *server) []*api.Path {
	t.Helper()
	var paths []*api.Path
	req := &api.ListPathRequest{
		Family:    &api.Family{Afi: api.Family_AFI_LS, Safi: api.Family_SAFI_LS},
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
	}
	err := rpc.listPath(context.Background(), req, func(d *api.Destination) {
		paths = append(paths, d.Paths...)
	})
	require.NoError(t, err)
	return paths
}

func TestLSDeleteByUUID(t *testing.T) {
	s := runNewServer(t, 65001, "192.0.2.1", -1)
	defer s.Stop()
	rpc := &server{bgpServer: s}
	a := addLSNode(t, rpc, 1)
	b := addLSNode(t, rpc, 2)
	require.Len(t, listLSNodes(t, rpc), 2)
	_, err := rpc.DeletePath(context.Background(), &api.DeletePathRequest{Uuid: a.Uuid})
	require.NoError(t, err)
	require.Len(t, listLSNodes(t, rpc), 1)
	_, err = rpc.DeletePath(context.Background(), &api.DeletePathRequest{Uuid: b.Uuid})
	require.NoError(t, err)
	require.Empty(t, listLSNodes(t, rpc))
}

func TestLSDeleteListedPath(t *testing.T) {
	s := runNewServer(t, 65001, "192.0.2.1", -1)
	defer s.Stop()
	rpc := &server{bgpServer: s}
	addLSNode(t, rpc, 1)
	paths := listLSNodes(t, rpc)
	require.Len(t, paths, 1)
	listed := paths[0]
	require.NotNil(t, listed.Nlri)
	want, err := lsNodePath(t, 1).Nlri.Serialize()
	require.NoError(t, err)
	require.Equal(t, want, listed.NlriBinary)

	addLSNode(t, rpc, 0)
	_, err = rpc.DeletePath(context.Background(), &api.DeletePathRequest{Path: listed})
	require.NoError(t, err)
	paths = listLSNodes(t, rpc)
	require.Len(t, paths, 1)
	require.NotNil(t, paths[0].Nlri)
	require.Nil(t, paths[0].NlriBinary)
	n, err := apiutil.GetNativeNlri(paths[0])
	require.NoError(t, err)
	got, err := n.Serialize()
	require.NoError(t, err)
	want, err = lsNodePath(t, 0).Nlri.Serialize()
	require.NoError(t, err)
	require.Equal(t, want, got)
}

// An IPv4-mapped IPv6 /128 cannot be decoded from the dotted IPv4
// string in the structured prefix descriptor, including in MP_REACH.
func TestLSDeleteListedBinaryPrefix(t *testing.T) {
	s := runNewServer(t, 65001, "192.0.2.1", -1)
	defer s.Stop()
	rpc := &server{bgpServer: s}
	p := lsNodePath(t, 0)
	raw, err := p.Nlri.Serialize()
	require.NoError(t, err)
	raw[1] = 4 // IPv6 Prefix
	raw = append(raw, 1, 9, 0, 17, 128)
	raw = append(raw, netip.MustParseAddr("::ffff:192.0.2.1").AsSlice()...)
	raw[3] = byte(len(raw) - 4)
	_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{lsPathFromWire(t, raw)}})
	require.NoError(t, err)
	paths := listLSNodes(t, rpc)
	require.Len(t, paths, 1)
	require.Equal(t, raw, paths[0].NlriBinary)
	_, err = rpc.DeletePath(context.Background(), &api.DeletePathRequest{Path: paths[0]})
	require.NoError(t, err)
	require.Empty(t, listLSNodes(t, rpc))
}
