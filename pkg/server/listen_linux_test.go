// Copyright (C) 2026 The GoBGP Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/internal/pkg/netutils"
	"golang.org/x/sys/unix"
)

// The TCP-AO keys of a neighbor added before StartListening are on the
// listener: the neighbor's authenticated connection is accepted.
func TestStartListeningInstallsNeighborTCPAO(t *testing.T) {
	skipWithoutTCPAO(t)
	port := freeLoopbackPort(t)

	a := runNewServer(t, 65001, "10.0.0.1", -1)
	stopServer(t, a)
	addTcpAoTestKeychain(t, a, "chain", 1, 1)
	addLoopbackPeerAuth(t, a, 65002, 0, true, "", "chain")
	b := runNewServer(t, 65002, "10.0.0.2", -1)
	stopServer(t, b)
	addTcpAoTestKeychain(t, b, "chain", 1, 1)
	addLoopbackPeerAuth(t, b, 65001, port, false, "", "chain")

	require.NoError(t, a.StartListening(context.Background(), port))

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	require.NoError(t, waitEstablished(t, ctx, a, b))
}

// skipWithoutTCPAO skips the test when the kernel cannot put TCP-AO keys on
// a listening socket.
func skipWithoutTCPAO(t *testing.T) {
	t.Helper()
	keychain, err := newTcpAoKeychain(testTcpAoKeychain("probe"))
	require.NoError(t, err)
	keys, err := (&tcpAoKeyBinding{keychain: keychain, preferredSendID: 1}).socketKeys()
	require.NoError(t, err)
	l, err := netutils.NewTCPListener(slog.New(slog.DiscardHandler), "127.0.0.1", 0, "", make(chan net.Conn))
	require.NoError(t, err)
	defer l.Close()
	err = addTcpAoKeysToListeners([]*net.TCPListener{l.Listener()}, netip.MustParseAddr("127.0.0.1"), "", keys)
	if errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("running kernel does not support TCP-AO: %v", err)
	}
	require.NoError(t, err)
}

// When the TCP-AO keys of a neighbor cannot be installed, StartListening
// opens no listener, rather than one without them, and returns the error.
// Once the neighbor is gone it can be called again.
func TestStartListeningFailsWithoutNeighborTCPAOKeys(t *testing.T) {
	skipWithoutTCPAO(t)
	port := freeLoopbackPort(t)

	a := runNewServer(t, 65001, "10.0.0.1", -1)
	stopServer(t, a)
	addTcpAoTestKeychain(t, a, "chain", 1, 1)
	addLoopbackPeerAuth(t, a, 65002, 0, true, "", "chain")
	// A bind interface that does not exist makes the key installation fail.
	_, err := a.UpdatePeer(context.Background(), &api.UpdatePeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
		Transport: &api.Transport{PassiveMode: true, BindInterface: "vbnone0"},
		TcpAo:     &api.TcpAoPeerConfig{Keychain: "chain", SendId: 1},
	}})
	require.NoError(t, err)

	require.ErrorContains(t, a.StartListening(context.Background(), port), "TCP-AO")
	_, err = net.DialTimeout("tcp", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}).String(), time.Second)
	require.True(t, errors.Is(err, syscall.ECONNREFUSED), "dial after the failed StartListening: %v", err)
	rsp, err := a.GetBgp(context.Background(), &api.GetBgpRequest{})
	require.NoError(t, err)
	require.Equal(t, int32(-1), rsp.Global.ListenPort)

	require.NoError(t, a.DeletePeer(context.Background(), &api.DeletePeerRequest{Address: "127.0.0.1"}))
	require.NoError(t, a.StartListening(context.Background(), port))
	c, err := net.DialTimeout("tcp", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}).String(), time.Second)
	require.NoError(t, err)
	require.NoError(t, c.Close())
}
