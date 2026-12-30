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
	"io"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
)

// freeLoopbackPort returns a TCP port on 127.0.0.1 nothing listens on.
func freeLoopbackPort(t *testing.T) int32 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := int32(l.Addr().(*net.TCPAddr).Port)
	require.NoError(t, l.Close())
	return port
}

// addLoopbackPeer adds the other server as a neighbor on 127.0.0.1.
func addLoopbackPeer(t *testing.T, s *BgpServer, peerAS uint32, remotePort int32, passive bool, password string) {
	t.Helper()
	addLoopbackPeerAuth(t, s, peerAS, remotePort, passive, password, "")
}

// addLoopbackPeerAuth adds the other server as a neighbor on 127.0.0.1, with
// a TCP-MD5 password or a TCP-AO keychain.
func addLoopbackPeerAuth(t *testing.T, s *BgpServer, peerAS uint32, remotePort int32, passive bool, password, keychain string) {
	t.Helper()
	n := &oc.Neighbor{
		Config: oc.NeighborConfig{
			NeighborAddress: netip.MustParseAddr("127.0.0.1"),
			PeerAs:          peerAS,
			AuthPassword:    password,
		},
		Transport: oc.Transport{
			Config: oc.TransportConfig{
				RemotePort:  uint16(remotePort),
				PassiveMode: passive,
			},
		},
		Timers: oc.Timers{
			Config: oc.TimersConfig{
				ConnectRetry:           1,
				IdleHoldTimeAfterReset: 1,
			},
		},
	}
	if keychain != "" {
		n.TcpAo.Config.Keychain = oc.KeychainRef(keychain)
		n.TcpAo.Config.SendId = 1
	}
	require.NoError(t, s.AddPeer(context.Background(), &api.AddPeerRequest{Peer: oc.NewPeerFromConfigStruct(n)}))
}

func stopServer(t *testing.T, s *BgpServer) {
	t.Helper()
	t.Cleanup(func() { _ = s.StopBgp(context.Background(), &api.StopBgpRequest{}) })
}

// A server started without a listener refuses connections in the kernel
// until StartListening, and then takes the connection of a neighbor that
// was added before it listened.
func TestStartListeningAfterPeers(t *testing.T) {
	port := freeLoopbackPort(t)

	a := runNewServer(t, 65001, "10.0.0.1", -1)
	stopServer(t, a)
	_, err := net.DialTimeout("tcp", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}).String(), time.Second)
	require.True(t, errors.Is(err, syscall.ECONNREFUSED), "dial before StartListening: %v", err)

	addLoopbackPeer(t, a, 65002, 0, true, "")
	b := runNewServer(t, 65002, "10.0.0.2", -1)
	stopServer(t, b)
	addLoopbackPeer(t, b, 65001, port, false, "")

	require.NoError(t, a.StartListening(context.Background(), port))
	rsp, err := a.GetBgp(context.Background(), &api.GetBgpRequest{})
	require.NoError(t, err)
	require.Equal(t, port, rsp.Global.ListenPort)
	// Again with the same port: nothing changes.
	require.NoError(t, a.StartListening(context.Background(), port))
	require.Error(t, a.StartListening(context.Background(), freeLoopbackPort(t)))

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	require.NoError(t, waitEstablished(t, ctx, a, b))
}

// The TCP-MD5 key of a neighbor added before StartListening is on the
// listener: the neighbor's signed connection is accepted.
func TestStartListeningInstallsNeighborMD5(t *testing.T) {
	port := freeLoopbackPort(t)

	a := runNewServer(t, 65001, "10.0.0.1", -1)
	stopServer(t, a)
	addLoopbackPeer(t, a, 65002, 0, true, "listen-later")
	b := runNewServer(t, 65002, "10.0.0.2", -1)
	stopServer(t, b)
	addLoopbackPeer(t, b, 65001, port, false, "listen-later")

	require.NoError(t, a.StartListening(context.Background(), port))
	if runtime.GOOS == "linux" {
		// The listener drops a connection from the neighbor's address that
		// carries no signature.
		c, err := net.DialTimeout("tcp", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}).String(), time.Second)
		if err == nil {
			c.Close()
		}
		require.Error(t, err, "an unsigned connection from the neighbor was accepted")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	require.NoError(t, waitEstablished(t, ctx, a, b))
}

func TestStartListeningRejects(t *testing.T) {
	s := NewBgpServer()
	go s.Serve()
	t.Cleanup(s.Stop)
	require.Error(t, s.StartListening(context.Background(), 0))
	require.Error(t, s.StartListening(context.Background(), 70000))
	// Not started.
	require.Error(t, s.StartListening(context.Background(), freeLoopbackPort(t)))

	listening := runNewServer(t, 65001, "10.0.0.1", freeLoopbackPort(t))
	stopServer(t, listening)
	require.Error(t, listening.StartListening(context.Background(), freeLoopbackPort(t)))

	// After StopBgp, and after Stop.
	stopped := runNewServer(t, 65001, "10.0.0.1", -1)
	require.NoError(t, stopped.StopBgp(context.Background(), &api.StopBgpRequest{}))
	require.Error(t, stopped.StartListening(context.Background(), freeLoopbackPort(t)))
	gone := runNewServer(t, 65001, "10.0.0.1", -1)
	gone.Stop()
	require.Error(t, gone.StartListening(context.Background(), freeLoopbackPort(t)))
}

func TestCloseListenersDrainsAccepts(t *testing.T) {
	accepts := make(chan net.Conn, 1)
	server, client := net.Pipe()
	defer client.Close()
	accepts <- server
	closeListeners(nil, accepts)
	require.Empty(t, accepts)
	require.ErrorIs(t, client.SetReadDeadline(time.Now()), io.ErrClosedPipe)
}
