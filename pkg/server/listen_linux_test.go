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
	"testing"
	"time"

	"github.com/stretchr/testify/require"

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
