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

//go:build linux

package netutils

import (
	"errors"
	"log/slog"
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The control function of NewTCPListenerWithControl runs on the socket before
// it listens.
func TestNewTCPListenerWithControlRunsBeforeListen(t *testing.T) {
	called := false
	l, err := NewTCPListenerWithControl(slog.New(slog.DiscardHandler), "127.0.0.1", 0, "", make(chan net.Conn, 1), func(c syscall.RawConn) error {
		called = true
		var listening int
		var sockErr error
		require.NoError(t, c.Control(func(fd uintptr) {
			listening, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
		}))
		require.NoError(t, sockErr)
		require.Zero(t, listening, "the socket already listens when control runs")
		return nil
	})
	require.NoError(t, err)
	defer l.Close()
	require.True(t, called)

	_, err = NewTCPListenerWithControl(slog.New(slog.DiscardHandler), "127.0.0.1", 0, "", make(chan net.Conn, 1), func(syscall.RawConn) error {
		return errors.New("refused by control")
	})
	require.ErrorContains(t, err, "refused by control")
}
