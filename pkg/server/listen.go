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
	"fmt"
	"math"
	"net"
	"syscall"

	"github.com/osrg/gobgp/v4/internal/pkg/netutils"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
)

// openListeners opens a listener on port for each global listen address and
// starts handing their connections to the server loop. control, unless nil,
// returns what to run on the socket of the listener on an address before it
// listens. If one listener cannot be opened, the ones already opened are
// closed again and nothing changes.
func (s *BgpServer) openListeners(g oc.GlobalConfig, port int32, control func(addr string) func(syscall.RawConn) error) error {
	acceptCh := make(chan net.Conn, 32)
	listeners := make([]*netutils.TCPListener, 0, len(g.LocalAddressList))
	for _, addr := range g.LocalAddressList {
		var c func(syscall.RawConn) error
		if control != nil {
			c = control(addr.String())
		}
		l, err := netutils.NewTCPListenerWithControl(s.logger, addr.String(), uint32(port), g.BindToDevice, acceptCh, c)
		if err != nil {
			closeListeners(listeners, acceptCh)
			return err
		}
		listeners = append(listeners, l)
	}
	s.listeners = append(s.listeners, listeners...)
	s.acceptCh = acceptCh
	return nil
}

// StartListening opens the BGP listeners of a server that StartBgp started
// with a ListenPort of -1, on port and the global listen addresses, and
// installs on them the TCP-MD5 and TCP-AO keys of the neighbors and dynamic
// neighbors already configured. On Linux the keys are on each socket before
// it listens, so no connection of a configured neighbor is accepted without
// them.
//
// Until then a connection to the port is refused by the kernel, and the
// remote speaker retries on its connect retry timer. A server that listens
// from StartBgp instead accepts the connection of a neighbor it does not have
// yet and closes it, and some speakers back off for much longer after that
// than after a refused connection. Adding the neighbors first and listening
// only then removes that window.
//
// If the TCP-AO keys of a neighbor cannot be installed, no listener is opened
// and the error is returned, as AddPeer returns it for a listener that is
// already open. Calling it again with the port the server listens on does
// nothing. A different port or a server that is not running returns an error.
func (s *BgpServer) StartListening(ctx context.Context, port int32) error {
	if port <= 0 || port > math.MaxUint16 {
		return fmt.Errorf("invalid listen port: %d", port)
	}
	return s.mgmtOperationWithContext(ctx, func() error {
		if listening := s.bgpConfig.Global.Config.Port; listening > 0 {
			if listening == port {
				return nil
			}
			return fmt.Errorf("already listening on port %d", listening)
		}
		if err := s.openListenersWithConfiguredKeys(port); err != nil {
			return err
		}
		s.bgpConfig.Global.Config.Port = port
		return nil
	}, true)
}

// The Serve goroutine is the only receiver. Once every accept loop has
// stopped it owns all queued connections, including on a failed bind.
func closeListeners(listeners []*netutils.TCPListener, accepts <-chan net.Conn) {
	for _, listener := range listeners {
		listener.Close()
	}
	for {
		select {
		case conn := <-accepts:
			conn.Close()
		default:
			return
		}
	}
}
