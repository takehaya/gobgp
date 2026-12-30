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

package server

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"syscall"

	"github.com/osrg/gobgp/v4/internal/pkg/netutils"
)

// openListenersWithConfiguredKeys opens the listeners with the keys of the
// configured neighbors installed on each socket before it listens.
func (s *BgpServer) openListenersWithConfiguredKeys(port int32) error {
	return s.openListeners(s.bgpConfig.Global.Config, port, s.configuredKeysControl)
}

// configuredKeysControl returns what installs, on the socket of the listener
// on listenAddr, the keys that addNeighbor and AddDynamicNeighbor install on a
// listener that is already open when the neighbor is added: those of the
// neighbors and dynamic neighbors of listenAddr's IP family. As there, a
// TCP-AO key that cannot be installed is an error, which discards the socket
// before it listens, and a TCP-MD5 password that cannot be set is logged.
func (s *BgpServer) configuredKeysControl(listenAddr string) func(syscall.RawConn) error {
	return func(raw syscall.RawConn) error {
		for addr, peer := range s.neighborMap {
			if !sameFamily(addr.String(), listenAddr) {
				continue
			}
			if err := s.installNeighborKeys(raw, addr, peer); err != nil {
				return err
			}
		}
		for _, pg := range s.peerGroupMap {
			pConf := pg.Conf
			if pConf.Config.AuthPassword == "" {
				continue
			}
			for prefix := range pg.dynamicNeighbors {
				addr, _, err := net.ParseCIDR(prefix)
				if err != nil || !sameFamily(addr.String(), listenAddr) {
					continue
				}
				if err := netutils.SetTCPMD5SigRawConn(raw, pConf.Transport.Config.BindInterface, prefix, pConf.Config.AuthPassword); err != nil {
					s.logger.Warn("failed to set md5",
						slog.String("Topic", "Peer"),
						slog.String("Key", prefix),
						slog.String("Err", err.Error()))
				}
			}
		}
		return nil
	}
}

// installNeighborKeys installs the TCP-AO keys or the TCP-MD5 password of one
// neighbor on a socket that does not listen yet.
func (s *BgpServer) installNeighborKeys(raw syscall.RawConn, addr netip.Addr, peer *peer) error {
	conf := peer.fsm.pConf.ReadOnly()
	if binding := peer.fsm.tcpAoKeyBinding.Load(); binding != nil {
		keys, err := binding.socketKeys()
		if err == nil {
			err = addTcpAoKeys(raw, addr, s.tcpAoBindInterface(conf.Transport.Config), keys, false)
		}
		if err != nil {
			return fmt.Errorf("failed to configure TCP-AO listener for peer %s: %w", addr, err)
		}
	}
	if conf.Config.AuthPassword != "" {
		if err := netutils.SetTCPMD5SigRawConn(raw, conf.Transport.Config.BindInterface, addr.String(), conf.Config.AuthPassword); err != nil {
			s.logger.Warn("failed to set md5",
				slog.String("Topic", "Peer"),
				slog.String("Key", addr.String()),
				slog.String("Err", err.Error()))
		}
	}
	return nil
}

// sameFamily reports whether a neighbor address or prefix and a listen
// address are of the same IP family, as listListeners decides it.
func sameFamily(peer, listen string) bool {
	peerIs4 := net.ParseIP(peer).To4() != nil
	listenIs4 := net.ParseIP(listen).To4() != nil
	return peerIs4 == listenIs4
}
