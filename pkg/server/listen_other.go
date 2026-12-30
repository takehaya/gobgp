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

//go:build !linux

package server

import (
	"log/slog"
	"net"

	"github.com/osrg/gobgp/v4/internal/pkg/netutils"
)

// openListenersWithConfiguredKeys opens the listeners, then installs the
// keys of the configured neighbors on them. If a TCP-AO key cannot be
// installed, the listeners are closed again and the error returned.
func (s *BgpServer) openListenersWithConfiguredKeys(port int32) error {
	before := len(s.listeners)
	if err := s.openListeners(s.bgpConfig.Global.Config, port, nil); err != nil {
		return err
	}
	if err := s.addConfiguredAuthKeysToListeners(); err != nil {
		closeListeners(s.listeners[before:], s.acceptCh)
		s.listeners = s.listeners[:before]
		s.acceptCh = nil
		return err
	}
	return nil
}

// addConfiguredAuthKeysToListeners installs on the listeners the keys that
// addNeighbor and AddDynamicNeighbor install on a listener that is already
// open when the neighbor is added. As there, a TCP-AO key that cannot be
// installed is an error and a TCP-MD5 password that cannot be set is logged.
func (s *BgpServer) addConfiguredAuthKeysToListeners() error {
	for addr, peer := range s.neighborMap {
		conf := peer.fsm.pConf.ReadOnly()
		if err := s.addAuthKeysToListeners(s.listListeners(addr.String()), addr, conf, peer.fsm.tcpAoKeyBinding.Load()); err != nil {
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
			if err != nil {
				continue
			}
			for _, l := range s.listListeners(addr.String()) {
				if err := netutils.SetTCPMD5SigSockopt(l, pConf.Transport.Config.BindInterface, prefix, pConf.Config.AuthPassword); err != nil {
					s.logger.Warn("failed to set md5",
						slog.String("Topic", "Peer"),
						slog.String("Key", prefix),
						slog.String("Err", err.Error()))
				}
			}
		}
	}
	return nil
}
