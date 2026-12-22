package main

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/route"
	pb "github.com/netbirdio/netbird/shared/management/proto"
	"google.golang.org/protobuf/proto"
)

func subnet(r *pb.Route) netip.Prefix {
	prefix, err := netip.ParsePrefix(r.GetNetwork())
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 {
		return netip.Prefix{}
	}
	return prefix.Masked()
}

func automaticStatic(r *pb.Route) bool {
	return r.NetworkType == int64(route.IPv4Network) && !r.SkipAutoApply && len(r.Domains) == 0
}

// Retain the full map for authorization. The SDK only needs static IPv4
// routes. In particular its dynamic route watcher could resolve enterprise
// names using the host resolver even when there is no SOCKS client.
func (m *maps) transportMap(nm *pb.NetworkMap) *pb.NetworkMap {
	m.before(nm)
	filtered := proto.CloneOf(nm)
	filtered.DNSConfig = nil
	filtered.Routes = slices.DeleteFunc(filtered.Routes, func(r *pb.Route) bool {
		return !subnet(r).IsValid() || !automaticStatic(r)
	})
	return filtered
}

// Route watchers install AllowedIPs asynchronously. A connected peer alone
// is insufficient. Require exactly one active owner for the destination.
type routeState struct {
	key       string
	connected bool
	prefixes  map[string]struct{}
}

func (link path) active(peers []routeState) bool {
	ready := false
	for _, peer := range peers {
		if !link.network.IsValid() && peer.connected && peer.key == link.gateway.WgPubKey {
			ready = true
		}
		for raw := range peer.prefixes {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || !prefix.Contains(link.target.Addr()) {
				continue
			}
			if ready || !peer.connected || peer.key != link.gateway.WgPubKey || prefix.Masked() != link.network {
				return false
			}
			ready = true
		}
	}
	return ready
}

func (link path) wait(ctx context.Context, c *embed.Client) error {
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		status, err := c.Status()
		if err != nil {
			return stage("tunnel")
		}
		peers := make([]routeState, 0, len(status.Peers))
		for _, peer := range status.Peers {
			peers = append(peers, routeState{peer.PubKey, peer.ConnStatus == embed.PeerStatusConnected, peer.GetRoutes()})
		}
		if link.active(peers) {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return stage("route")
		case <-ticker.C:
		}
	}
	return stage("route")
}
