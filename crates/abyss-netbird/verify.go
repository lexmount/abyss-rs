package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/netbirdio/netbird/client/embed"
)

func stats(ctx context.Context, c *embed.Client, key string) (event, error) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := c.Status()
		if err != nil {
			return nil, stage("tunnel")
		}
		for _, peer := range state.Peers {
			if peer.PubKey == key && peer.ConnStatus == embed.PeerStatusConnected && !peer.LastWireguardHandshake.IsZero() && peer.BytesRx > 0 && peer.BytesTx > 0 {
				return event{"tx": peer.BytesTx, "rx": peer.BytesRx, "relayed": peer.Relayed}, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, stage("tunnel")
		case <-ticker.C:
		}
	}
}

func (g *generation) serve(c *embed.Client, target netip.AddrPort, host string, checks <-chan struct{}) error {
	if target.IsValid() {
		return g.probe(c, target)
	}
	link, err := g.primary()
	if err != nil {
		return err
	}
	emit(event{"event": "network", "peers": len(g.RemotePeers), "routes": len(g.Routes), "network": link.network, "gateway": link.gateway.Fqdn, "resolver": link.target, "query": host})
	emit(event{"event": "negotiating", "target": link.target, "peer": fingerprint(link.gateway.WgPubKey)})
	var session credentials
	for {
		emit(event{"event": "checking"})
		result, err := g.verify(c, host, link)
		if err != nil {
			return err
		}
		if session.ID == "" {
			session, err = g.listen(c)
			if err != nil {
				return err
			}
		}
		g.mu.Lock()
		if g.ctx.Err() == nil {
			emit(event{"event": "upstream", "session": session})
			emit(result)
		}
		g.mu.Unlock()
		select {
		case <-g.ctx.Done():
			return g.ctx.Err()
		case <-time.After(time.Minute):
		case <-checks:
		}
	}
}

func (g *generation) verify(c *embed.Client, host string, link path) (event, error) {
	ctx, cancel := context.WithTimeout(g.ctx, 30*time.Second)
	defer cancel()
	// Wait for the selected gateway before the first query so ICE startup
	// does not consume the resolver deadline.
	for {
		state, err := c.Status()
		if err != nil {
			return nil, stage("tunnel")
		}
		connected := false
		for _, peer := range state.Peers {
			if peer.PubKey == link.gateway.WgPubKey && peer.ConnStatus == embed.PeerStatusConnected {
				connected = true
				break
			}
		}
		if connected {
			break
		}
		select {
		case <-ctx.Done():
			return nil, stage("tunnel")
		case <-time.After(150 * time.Millisecond):
		}
	}
	id, ip, err := query(ctx, c, host, link.target)
	if err != nil || !g.valid(ip) {
		return nil, stage("dns")
	}
	result, err := stats(ctx, c, link.gateway.WgPubKey)
	if err != nil {
		return nil, err
	}
	result["event"] = "verified"
	result["answer"] = ip
	result["id"] = id
	return result, nil
}

func (g *generation) probe(c *embed.Client, target netip.AddrPort) error {
	peer, err := g.tcp(target, true)
	if err != nil {
		return err
	}
	emit(event{"event": "negotiating", "target": target, "peer": fingerprint(peer.WgPubKey)})
	ctx, cancel := context.WithTimeout(g.ctx, 45*time.Second)
	defer cancel()
	conn, err := c.DialContext(ctx, "tcp4", target.String())
	if err != nil || !g.add(conn) {
		return stage("tunnel")
	}
	defer g.remove(conn)
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	marker := strings.ReplaceAll(uuid.NewString(), "-", "")
	path := "/probe/" + marker
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+target.String()+path, nil)
	if err != nil {
		return stage("receipt")
	}
	req.Close = true
	if req.Write(conn) != nil {
		return stage("receipt")
	}
	res, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 16384)), req)
	if err != nil {
		return stage("receipt")
	}
	defer res.Body.Close()
	var echo struct{ Path, Source, Destination, Receipt string }
	data, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil || res.StatusCode != 200 || len(data) > 4096 || json.Unmarshal(data, &echo) != nil || echo.Path != path || echo.Source != g.local.String() || echo.Destination != target.Addr().String() || len(echo.Receipt) != 32 {
		return stage("receipt")
	}
	if _, err = hex.DecodeString(echo.Receipt); err != nil {
		return stage("receipt")
	}
	result, err := stats(ctx, c, peer.WgPubKey)
	if err != nil {
		return err
	}
	result["event"] = "receipt"
	result["marker"] = marker
	result["receipt"] = echo.Receipt
	emit(result)
	return nil
}
