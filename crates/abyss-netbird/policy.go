package main

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	pb "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/netiputil"
)

type policy struct {
	*pb.NetworkMap
	local netip.Addr
}

type path struct {
	target  netip.AddrPort
	gateway *pb.RemotePeerConfig
	network netip.Prefix
}

func validName(name string) bool {
	if !strings.Contains(name, ".") || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func (p policy) valid(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && ip != p.local
}

func peerIP(peer *pb.RemotePeerConfig) (netip.Addr, error) {
	var result netip.Addr
	for _, s := range peer.GetAllowedIps() {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			return result, stage("peer")
		}
		if !prefix.Addr().Is4() {
			continue
		}
		if result.IsValid() || prefix.Bits() != 32 {
			return result, stage("peer")
		}
		result = prefix.Addr()
	}
	if !result.IsValid() || peer.GetWgPubKey() == "" {
		return result, stage("peer")
	}
	return result, nil
}

// Both legacy peer IPs and compact source prefixes occur on Management maps.
func matchesIP(rule *pb.FirewallRule, ip netip.Addr) (bool, error) {
	if len(rule.SourcePrefixes) == 0 {
		return rule.PeerIP == "0.0.0.0" || rule.PeerIP == ip.String(), nil
	}
	match := false
	for _, b := range rule.SourcePrefixes {
		prefix, err := netiputil.DecodePrefix(b)
		if err != nil {
			return false, stage("policy")
		}
		match = match || prefix.Contains(ip)
	}
	return match, nil
}

func matchesPort(rule *pb.FirewallRule, port uint16) bool {
	info := rule.GetPortInfo()
	if r := info.GetRange(); r != nil && r.Start != 0 && r.End != 0 {
		return r.Start <= uint32(port) && uint32(port) <= r.End
	}
	if n := info.GetPort(); n != 0 {
		return uint32(port) == n
	}
	return rule.Port == "" || rule.Port == strconv.Itoa(int(port))
}

// A gateway needs a positive grant. A target-specific deny wins even when
// its gateway is permitted. Never infer an allow from an empty rule set.
func (p policy) authorize(ip netip.Addr, port uint16, protocol pb.RuleProtocol, needGrant bool) error {
	if !p.valid(ip) || port == 0 || p.FirewallRulesIsEmpty {
		return stage("policy")
	}
	allowed := false
	for _, rule := range p.FirewallRules {
		if rule.Direction != pb.RuleDirection_OUT || rule.Protocol != pb.RuleProtocol_ALL && rule.Protocol != protocol || !matchesPort(rule, port) {
			continue
		}
		match, err := matchesIP(rule, ip)
		if err != nil {
			return err
		}
		if match {
			if rule.Action != pb.RuleAction_ACCEPT {
				return stage("policy")
			}
			allowed = true
		}
	}
	if needGrant && !allowed {
		return stage("policy")
	}
	return nil
}

func (p policy) peer(ip netip.Addr) (*pb.RemotePeerConfig, error) {
	var found *pb.RemotePeerConfig
	for _, peer := range p.RemotePeers {
		for _, cidr := range peer.AllowedIps {
			if cidr != ip.String()+"/32" {
				continue
			}
			if found != nil {
				return nil, stage("peer")
			}
			if _, err := peerIP(peer); err != nil {
				return nil, err
			}
			found = peer
		}
	}
	return found, nil
}

func (p policy) routed(target netip.AddrPort, protocol pb.RuleProtocol) (path, error) {
	if len(p.RoutesFirewallRules) > 0 || p.authorize(target.Addr(), target.Port(), protocol, false) != nil {
		return path{}, stage("policy")
	}
	var link path
	for _, r := range p.Routes {
		prefix, err := netip.ParsePrefix(r.Network)
		if err != nil || !prefix.Contains(target.Addr()) {
			continue
		}
		if prefix.Bits() == 0 || link.network.IsValid() || r.SkipAutoApply || len(r.Domains) > 0 {
			return path{}, stage("route")
		}
		link = path{target: target, network: prefix.Masked()}
		for _, peer := range p.RemotePeers {
			if peer.WgPubKey == r.Peer {
				if link.gateway != nil {
					return path{}, stage("peer")
				}
				link.gateway = peer
			}
		}
	}
	if link.gateway == nil {
		return path{}, stage("route")
	}
	ip, err := peerIP(link.gateway)
	if err != nil {
		return path{}, err
	}
	if _, err := p.peer(ip); err != nil {
		return path{}, err
	}
	if peer, err := p.peer(target.Addr()); err != nil || peer != nil {
		return path{}, stage("route")
	}
	return link, p.authorize(ip, target.Port(), protocol, true)
}

func (p policy) tcp(target netip.AddrPort, peerOnly bool) (*pb.RemotePeerConfig, error) {
	peer, err := p.peer(target.Addr())
	if err != nil {
		return nil, err
	}
	if peer != nil {
		return peer, p.authorize(target.Addr(), target.Port(), pb.RuleProtocol_TCP, true)
	}
	if peerOnly {
		return nil, stage("peer")
	}
	link, err := p.routed(target, pb.RuleProtocol_TCP)
	return link.gateway, err
}

func resolver(s *pb.NameServer) netip.AddrPort {
	ip, err := netip.ParseAddr(s.IP)
	if err != nil || s.NSType != 1 || s.Port < 1 || s.Port > 65535 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip, uint16(s.Port))
}

func (p policy) primary() (path, error) {
	if !p.DNSConfig.GetServiceEnable() {
		return path{}, stage("dns")
	}
	for _, group := range p.DNSConfig.NameServerGroups {
		if !group.Primary {
			continue
		}
		for _, ns := range group.NameServers {
			if addr := resolver(ns); p.valid(addr.Addr()) {
				return p.routed(addr, pb.RuleProtocol_UDP)
			}
		}
	}
	return path{}, stage("dns")
}

func canonical(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }

func (p policy) permits(name string, server netip.AddrPort) bool {
	groups := p.DNSConfig.NameServerGroups
	if len(groups) == 1 && groups[0].Primary && len(groups[0].Domains) == 0 {
		return true
	}
	matched := false
	for _, group := range groups {
		for _, domain := range group.Domains {
			suffix := canonical(domain)
			if !validName(suffix) || name != suffix && !strings.HasSuffix(name, "."+suffix) {
				continue
			}
			same := false
			for _, ns := range group.NameServers {
				same = same || resolver(ns) == server
			}
			if !same {
				return false
			}
			matched = true
		}
	}
	return matched
}

// Every dial receives a numeric address, including the resolver itself.
type tunnel interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func (p policy) lookup(ctx context.Context, c tunnel, name string) (netip.Addr, error) {
	if !validName(name) {
		return netip.Addr{}, stage("policy")
	}
	var found *pb.RemotePeerConfig
	for _, peer := range p.RemotePeers {
		if canonical(peer.Fqdn) != name {
			continue
		}
		if found != nil {
			return netip.Addr{}, stage("peer")
		}
		found = peer
	}
	if found != nil {
		return peerIP(found)
	}
	link, err := p.primary()
	if err != nil || !p.permits(name, link.target) {
		return netip.Addr{}, stage("policy")
	}
	_, ip, err := query(ctx, c, name, link.target)
	return ip, err
}

func query(ctx context.Context, c tunnel, name string, server netip.AddrPort) (uint16, netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := c.DialContext(ctx, "udp4", server.String())
	if err != nil {
		return 0, netip.Addr{}, stage("dns")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	q := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA)
	reply, _, err := (&dns.Client{Net: "udp", Timeout: 5 * time.Second}).ExchangeWithConnContext(ctx, q, &dns.Conn{Conn: conn})
	if err != nil {
		return 0, netip.Addr{}, stage("dns")
	}
	ip, err := answer(q, reply)
	return q.Id, ip, err
}

func answer(q, r *dns.Msg) (netip.Addr, error) {
	if !r.Response || r.Truncated || r.Id != q.Id || r.Opcode != dns.OpcodeQuery || r.Rcode != dns.RcodeSuccess || len(r.Question) != 1 || r.Question[0] != q.Question[0] {
		return netip.Addr{}, stage("dns")
	}
	owner := q.Question[0].Name
	seen := map[string]bool{canonical(owner): true}
	for _, rr := range r.Answer {
		if rr.Header().Class != dns.ClassINET || !strings.EqualFold(rr.Header().Name, owner) {
			continue
		}
		switch rec := rr.(type) {
		case *dns.CNAME:
			owner = rec.Target
			if seen[canonical(owner)] || !validName(canonical(owner)) {
				return netip.Addr{}, stage("dns")
			}
			seen[canonical(owner)] = true
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(rec.A.To4()); ok && ip.IsGlobalUnicast() {
				return ip, nil
			}
			return netip.Addr{}, stage("dns")
		}
	}
	return netip.Addr{}, stage("dns")
}
