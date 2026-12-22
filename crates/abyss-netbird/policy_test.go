package main

import (
	"context"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	pb "github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/netiputil"
	"google.golang.org/protobuf/proto"
)

func testPolicy() policy {
	peer := &pb.RemotePeerConfig{WgPubKey: "peer", Fqdn: "gateway.test.", AllowedIps: []string{"100.64.0.2/32"}}
	resolver := &pb.NameServer{IP: "10.1.0.2", Port: 5353, NSType: 1}
	return policy{&pb.NetworkMap{
		RemotePeers:   []*pb.RemotePeerConfig{peer},
		Routes:        []*pb.Route{{Network: "10.1.0.0/24", Peer: peer.WgPubKey}},
		FirewallRules: []*pb.FirewallRule{{Direction: pb.RuleDirection_OUT, Protocol: pb.RuleProtocol_ALL, PeerIP: "0.0.0.0"}},
		DNSConfig:     &pb.DNSConfig{ServiceEnable: true, NameServerGroups: []*pb.NameServerGroup{{Primary: true, NameServers: []*pb.NameServer{resolver}}}},
	}, netip.MustParseAddr("100.64.0.1")}
}

func TestRoute(t *testing.T) {
	target := netip.MustParseAddrPort("10.1.0.3:443")
	p := testPolicy()
	if peer, err := p.tcp(target, false); err != nil || peer.WgPubKey != "peer" {
		t.Fatal(err)
	}
	if _, err := p.tcp(target, true); err == nil {
		t.Fatal("routed diagnostic allowed")
	}
	for label, change := range map[string]func(policy){
		"empty":       func(p policy) { p.FirewallRulesIsEmpty = true },
		"inbound":     func(p policy) { p.FirewallRules[0].Direction = pb.RuleDirection_IN },
		"dns only":    func(p policy) { p.FirewallRules[0].Protocol = pb.RuleProtocol_UDP },
		"legacy port": func(p policy) { p.FirewallRules[0].Port = "80" },
		"single port": func(p policy) { p.FirewallRules[0].PortInfo = &pb.PortInfo{PortSelection: &pb.PortInfo_Port{Port: 80}} },
		"target denied": func(p policy) {
			p.FirewallRules = append(p.FirewallRules, &pb.FirewallRule{PeerIP: "10.1.0.3", Direction: pb.RuleDirection_OUT, Action: pb.RuleAction_DROP, Protocol: pb.RuleProtocol_TCP})
		},
		"compact prefix": func(p policy) {
			p.FirewallRules[0].SourcePrefixes = [][]byte{netiputil.EncodeAddr(netip.MustParseAddr("100.64.0.3"))}
		},
		"invalid prefix":   func(p policy) { p.FirewallRules[0].SourcePrefixes = [][]byte{{1}} },
		"gateway conflict": func(p policy) { p.RemotePeers = append(p.RemotePeers, p.RemotePeers[0]) },
		"ambiguous":        func(p policy) { p.Routes = append(p.Routes, p.Routes[0]) },
		"manual":           func(p policy) { p.Routes[0].SkipAutoApply = true },
		"default":          func(p policy) { p.Routes[0].Network = "0.0.0.0/0" },
		"dynamic":          func(p policy) { p.Routes[0].Domains = []string{"lab.test"} },
		"router rules":     func(p policy) { p.RoutesFirewallRules = []*pb.RouteFirewallRule{{}} },
	} {
		t.Run(label, func(t *testing.T) {
			p := testPolicy()
			change(p)
			if _, err := p.tcp(target, false); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	p.FirewallRules[0].PortInfo = &pb.PortInfo{PortSelection: &pb.PortInfo_Range_{Range: &pb.PortInfo_Range{Start: 443, End: 445}}}
	if _, err := p.tcp(target, false); err != nil {
		t.Fatal(err)
	}
	if _, err := p.primary(); err == nil {
		t.Fatal("resolver port not authorized")
	}
}

func TestDestinations(t *testing.T) {
	p := testPolicy()
	for _, s := range []string{"127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "100.64.0.1", "::1"} {
		if p.valid(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"single", "a..b", "a.b-", "-a.b", "a. b", "a.b\x00"} {
		if validName(s) {
			t.Fatal(s)
		}
	}
	ip, err := p.lookup(context.Background(), nil, canonical("GaTeway.TEST."))
	if err != nil || ip.String() != "100.64.0.2" {
		t.Fatal(ip, err)
	}
	p.RemotePeers = append(p.RemotePeers, p.RemotePeers[0])
	if _, err := p.lookup(context.Background(), nil, "gateway.test"); err == nil {
		t.Fatal("ambiguous peer")
	}
}

func TestResolverBoundary(t *testing.T) {
	p := testPolicy()
	link, err := p.primary()
	if err != nil || !p.permits("example.test", link.target) {
		t.Fatal(err)
	}
	second := proto.CloneOf(p.DNSConfig.NameServerGroups[0])
	second.Primary = false
	second.Domains = []string{"Lab.test."}
	p.DNSConfig.NameServerGroups = append(p.DNSConfig.NameServerGroups, second)
	if !p.permits("echo.lab.test", link.target) || p.permits("evillab.test", link.target) || p.permits("lab.test.other", link.target) {
		t.Fatal("invalid suffix match")
	}
	second.NameServers[0].IP = "10.1.0.4"
	if p.permits("lab.test", link.target) {
		t.Fatal("conflicting resolver")
	}
}

func TestAnswers(t *testing.T) {
	q := new(dns.Msg).SetQuestion("lab.test.", dns.TypeA)
	r := new(dns.Msg).SetReply(q)
	alias, _ := dns.NewRR("lab.test. IN CNAME host.lab.test.")
	addr, _ := dns.NewRR("host.lab.test. IN A 10.1.0.3")
	r.Answer = []dns.RR{alias, addr}
	if ip, err := answer(q, r); err != nil || ip.String() != "10.1.0.3" {
		t.Fatal(ip, err)
	}
	for _, f := range []func(*dns.Msg){
		func(m *dns.Msg) { m.Id++ }, func(m *dns.Msg) { m.Truncated = true }, func(m *dns.Msg) { m.Response = false },
		func(m *dns.Msg) { m.Rcode = dns.RcodeNameError }, func(m *dns.Msg) { m.Question[0].Name = "other.test." },
		func(m *dns.Msg) { m.Answer[1].Header().Class = dns.ClassCHAOS }, func(m *dns.Msg) { m.Answer = m.Answer[1:] },
		func(m *dns.Msg) { m.Answer[1].(*dns.A).A = net.IPv4(127, 0, 0, 1) },
	} {
		msg := r.Copy()
		f(msg)
		if _, err := answer(q, msg); err == nil {
			t.Fatal("accepted invalid response")
		}
	}
}

func TestPolicyEpoch(t *testing.T) {
	p := testPolicy()
	m := &maps{ready: make(chan struct{}, 1), local: p.local}
	m.before(p.NetworkMap)
	if m.get() != nil {
		t.Fatal("map not applied yet")
	}
	m.after()
	old := m.get()
	a, b := net.Pipe()
	defer b.Close()
	old.add(a)
	m.before(p.NetworkMap)
	if m.get() != old {
		t.Fatal("unchanged map closed")
	}
	p.FirewallRules = nil
	m.before(p.NetworkMap)
	if m.get() != nil || old.ctx.Err() == nil {
		t.Fatal("failed to invalidate")
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := b.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatal("stream active")
	}
	if old.add(b) {
		t.Fatal("old generation accepted new stream")
	}
	m.after()
	m.stop()
}

func TestOriginAndCallback(t *testing.T) {
	u, err := origin("https://auth.test:443")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"http://auth.test:443", "https://auth.test", "https://user@auth.test:443", "https://auth.test:443/path", "https://127.0.0.1:443", "https://auth.test:0"} {
		if _, err := origin(s); err == nil {
			t.Fatal(s)
		}
	}
	if _, err := sameOrigin(u, "https://auth.test/auth"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"https://auth.test.other/auth", "https://auth.test:9443/auth", "https://user@auth.test/auth", "https://auth.test/auth#fragment"} {
		if _, err := sameOrigin(u, s); err == nil {
			t.Fatal(s)
		}
	}
	for _, query := range []string{"state=wrong", "state=ok&state=ok", "state=ok&code=a&code=b", "state=ok&code=%"} {
		r := httptest.NewRequest("GET", "/?"+query, nil)
		r.Host = "localhost:53000"
		if _, ok := callbackCode(r, "ok"); ok {
			t.Fatal("invalid callback accepted")
		}
	}
	r := httptest.NewRequest("GET", "/?state=ok&code=x", nil)
	r.Host = "localhost:53000"
	if code, ok := callbackCode(r, "ok"); !ok || code != "x" {
		t.Fatal("valid callback refused")
	}
	r.URL.RawQuery = "state=ok&error=denied&code=x"
	if code, ok := callbackCode(r, "ok"); !ok || code != "" {
		t.Fatal("cancellation ignored")
	}
}
