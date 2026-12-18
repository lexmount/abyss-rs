//! Authorize direct peers, static subnets and DNS with the authenticated Management map.

use ipnet::Ipv4Net;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::{
    Failure, Result,
    wire::{NameServer, NetworkMap, Rule, RuleAction, RuleDirection, RuleProtocol},
};

#[derive(PartialEq, Eq)]
pub struct RoutedPath<'a> {
    pub target: SocketAddrV4,
    pub key: &'a str,
    pub gateway: &'a str,
    pub network: Ipv4Net,
}

impl NetworkMap {
    pub fn dns_path(&self) -> Result<RoutedPath<'_>> {
        let dns = self
            .dns
            .as_ref()
            .filter(|d| d.enabled)
            .ok_or(Failure::Dns)?;
        let target = dns
            .groups
            .iter()
            .filter(|g| g.primary)
            .flat_map(|g| &g.servers)
            .find_map(NameServer::udp_target)
            .ok_or(Failure::Dns)?;
        self.routed(target, RuleProtocol::Udp)
    }

    fn routed(&self, target: SocketAddrV4, protocol: RuleProtocol) -> Result<RoutedPath<'_>> {
        // Only use a single explicitly advertised static subnet. Dynamic routes,
        // exit nodes and router-side policies are outside this client.
        if !self.route_rules.is_empty() {
            return Err(Failure::Policy);
        }
        let mut matching = self.routes.iter().filter_map(|route| {
            let net = route.network.parse::<Ipv4Net>().ok()?;
            (net.prefix_len() > 0 && net.contains(target.ip())).then_some((route, net))
        });
        let (route, network) = matching.next().ok_or(Failure::Route)?;
        if matching.next().is_some() || route.manual || !route.domains.is_empty() {
            return Err(Failure::Route);
        }
        let gateway = self
            .peers
            .iter()
            .find(|p| p.key == route.peer)
            .ok_or(Failure::Peer)?;
        let address = gateway
            .allowed_ips
            .iter()
            .find_map(|cidr| cidr.strip_suffix("/32")?.parse::<Ipv4Addr>().ok())
            .ok_or(Failure::Peer)?;
        self.authorize(SocketAddrV4::new(address, target.port()), protocol)?;
        for rule in self.rules.iter().filter(|r| r.matches(target, protocol)) {
            rule.require_accept()?;
        }
        Ok(RoutedPath {
            target,
            key: &gateway.key,
            gateway: &gateway.fqdn,
            network,
        })
    }

    pub fn tcp_path(&self, target: SocketAddrV4) -> Result<&str> {
        let ip = *target.ip();
        if target.port() == 0
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
        {
            return Err(Failure::Policy);
        }
        let host = format!("{ip}/32");
        if self.peers.iter().any(|p| p.allowed_ips.contains(&host)) {
            return self.peer_key(target);
        }
        Ok(self.routed(target, RuleProtocol::Tcp)?.key)
    }

    pub fn allowed(&self, key: &str) -> Box<[ipnet::IpNet]> {
        self.networks()
            .filter(|(peer, _)| *peer == key)
            .map(|(_, net)| net.into())
            .collect()
    }

    fn networks(&self) -> impl Iterator<Item = (&str, Ipv4Net)> {
        let hosts = self.peers.iter().flat_map(|peer| {
            peer.allowed_ips.iter().filter_map(move |address| {
                let net = address.parse::<Ipv4Net>().ok()?;
                (net.prefix_len() == 32).then_some((peer.key.as_str(), net))
            })
        });
        let routes = self.routes.iter().filter_map(|route| {
            let net = route.network.parse::<Ipv4Net>().ok()?;
            (net.prefix_len() > 0 && !route.manual && route.domains.is_empty())
                .then_some((route.peer.as_str(), net.trunc()))
        });
        hosts.chain(routes)
    }

    /// A sole primary without match domains is the default resolver. With
    /// multiple groups we only support explicit matches on the selected server.
    /// A DNS answer must still pass `tcp_path` before opening a stream.
    fn permits_lookup(&self, name: &str) -> bool {
        let (Some(dns), Ok(path)) = (&self.dns, self.dns_path()) else {
            return false;
        };
        if let [group] = dns.groups.as_slice()
            && group.primary
            && group.domains.is_empty()
        {
            return true;
        }
        let mut matched = false;
        for group in &dns.groups {
            if group.domains.iter().any(|domain| {
                let suffix = domain.trim_end_matches('.').to_ascii_lowercase();
                suffix.contains('.')
                    && (name == suffix
                        || name
                            .strip_suffix(&suffix)
                            .is_some_and(|prefix| prefix.ends_with('.')))
            }) {
                if !group
                    .servers
                    .iter()
                    .any(|s| s.udp_target() == Some(path.target))
                {
                    return false;
                }
                matched = true;
            }
        }
        matched
    }

    /// Return the IP for an exact peer name or `None` to allow a tunnel DNS lookup.
    pub fn service_address(&self, name: &str) -> Result<Option<Ipv4Addr>> {
        if !name.contains('.')
            || name.len() > 253
            || !name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(Failure::Policy);
        }
        let mut peers = self
            .peers
            .iter()
            .filter(|p| p.fqdn.trim_end_matches('.').eq_ignore_ascii_case(name));
        let Some(peer) = peers.next() else {
            return self
                .permits_lookup(name)
                .then_some(None)
                .ok_or(Failure::Policy);
        };
        if peers.next().is_some() {
            return Err(Failure::Peer);
        }
        let address = peer
            .allowed_ips
            .iter()
            .find_map(|ip| ip.strip_suffix("/32")?.parse().ok())
            .ok_or(Failure::Peer)?;
        Ok(Some(address))
    }

    pub fn peer_key(&self, target: SocketAddrV4) -> Result<&str> {
        let host = format!("{}/32", target.ip());
        let mut matching = self
            .peers
            .iter()
            .filter(|peer| peer.allowed_ips.contains(&host));
        let peer = matching.next().ok_or(Failure::Peer)?;
        if matching.next().is_some() || target.port() == 0 {
            return Err(Failure::Peer);
        }
        self.authorize(target, RuleProtocol::Tcp)?;
        Ok(&peer.key)
    }

    fn authorize(&self, target: SocketAddrV4, protocol: RuleProtocol) -> Result<()> {
        let mut allowed = false;
        for rule in self
            .rules
            .iter()
            .filter(|rule| rule.matches(target, protocol))
        {
            rule.require_accept()?;
            allowed = true;
        }
        if self.empty_rules || !allowed {
            return Err(Failure::Policy);
        }
        Ok(())
    }
}

impl NameServer {
    fn udp_target(&self) -> Option<SocketAddrV4> {
        let ip = self.ip.parse::<Ipv4Addr>().ok()?;
        let port = u16::try_from(self.port).ok()?;
        (self.transport == Self::UDP
            && port != 0
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_loopback()
            && !ip.is_broadcast())
        .then_some(SocketAddrV4::new(ip, port))
    }
}

impl Rule {
    fn require_accept(&self) -> Result<()> {
        if RuleAction::try_from(self.action) != Ok(RuleAction::Accept) {
            return Err(Failure::Policy);
        }
        Ok(())
    }

    fn matches(&self, target: SocketAddrV4, protocol: RuleProtocol) -> bool {
        // NetBird uses the all-zero peer IP for a network-wide rule.
        if RuleDirection::try_from(self.direction) != Ok(RuleDirection::Outbound)
            || !(self.protocol == i32::from(RuleProtocol::All)
                || self.protocol == i32::from(protocol))
            || !(self.peer_ip == "0.0.0.0" || self.peer_ip == target.ip().to_string())
        {
            return false;
        }
        let port = u32::from(target.port());
        if let Some(ports) = &self.ports {
            // Management encodes unrestricted TCP as 0..=0. Like the v0.70 client,
            // fall through to the legacy port when either bound is absent.
            if let Some(range) = &ports.range
                && range.start != 0
                && range.end != 0
            {
                return (range.start..=range.end).contains(&port);
            }
            if ports.single != 0 {
                return ports.single == port;
            }
        }
        self.port.is_empty() || self.port == port.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Peer, Ports, Range};

    #[test]
    fn dns_requires_an_advertised_resolver_an_unambiguous_route_and_an_allowed_gateway() {
        use crate::wire::{Dns, NameServerGroup, Route};
        let mut map = NetworkMap::default();
        assert!(matches!(map.dns_path(), Err(Failure::Dns)));
        map.dns = Some(Dns {
            enabled: true,
            groups: vec![NameServerGroup {
                primary: true,
                domains: vec![],
                servers: vec![NameServer {
                    ip: "10.4.5.6".into(),
                    transport: NameServer::UDP,
                    port: 5353,
                }],
            }],
        });
        assert!(matches!(map.dns_path(), Err(Failure::Route)));
        let route = || Route {
            network: "10.4.0.0/16".into(),
            peer: "gateway".into(),
            ..Route::default()
        };
        map.routes.push(route());
        assert!(matches!(map.dns_path(), Err(Failure::Peer)));
        map.peers.push(Peer {
            key: "gateway".into(),
            fqdn: "gateway.example".into(),
            allowed_ips: vec!["100.90.0.1/32".into()],
        });
        let rule = || Rule {
            peer_ip: "100.90.0.1".into(),
            direction: RuleDirection::Outbound.into(),
            protocol: RuleProtocol::Tcp.into(),
            ..Rule::default()
        };
        map.rules.push(rule());
        assert!(matches!(map.dns_path(), Err(Failure::Policy)));
        map.rules[0].protocol = RuleProtocol::Udp.into();
        assert_eq!(map.dns_path().unwrap().target.to_string(), "10.4.5.6:5353");
        map.routes.push(route());
        assert!(matches!(map.dns_path(), Err(Failure::Route)));
        map.routes.pop();
        map.routes[0].manual = true;
        assert!(matches!(map.dns_path(), Err(Failure::Route)));
        map.routes[0].manual = false;
        map.rules.push(Rule {
            peer_ip: "10.4.5.6".into(),
            action: RuleAction::Drop.into(),
            protocol: RuleProtocol::Udp.into(),
            ..rule()
        });
        assert!(matches!(map.dns_path(), Err(Failure::Policy)));
    }

    #[test]
    fn primary_lookups_respect_split_domains_and_do_not_grant_tcp_access() {
        use crate::wire::{Dns, NameServerGroup, Route};
        let mut map = NetworkMap::default();
        let resolver = |ip: &str| NameServer {
            ip: ip.into(),
            transport: NameServer::UDP,
            port: 53,
        };
        map.dns = Some(Dns {
            enabled: true,
            groups: vec![NameServerGroup {
                primary: true,
                domains: vec![],
                servers: vec![resolver("10.4.5.6")],
            }],
        });
        map.routes.push(Route {
            network: "10.4.0.0/16".into(),
            peer: "gw".into(),
            ..Route::default()
        });
        map.peers.push(Peer {
            key: "gw".into(),
            allowed_ips: vec!["100.90.0.1/32".into()],
            ..Peer::default()
        });
        assert!(map.service_address("service.corp.test").is_err());
        map.rules.push(Rule {
            peer_ip: "100.90.0.1".into(),
            direction: RuleDirection::Outbound.into(),
            protocol: RuleProtocol::Udp.into(),
            action: RuleAction::Accept.into(),
            ..Rule::default()
        });
        assert_eq!(map.service_address("service.corp.test").unwrap(), None);
        for name in [
            "localhost",
            "bad..corp.test",
            "-bad.example",
            "bad/test.example",
        ] {
            assert!(map.service_address(name).is_err());
        }
        assert!(map.tcp_path("10.4.5.7:443".parse().unwrap()).is_err());
        map.dns.as_mut().unwrap().groups.push(NameServerGroup {
            primary: false,
            domains: vec!["private.corp.test".into()],
            servers: vec![resolver("10.4.5.8")],
        });
        assert!(!map.permits_lookup("service.private.corp.test"));
        map.dns.as_mut().unwrap().groups[0]
            .domains
            .push("Corp.Test.".into());
        assert!(map.permits_lookup("corp.test"));
        assert_eq!(map.service_address("service.corp.test").unwrap(), None);
        assert!(!map.permits_lookup("othercorp.test"));
        assert!(!map.permits_lookup("service.private.corp.test"));
    }

    #[test]
    fn empty_tcp_range_applies_to_all_ports_unless_a_legacy_port_is_set() {
        let target = "100.90.0.1:8081".parse().unwrap();
        let mut map = NetworkMap::default();
        map.peers.push(Peer {
            key: "remote".into(),
            allowed_ips: vec!["100.90.0.1/32".into()],
            ..Peer::default()
        });
        let rule = |action: RuleAction| Rule {
            peer_ip: "0.0.0.0".into(),
            direction: RuleDirection::Outbound.into(),
            action: action.into(),
            protocol: RuleProtocol::Tcp.into(),
            ports: Some(Ports {
                range: Some(Range::default()),
                ..Ports::default()
            }),
            ..Rule::default()
        };
        map.rules.push(rule(RuleAction::Accept));
        assert_eq!(map.peer_key(target).unwrap(), "remote");
        map.rules.push(rule(RuleAction::Drop));
        assert!(matches!(map.peer_key(target), Err(Failure::Policy)));
        map.rules[1].port = "8082".into();
        assert_eq!(map.peer_key(target).unwrap(), "remote");
        assert!(map.peer_key("100.90.0.1:8082".parse().unwrap()).is_err());
        map.rules[1].ports = Some(Ports {
            single: 8081,
            range: None,
        });
        assert!(matches!(map.peer_key(target), Err(Failure::Policy)));
    }

    #[test]
    fn tcp_routes_require_gateway_access_and_never_bypass_explicit_denials() {
        let mut map = NetworkMap::default();
        map.routes.push(crate::wire::Route {
            network: "10.7.0.0/16".into(),
            peer: "gw".into(),
            ..crate::wire::Route::default()
        });
        map.peers.push(Peer {
            fqdn: "Gateway.Corp.Test.".into(),
            key: "gw".into(),
            allowed_ips: vec!["100.90.0.1/32".into()],
        });
        let target = "10.7.2.3:443".parse().unwrap();
        assert!(map.tcp_path(target).is_err());
        map.rules.push(Rule {
            peer_ip: "100.90.0.1".into(),
            direction: RuleDirection::Outbound.into(),
            protocol: RuleProtocol::Tcp.into(),
            port: "443".into(),
            ..Rule::default()
        });
        assert_eq!(map.tcp_path(target).unwrap(), "gw");
        assert_eq!(
            map.service_address("gateway.corp.test").unwrap(),
            Some("100.90.0.1".parse().unwrap())
        );
        assert!(map.tcp_path("10.7.2.3:80".parse().unwrap()).is_err());
        assert!(map.tcp_path("10.8.2.3:443".parse().unwrap()).is_err());
        map.rules.push(Rule {
            peer_ip: "10.7.2.3".into(),
            direction: RuleDirection::Outbound.into(),
            protocol: RuleProtocol::Tcp.into(),
            action: RuleAction::Drop.into(),
            ..Rule::default()
        });
        assert!(map.tcp_path(target).is_err());
        map.rules.pop();
        map.routes[0].manual = true;
        assert!(map.tcp_path(target).is_err());
        assert_eq!(
            &*map.allowed("gw"),
            &["100.90.0.1/32".parse::<ipnet::IpNet>().unwrap()]
        );
        assert!(map.service_address("service.corp.test").is_err());
    }

    #[test]
    fn unknown_action_never_inherits_the_default_accept() {
        let target = "100.90.0.1:8081".parse().unwrap();
        let mut map = NetworkMap::default();
        map.peers.push(Peer {
            key: "remote".into(),
            allowed_ips: vec!["100.90.0.1/32".into()],
            ..Peer::default()
        });
        for action in [RuleAction::Accept.into(), 99_i32] {
            map.rules.push(Rule {
                peer_ip: "100.90.0.1".into(),
                direction: RuleDirection::Outbound.into(),
                action,
                protocol: RuleProtocol::Tcp.into(),
                ..Rule::default()
            });
        }
        assert!(matches!(map.peer_key(target), Err(Failure::Policy)));
    }

    #[test]
    fn requires_unique_host_and_matching_allow_without_deny() {
        let target = "100.90.0.1:8081".parse().unwrap();
        let mut map = NetworkMap::default();
        let peer = || Peer {
            key: "remote".into(),
            allowed_ips: vec!["100.90.0.1/32".into()],
            ..Peer::default()
        };
        map.peers.push(peer());
        assert!(map.peer_key(target).is_err());
        map.rules.push(Rule {
            peer_ip: "0.0.0.0".into(),
            direction: RuleDirection::Outbound.into(),
            protocol: RuleProtocol::Tcp.into(),
            ports: Some(Ports {
                single: 0,
                range: Some(Range {
                    start: 8080,
                    end: 8081,
                }),
            }),
            ..Rule::default()
        });
        assert_eq!(map.peer_key(target).unwrap(), "remote");
        assert!(map.peer_key("100.90.0.1:8082".parse().unwrap()).is_err());
        assert!(map.peer_key("100.90.0.2:8081".parse().unwrap()).is_err());
        map.peers.push(peer());
        assert!(map.peer_key(target).is_err());
        map.peers.pop();
        map.rules.push(Rule {
            peer_ip: "100.90.0.1".into(),
            direction: RuleDirection::Outbound.into(),
            action: RuleAction::Drop.into(),
            protocol: RuleProtocol::All.into(),
            ..Rule::default()
        });
        assert!(map.peer_key(target).is_err());
    }
}
