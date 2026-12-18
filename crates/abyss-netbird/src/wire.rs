//! Wire-compatible subset of `NetBird` v0.70 management.proto and signalexchange.proto.
//! Keep upstream field numbers. Only decode data required for the selected connection.

use prost::Message;

#[derive(Message)]
#[prost(skip_debug)]
pub struct ServerKey {
    #[prost(string, tag = "1")]
    pub key: String,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Envelope {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(bytes, tag = "2")]
    pub body: Vec<u8>,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Flow {
    #[prost(message, optional, tag = "1")]
    pub provider: Option<Provider>,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Provider {
    #[prost(string, tag = "1")]
    pub client: String,
    #[prost(string, tag = "4")]
    pub audience: String,
    #[prost(string, tag = "6")]
    pub token: String,
    #[prost(string, tag = "7")]
    pub scope: String,
    #[prost(bool, tag = "8")]
    pub id_token: bool,
    #[prost(string, tag = "9")]
    pub authorization: String,
    #[prost(string, repeated, tag = "10")]
    pub redirects: Vec<String>,
    #[prost(bool, tag = "11")]
    pub disable_prompt: bool,
    #[prost(uint32, tag = "12")]
    pub login_flag: u32,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Login {
    #[prost(message, optional, tag = "2")]
    pub meta: Option<Meta>,
    #[prost(string, tag = "3")]
    pub jwt: String,
    #[prost(message, optional, tag = "4")]
    pub keys: Option<Keys>,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Keys {
    #[prost(bytes, tag = "2")]
    pub public: Vec<u8>,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Meta {
    #[prost(string, tag = "1")]
    pub hostname: String,
    #[prost(string, tag = "2")]
    pub platform: String,
    #[prost(string, tag = "6")]
    pub os: String,
    #[prost(string, tag = "7")]
    pub version: String,
    #[prost(string, tag = "8")]
    pub ui_version: String,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct LoginReply {
    #[prost(message, optional, tag = "1")]
    pub config: Option<Config>,
    #[prost(message, optional, tag = "2")]
    pub local: Option<Local>,
    #[prost(message, repeated, tag = "3")]
    pub checks: Vec<()>,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct Local {
    #[prost(string, tag = "1")]
    pub address: String,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Sync {
    #[prost(message, optional, tag = "1")]
    pub meta: Option<Meta>,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Update {
    #[prost(message, optional, tag = "1")]
    pub config: Option<Config>,
    #[prost(message, optional, tag = "5")]
    pub map: Option<NetworkMap>,
    #[prost(message, repeated, tag = "6")]
    pub checks: Vec<()>,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Config {
    #[prost(message, repeated, tag = "1")]
    pub stuns: Vec<Host>,
    #[prost(message, optional, tag = "3")]
    pub signal: Option<Host>,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Host {
    #[prost(string, tag = "1")]
    pub uri: String,
    #[prost(int32, tag = "2")]
    pub protocol: i32,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct NetworkMap {
    #[prost(message, optional, tag = "2")]
    pub local: Option<Local>,
    #[prost(message, repeated, tag = "3")]
    pub peers: Vec<Peer>,
    #[prost(message, repeated, tag = "5")]
    pub routes: Vec<Route>,
    #[prost(message, optional, tag = "6")]
    pub dns: Option<Dns>,
    #[prost(message, repeated, tag = "10")]
    pub route_rules: Vec<()>,
    #[prost(message, repeated, tag = "8")]
    pub rules: Vec<Rule>,
    #[prost(bool, tag = "9")]
    pub empty_rules: bool,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct Peer {
    #[prost(string, tag = "4")]
    pub fqdn: String,
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, repeated, tag = "2")]
    pub allowed_ips: Vec<String>,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct Rule {
    #[prost(string, tag = "1")]
    pub peer_ip: String,
    #[prost(int32, tag = "2")]
    pub direction: i32,
    #[prost(int32, tag = "3")]
    pub action: i32,
    #[prost(int32, tag = "4")]
    pub protocol: i32,
    #[prost(string, tag = "5")]
    pub port: String,
    #[prost(message, optional, tag = "6")]
    pub ports: Option<Ports>,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct Ports {
    #[prost(uint32, tag = "1")]
    pub single: u32,
    #[prost(message, optional, tag = "2")]
    pub range: Option<Range>,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct Range {
    #[prost(uint32, tag = "1")]
    pub start: u32,
    #[prost(uint32, tag = "2")]
    pub end: u32,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Signal {
    #[prost(string, tag = "2")]
    pub key: String,
    #[prost(string, tag = "3")]
    pub remote: String,
    #[prost(bytes, tag = "4")]
    pub body: Vec<u8>,
}

#[derive(Message)]
#[prost(skip_debug)]
pub struct Offer {
    #[prost(int32, tag = "1")]
    pub kind: i32,
    #[prost(string, tag = "2")]
    pub payload: String,
    #[prost(string, tag = "4")]
    pub version: String,
}

// The client implements only these v0.70 wire values. Always use TryFrom
// when decoding. In particular the zero-value ACL action means acceptance.
#[derive(Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum RuleDirection {
    Inbound = 0,
    Outbound = 1,
}

#[derive(Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum RuleAction {
    Accept = 0,
    Drop = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum RuleProtocol {
    All = 1,
    Tcp = 2,
    Udp = 3,
}

#[derive(Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum HostProtocol {
    Udp = 0,
    Http = 2,
    Https = 3,
}

#[derive(Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum SignalKind {
    Offer = 0,
    Answer = 1,
    Candidate = 2,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct Route {
    #[prost(string, tag = "2")]
    pub network: String,
    #[prost(string, tag = "4")]
    pub peer: String,
    #[prost(string, repeated, tag = "8")]
    pub domains: Vec<String>,
    #[prost(bool, tag = "10")]
    pub manual: bool,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct Dns {
    #[prost(bool, tag = "1")]
    pub enabled: bool,
    #[prost(message, repeated, tag = "2")]
    pub groups: Vec<NameServerGroup>,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct NameServerGroup {
    #[prost(message, repeated, tag = "1")]
    pub servers: Vec<NameServer>,
    #[prost(bool, tag = "2")]
    pub primary: bool,
    #[prost(string, repeated, tag = "3")]
    pub domains: Vec<String>,
}

#[derive(Message, PartialEq)]
#[prost(skip_debug)]
pub struct NameServer {
    #[prost(string, tag = "1")]
    pub ip: String,
    #[prost(int64, tag = "2")]
    pub transport: i64,
    #[prost(int64, tag = "3")]
    pub port: i64,
}

impl NameServer {
    pub const UDP: i64 = 1;
}
