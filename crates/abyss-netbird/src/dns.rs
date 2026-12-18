//! Resolve hostnames using the primary resolver through the authenticated tunnel.

use std::net::{Ipv4Addr, SocketAddrV4};

use smoltcp::wire::{
    DnsFlags, DnsOpcode, DnsPacket, DnsQueryType, DnsQuestion, DnsRcode, DnsRecord, DnsRecordData,
    DnsRepr,
};
use tokio_smoltcp::Net;

use crate::{
    Failure::{Dns, Tunnel},
    Result,
};

pub struct Query {
    name: Box<[u8]>,
    pub id: u16,
}

impl Query {
    pub fn new(host: &str) -> Result<Self> {
        let mut name = Vec::new();
        for label in host.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(Dns);
            }
            name.push(u8::try_from(label.len()).map_err(|_| Dns)?);
            name.extend_from_slice(label.as_bytes());
        }
        name.push(0);
        if name.len() > 255 {
            return Err(Dns);
        }
        Ok(Self {
            name: name.into_boxed_slice(),
            id: rand::random(),
        })
    }

    fn question(&self) -> DnsQuestion<'_> {
        DnsQuestion {
            name: &self.name,
            type_: DnsQueryType::A,
        }
    }

    fn packet(&self) -> Box<[u8]> {
        let query = DnsRepr {
            transaction_id: self.id,
            opcode: DnsOpcode::Query,
            flags: DnsFlags::RECURSION_DESIRED,
            question: self.question(),
        };
        let mut bytes = vec![0; query.buffer_len()].into_boxed_slice();
        query.emit(&mut DnsPacket::new_unchecked(bytes.as_mut()));
        bytes
    }

    fn answer(&self, bytes: &[u8]) -> Result<Ipv4Addr> {
        let reply = DnsPacket::new_checked(bytes).map_err(|_| Dns)?;
        if reply.transaction_id() != self.id
            || !reply.flags().contains(DnsFlags::RESPONSE)
            || reply.flags().contains(DnsFlags::TRUNCATED)
            || reply.opcode() != DnsOpcode::Query
            || reply.rcode() != DnsRcode::NoError
            || reply.question_count() != 1
        {
            return Err(Dns);
        }
        let (mut records, question) = DnsQuestion::parse(reply.payload()).map_err(|_| Dns)?;
        if question != self.question() {
            return Err(Dns);
        }
        let mut expected = question.name;
        for _ in 0..reply.answer_record_count() {
            let (rest, record) = DnsRecord::parse(records).map_err(|_| Dns)?;
            records = rest;
            if !same_name(&reply, record.name, expected)? {
                continue;
            }
            match record.data {
                DnsRecordData::A(ip) => return Ok(ip),
                DnsRecordData::Cname(alias) => expected = alias,
                _ => {}
            }
        }
        Err(Dns)
    }

    pub async fn send(&self, net: &Net, local: Ipv4Addr, target: SocketAddrV4) -> Result<Ipv4Addr> {
        let bytes = self.packet();
        let socket = net
            .udp_bind(SocketAddrV4::new(local, 0).into())
            .await
            .map_err(|_| Tunnel)?;
        if socket
            .send_to(&bytes, target.into())
            .await
            .map_err(|_| Tunnel)?
            != bytes.len()
        {
            return Err(Tunnel);
        }
        let mut reply = [0; 1500];
        let (size, source) = socket.recv_from(&mut reply).await.map_err(|_| Tunnel)?;
        if source != std::net::SocketAddr::V4(target) {
            return Err(Dns);
        }
        self.answer(&reply[..size])
    }
}

fn same_name(packet: &DnsPacket<&[u8]>, left: &[u8], right: &[u8]) -> Result<bool> {
    let mut expected = packet.parse_name(right);
    for part in packet.parse_name(left) {
        let Some(other) = expected.next() else {
            return Ok(false);
        };
        if !part
            .map_err(|_| Dns)?
            .eq_ignore_ascii_case(other.map_err(|_| Dns)?)
        {
            return Ok(false);
        }
    }
    Ok(expected.next().is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_the_queried_record_with_matching_id_and_success_code() {
        let query = Query::new("vpn.example").unwrap();
        let mut response = query.packet().into_vec();
        response[2] = 0x81;
        response[7] = 1;
        response.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1]);
        assert_eq!(
            query.answer(&response).unwrap(),
            Ipv4Addr::new(192, 0, 2, 1)
        );
        for (offset, mask) in [(0, 1), (2, 2), (3, 3), (13, 1), (26, 1)] {
            let mut invalid = response.clone();
            invalid[offset] ^= mask;
            assert!(query.answer(&invalid).is_err());
        }
        assert!(query.answer(&response[..22]).is_err());
    }
}
