//! One bounded DNS address lookup through an authenticated local SOCKS5 upstream.
//! Validate before dialing and close after one reply. No opaque binary forwarding.

use super::{
    AcceptedTcpFlow, FlowOperation, MitmTimeouts, TransparentFlowError as Error,
    TransparentPassthroughOutcome, TransparentPassthroughProtocol,
    accepted_flow::UpstreamConnection, upstream::connect_upstream_with_observer,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    time,
};

pub(super) const fn eligible(flow: &AcceptedTcpFlow, prefix: &[u8]) -> bool {
    matches!(prefix.first(), Some(0 | 1))
        && matches!(&flow.upstream, UpstreamConnection::Proxied{proxy, target,..}
            if proxy.is_authenticated_loopback_socks() && target.host().as_ip_addr().is_some() && matches!(target.port(),53 | 5353))
}

// Standard QUERY, optional RD, one uncompressed question, no other sections.
fn valid_question(message: &[u8]) -> bool {
    let Some((header, mut name)) = message.split_first_chunk::<12>() else {
        return false;
    };
    if !matches!(header[2], 0 | 1) || header[3..] != [0, 0, 1, 0, 0, 0, 0, 0, 0] || name.len() > 259
    {
        return false;
    }
    while let Some((&length, rest)) = name.split_first() {
        if length == 0 {
            return matches!(rest, [0, 1 | 28, 0, 1]);
        }
        let Some((label, suffix)) = rest.split_at_checked(usize::from(length)) else {
            return false;
        };
        if length > 63
            || !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return false;
        }
        name = suffix;
    }
    false
}

fn matches_query(query: &[u8], reply: &[u8]) -> bool {
    reply.len() >= query.len()
        && reply[..2] == query[..2]
        && reply[2] & 0xf8 == 0x80
        && reply[4..6] == [0, 1]
        && reply[12..query.len()].eq_ignore_ascii_case(&query[12..])
}

const fn relay_error(source: std::io::Error) -> Error {
    Error::Io {
        operation: FlowOperation::RelayPassthrough,
        source,
    }
}

pub(super) async fn exchange(
    mut flow: AcceptedTcpFlow,
    timeouts: &MitmTimeouts,
) -> Result<TransparentPassthroughOutcome, Error> {
    let (len, query) = time::timeout(timeouts.protocol_detection, async {
        let len = flow.stream.read_u16().await.map_err(relay_error)?;
        if !(17..=271).contains(&len) {
            return Err(Error::UnsupportedProtocol);
        }
        let mut query = vec![0; usize::from(len)].into_boxed_slice();
        flow.stream
            .read_exact(&mut query)
            .await
            .map_err(relay_error)?;
        if !valid_question(&query) {
            return Err(Error::UnsupportedProtocol);
        }
        Ok((len, query))
    })
    .await
    .map_err(|_| Error::Timeout {
        operation: FlowOperation::ReadAgentProtocol,
        timeout: timeouts.protocol_detection,
    })??;
    let mut upstream = connect_upstream_with_observer(
        flow.upstream,
        &flow.original_destination,
        timeouts.upstream_connect,
        flow.traffic_observer,
    )
    .await?;
    let received = time::timeout(timeouts.upstream_connect, async {
        upstream.write_u16(len).await.map_err(relay_error)?;
        upstream.write_all(&query).await.map_err(relay_error)?;
        let size = upstream.read_u16().await.map_err(relay_error)?;
        let mut reply = vec![0; usize::from(size)].into_boxed_slice();
        upstream.read_exact(&mut reply).await.map_err(relay_error)?;
        if !matches_query(&query, &reply) {
            return Err(Error::UnsupportedProtocol);
        }
        flow.stream.write_u16(size).await.map_err(relay_error)?;
        flow.stream.write_all(&reply).await.map_err(relay_error)?;
        flow.stream.shutdown().await.map_err(relay_error)?;
        Ok(size)
    })
    .await
    .map_err(|_| Error::Timeout {
        operation: FlowOperation::RelayPassthrough,
        timeout: timeouts.upstream_connect,
    })??;
    Ok(TransparentPassthroughOutcome {
        peer_addr: flow.peer_addr,
        local_addr: flow.local_addr,
        original_destination: flow.original_destination,
        protocol: TransparentPassthroughProtocol::DnsTcp,
        client_to_upstream_bytes: u64::from(len).saturating_add(2),
        upstream_to_client_bytes: u64::from(received).saturating_add(2),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_authenticated_loopback_socks_can_carry_dns() {
        let credentials = || Some(("client".into(), "password".into()));
        for (endpoint, auth, allowed) in [
            ("socks5://127.0.0.1:1080", credentials(), true),
            ("socks5://127.0.0.1:1080", None, false),
            ("socks5://192.0.2.2:1080", credentials(), false),
            ("http://127.0.0.1:1080", credentials(), false),
        ] {
            let proxy =
                crate::outbound::UpstreamProxy::from_endpoint(endpoint.into(), auth).unwrap();
            assert_eq!(proxy.is_authenticated_loopback_socks(), allowed);
        }
    }

    #[test]
    fn validates_request_and_matches_response() {
        let mut query =
            b"\x01\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03abc\x04test\x00\x00\x01\x00\x01"
                .to_vec();
        assert!(valid_question(&query));
        let mut reply = query.clone();
        assert!(!matches_query(&query, &reply));
        reply[2] = 0x81;
        assert!(matches_query(&query, &reply));
        reply[0] = 0;
        assert!(!matches_query(&query, &reply));
        query[12] = 0xc0;
        assert!(!valid_question(&query));
        query[12] = 3;
        query.push(0);
        assert!(!valid_question(&query));
    }
}
