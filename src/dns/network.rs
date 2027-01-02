//! Which addresses belong to a home or office network: who may ask this server,
//! and what a name on the internet may not point at.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

use hickory_proto::op::Message;
use hickory_proto::rr::rdata::svcb::{SvcParamValue, SVCB};
use hickory_proto::rr::RData;

/// Endings nobody can register, so only the user's own network answers for them.
const LOCAL_ENDINGS: [&str; 10] = [
    ".localhost", ".localdomain", ".local", ".lan", ".home", ".home.arpa", ".internal",
    ".intranet", ".private", ".test",
];

/// Plex names each home server after its own private address, and its apps stop
/// finding the server when the answer is refused. The address is part of the
/// name, so nobody can point one somewhere else later.
const PLEX: &str = ".plex.direct";

/// Whether a client at `peer` is on this computer or on a network it is part of.
pub(super) fn is_own_network(peer: IpAddr) -> bool {
    let peer = peer.to_canonical();
    is_private(peer) || is_shared(peer) || shares_public_network(peer)
}

/// A device on the same network can still have a public address: with IPv6 most do.
/// Connecting a UDP socket sends nothing. It only makes the system pick the
/// address it would talk to `peer` from.
fn shares_public_network(peer: IpAddr) -> bool {
    let any: IpAddr = match peer {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let ours = UdpSocket::bind((any, 0))
        .and_then(|socket| socket.connect((peer, 53)).and_then(|()| socket.local_addr()));
    match (ours.map(|addr| addr.ip()), peer) {
        (Ok(IpAddr::V6(ours)), IpAddr::V6(peer)) => ours.segments()[..4] == peer.segments()[..4],
        (Ok(ours), peer) => ours == peer,
        (Err(_), _) => false,
    }
}

/// The first private address in an answer about a name from the internet.
/// A website can answer with one to make a visitor's browser talk to a device in
/// the visitor's home. `0.0.0.0` is not counted: other filtering servers answer
/// it for a blocked name.
pub(super) fn private_answer(domain: &str, answer: &Message) -> Option<IpAddr> {
    let local = !domain.contains('.')
        || domain.ends_with(PLEX)
        || LOCAL_ENDINGS.iter().any(|end| domain.ends_with(end));
    if local {
        return None;
    }
    answer.answers.iter().flat_map(|r| addresses(&r.data)).find(|ip| is_private(ip.to_canonical()))
}

fn addresses(data: &RData) -> Vec<IpAddr> {
    match data {
        RData::A(a) => vec![a.0.into()],
        RData::AAAA(aaaa) => vec![aaaa.0.into()],
        RData::HTTPS(https) => address_hints(&https.0),
        RData::SVCB(svcb) => address_hints(svcb),
        _ => Vec::new(),
    }
}

fn address_hints(svcb: &SVCB) -> Vec<IpAddr> {
    svcb.svc_params
        .iter()
        .flat_map(|(_, value)| match value {
            SvcParamValue::Ipv4Hint(hint) => hint.0.iter().map(|a| a.0.into()).collect(),
            SvcParamValue::Ipv6Hint(hint) => hint.0.iter().map(|a| a.0.into()).collect(),
            _ => Vec::new(),
        })
        .collect()
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
        }
    }
}

/// 100.64.0.0/10. Tailscale gives these to its devices, so a client may have one.
/// An answer may hold one too: some internet providers run copies of big sites there.
fn is_shared(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::rdata::svcb::{IpHint, SvcParamKey};
    use hickory_proto::rr::rdata::{A, AAAA, HTTPS};
    use hickory_proto::rr::{Name, Record};

    #[test]
    fn only_clients_on_the_same_network_are_its_own() {
        for ip in [
            "127.0.0.1", "10.1.2.3", "172.17.0.1", "192.168.1.9", "169.254.3.4", "100.100.1.1",
            "::1", "fd12::1", "fe80::1", "::ffff:192.168.1.9",
        ] {
            assert!(is_own_network(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:4860:4860::8888", "::ffff:8.8.8.8"] {
            assert!(!is_own_network(ip.parse().unwrap()), "{ip}");
        }
    }

    fn found(domain: &str, data: RData) -> bool {
        let mut answer = Message::response(1, OpCode::Query);
        answer.add_answer(Record::from_rdata(Name::from_ascii("x.example.").unwrap(), 60, data));
        private_answer(domain, &answer).is_some()
    }

    #[test]
    fn a_name_on_the_internet_may_not_point_at_a_private_address() {
        let v4 = |ip: &str| RData::A(A(ip.parse().unwrap()));
        let v6 = |ip: &str| RData::AAAA(AAAA(ip.parse().unwrap()));
        for data in [v4("192.168.1.1"), v4("127.0.0.1"), v6("::1"), v6("fd00::1"), v6("::ffff:10.0.0.1")] {
            assert!(found("evil.example", data.clone()), "{data}");
            for local in ["nas", "nas.lan", "printer.home.arpa", "10-0-0-1.abc.plex.direct"] {
                assert!(!found(local, data.clone()), "{local} {data}");
            }
        }
        for data in [v4("9.9.9.9"), v4("0.0.0.0"), v4("100.64.0.1"), v6("2001:db8::1"), v6("::")] {
            assert!(!found("fine.example", data.clone()), "{data}");
        }
    }

    #[test]
    fn a_private_address_inside_an_https_record_counts_too() {
        let record = |ip: &str| {
            let hint = SvcParamValue::Ipv4Hint(IpHint(vec![A(ip.parse().unwrap())]));
            RData::HTTPS(HTTPS(SVCB::new(1, Name::root(), vec![(SvcParamKey::Ipv4Hint, hint)])))
        };
        assert!(found("evil.example", record("192.168.1.1")));
        assert!(!found("fine.example", record("9.9.9.9")));
    }
}
