//! UDP and TCP listeners: frame DNS messages off the wire and hand them to
//! `DnsService`.

use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

use super::DnsService;
use crate::dns::error::{Error, Result};

const CLASSIC_UDP_LIMIT: u16 = 512;
/// The largest reply that crosses a network without being split up. A bigger one
/// is cut short, so the client asks again over TCP.
const MAX_UDP_REPLY: u16 = 1232;
/// How long a TCP client may take to send a query, or to read the answer.
const TCP_IDLE: Duration = Duration::from_secs(30);
/// Queries worked on at the same time. More are dropped; the client asks again.
const MAX_UDP_QUERIES: usize = 1024;
/// TCP clients served at the same time. More wait until one leaves.
const MAX_TCP_CLIENTS: usize = 256;
const PAUSE_AFTER_ERROR: Duration = Duration::from_millis(100);

/// The running listeners. Dropping this stops them too.
pub struct DnsHandles {
    stop: watch::Sender<()>,
    udp: JoinHandle<()>,
    tcp: JoinHandle<()>,
}

impl DnsHandles {
    /// Stop listening, along with every query still being worked on: each one
    /// keeps the port in use.
    pub async fn shutdown(self) {
        drop(self.stop);
        let _ = self.udp.await;
        let _ = self.tcp.await;
    }
}

pub(super) async fn bind(addr: std::net::SocketAddr) -> Result<(UdpSocket, TcpListener)> {
    let udp = UdpSocket::bind(addr)
        .await
        .map_err(|e| Error::Config(format!("binding udp {addr}: {e}")))?;
    let tcp = TcpListener::bind(addr)
        .await
        .map_err(|e| Error::Config(format!("binding tcp {addr}: {e}")))?;
    tracing::info!(%addr, "dns server listening (udp + tcp)");
    Ok((udp, tcp))
}

pub(super) fn spawn_listeners(svc: Arc<DnsService>, udp: UdpSocket, tcp: TcpListener) -> DnsHandles {
    let (stop, stopped) = watch::channel(());
    DnsHandles {
        stop,
        udp: tokio::spawn(serve_udp(svc.clone(), udp, stopped.clone())),
        tcp: tokio::spawn(serve_tcp(svc, tcp, stopped)),
    }
}

/// A message that is itself a reply is ignored. Answering it could start two
/// servers answering each other without end.
fn parse_query(wire: &[u8]) -> Option<Message> {
    Message::from_vec(wire).ok().filter(|m| m.metadata.message_type == MessageType::Query)
}

async fn serve_udp(svc: Arc<DnsService>, socket: UdpSocket, mut stopped: watch::Receiver<()>) {
    let socket = Arc::new(socket);
    let mut queries = JoinSet::new();
    let mut buf = [0u8; 4096];
    loop {
        let received = tokio::select! {
            _ = stopped.changed() => break,
            Some(_) = queries.join_next() => continue,
            received = socket.recv_from(&mut buf) => received,
        };
        let (n, peer) = match received {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(error = %e, "dns udp recv");
                tokio::time::sleep(PAUSE_AFTER_ERROR).await;
                continue;
            }
        };
        if queries.len() >= MAX_UDP_QUERIES || !svc.serves(peer.ip()) {
            continue;
        }
        let Some(request) = parse_query(&buf[..n]) else { continue };
        let svc = svc.clone();
        let socket = socket.clone();
        queries.spawn(async move {
            let response = svc.handle(&request).await;
            if let Some(wire) = encode_udp(&response, &request) {
                let _ = socket.send_to(&wire, peer).await;
            }
        });
    }
    queries.shutdown().await;
}

fn encode_udp(response: &Message, request: &Message) -> Option<Vec<u8>> {
    let limit = request
        .edns
        .as_ref()
        .map_or(CLASSIC_UDP_LIMIT, |e| e.max_payload().clamp(CLASSIC_UDP_LIMIT, MAX_UDP_REPLY))
        as usize;
    let wire = response.to_vec().ok()?;
    if wire.len() <= limit {
        return Some(wire);
    }
    let mut truncated = response.truncate();
    truncated.metadata.id = response.metadata.id;
    truncated.to_vec().ok()
}

async fn serve_tcp(svc: Arc<DnsService>, listener: TcpListener, mut stopped: watch::Receiver<()>) {
    let mut clients = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _ = stopped.changed() => break,
            Some(_) = clients.join_next() => continue,
            accepted = listener.accept(), if clients.len() < MAX_TCP_CLIENTS => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(error = %e, "dns tcp accept");
                tokio::time::sleep(PAUSE_AFTER_ERROR).await;
                continue;
            }
        };
        if !svc.serves(peer.ip()) {
            continue;
        }
        let svc = svc.clone();
        clients.spawn(async move {
            if let Err(e) = serve_tcp_conn(&svc, stream).await {
                tracing::debug!(error = %e, %peer, "dns tcp conn ended");
            }
        });
    }
    clients.shutdown().await;
}

async fn serve_tcp_conn(
    svc: &DnsService,
    mut stream: tokio::net::TcpStream,
) -> std::result::Result<(), String> {
    loop {
        let Ok(Ok(wire)) = tokio::time::timeout(TCP_IDLE, read_framed(&mut stream)).await else {
            return Ok(());
        };
        let request = parse_query(&wire).ok_or("not a query")?;
        let response = svc.handle(&request).await;
        let wire = response.to_vec().map_err(|e| e.to_string())?;
        let framed_len =
            u16::try_from(wire.len()).map_err(|_| "response too large for tcp".to_string())?;
        let mut framed = Vec::with_capacity(2 + wire.len());
        framed.extend_from_slice(&framed_len.to_be_bytes());
        framed.extend_from_slice(&wire);
        tokio::time::timeout(TCP_IDLE, stream.write_all(&framed))
            .await
            .map_err(|_| "the client does not read its answer")?
            .map_err(|e| e.to_string())?;
    }
}

async fn read_framed(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let mut wire = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut wire).await?;
    Ok(wire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns, OpCode, Query};
    use hickory_proto::rr::{rdata::A, Name, RData, Record, RecordType};

    #[test]
    fn a_reply_over_1232_bytes_is_cut_short_whatever_the_client_allows() {
        let name = Name::from_ascii("big.example.").unwrap();
        let mut request = Message::query();
        request.add_query(Query::query(name.clone(), RecordType::A));
        let mut edns = Edns::new();
        edns.set_max_payload(65_535);
        request.edns = Some(edns);
        let mut reply = Message::response(request.metadata.id, OpCode::Query);
        for i in 0..40u32 {
            reply.add_answer(Record::from_rdata(name.clone(), 60, RData::A(A(i.into()))));
        }
        let sent = Message::from_vec(&encode_udp(&reply, &request).unwrap()).unwrap();
        assert!(!sent.metadata.truncation);

        for i in 0..100u32 {
            reply.add_answer(Record::from_rdata(name.clone(), 60, RData::A(A(i.into()))));
        }
        let wire = encode_udp(&reply, &request).unwrap();
        assert!(wire.len() <= usize::from(MAX_UDP_REPLY));
        let sent = Message::from_vec(&wire).unwrap();
        assert!(sent.metadata.truncation && sent.answers.is_empty());
    }

    #[test]
    fn a_reply_is_not_taken_for_a_query() {
        assert!(parse_query(&Message::query().to_vec().unwrap()).is_some());
        assert!(parse_query(&Message::response(1, OpCode::Query).to_vec().unwrap()).is_none());
    }
}
