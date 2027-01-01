//! Reads the messages out of a WebSocket connection's bytes.

use bytes::{Buf, Bytes, BytesMut};
use flate2::Decompress;

use super::inflate::{inflate_step, PIECE};

/// Part of a message. A long one comes in several, `last` on the final one.
#[derive(Debug, PartialEq)]
pub(super) struct Piece {
    pub kind: &'static str,
    pub bytes: Bytes,
    pub last: bool,
}

struct Payload {
    left: u64,
    mask: Option<[u8; 4]>,
    /// How far into the mask the payload is.
    at: usize,
    /// This is the last frame of its message.
    fin: bool,
}

struct Message {
    kind: &'static str,
    packed: bool,
}

/// One direction of a connection.
pub(super) struct Reader {
    input: BytesMut,
    /// Set when messages can be compressed. The decoder is kept from one message
    /// to the next, unless the two sides agreed not to.
    inflate: Option<Decompress>,
    fresh_each_message: bool,
    /// Compressed bytes not unpacked yet.
    packed: BytesMut,
    message: Option<Message>,
    payload: Option<Payload>,
    /// The message is complete and only its compressed bytes are left.
    ending: bool,
    /// Not WebSocket, or not readable as one: the bytes are passed on as they are.
    raw: bool,
}

impl Reader {
    /// `extensions` is the server's answer, which settles what is used.
    pub fn websocket(extensions: &str, from_client: bool) -> Self {
        let deflate = extensions
            .split(',')
            .map(str::trim)
            .find(|e| e.split(';').next().is_some_and(|n| n.trim() == "permessage-deflate"));
        let no_context =
            if from_client { "client_no_context_takeover" } else { "server_no_context_takeover" };
        Self {
            inflate: deflate.map(|_| Decompress::new(false)),
            fresh_each_message: deflate
                .is_some_and(|e| e.split(';').any(|p| p.trim() == no_context)),
            ..Self::raw()
        }
        .readable()
    }

    /// For a connection that switched to something other than WebSocket.
    pub fn raw() -> Self {
        Self {
            input: BytesMut::new(),
            inflate: None,
            fresh_each_message: false,
            packed: BytesMut::new(),
            message: None,
            payload: None,
            ending: false,
            raw: true,
        }
    }

    fn readable(mut self) -> Self {
        self.raw = false;
        self
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.input.extend_from_slice(bytes);
    }

    /// Whether the connection ended in the middle of a message.
    pub fn partial(&self) -> bool {
        !self.raw && (self.message.is_some() || !self.input.is_empty())
    }

    /// The next piece that is ready, `None` until more is pushed.
    pub fn next(&mut self) -> Option<Piece> {
        loop {
            if self.raw {
                let take = self.input.len().min(PIECE);
                return (take > 0).then(|| Piece {
                    kind: "raw",
                    bytes: self.input.split_to(take).freeze(),
                    last: true,
                });
            }
            if let Some(piece) = self.unpack() {
                return Some(piece);
            }
            if self.raw {
                continue;
            }
            match self.payload.take() {
                Some(payload) => {
                    if payload.left > 0 && self.input.is_empty() {
                        self.payload = Some(payload);
                        return None;
                    }
                    if let Some(piece) = self.carry_on(payload) {
                        return Some(piece);
                    }
                }
                None => match self.header() {
                    Ok(Some(control)) => return Some(control),
                    Ok(None) if self.payload.is_none() => return None,
                    Ok(None) => {}
                    Err(()) => self.raw = true,
                },
            }
        }
    }

    /// Unpack what is waiting of a compressed message.
    fn unpack(&mut self) -> Option<Piece> {
        let message = self.message.as_ref()?;
        let inflate = self.inflate.as_mut().filter(|_| message.packed)?;
        let kind = message.kind;
        loop {
            let before = self.packed.len();
            let Ok((bytes, ended)) = inflate_step(inflate, &mut self.packed) else {
                self.raw = true;
                return None;
            };
            if !bytes.is_empty() {
                return Some(Piece { kind, bytes, last: false });
            }
            if ended {
                // A sender may close its stream at the end of a message and
                // start a new one with the next.
                inflate.reset(false);
                self.packed.clear();
            }
            if self.packed.len() == before || self.packed.is_empty() {
                break;
            }
        }
        if !self.ending {
            return None;
        }
        self.ending = false;
        self.message = None;
        if self.fresh_each_message {
            inflate.reset(false);
        }
        Some(Piece { kind, bytes: Bytes::new(), last: true })
    }

    /// Take the next part of a frame's payload.
    fn carry_on(&mut self, mut payload: Payload) -> Option<Piece> {
        let take = payload.left.min(self.input.len().min(PIECE) as u64) as usize;
        let mut bytes = self.input.split_to(take);
        unmask(&mut bytes, payload.mask, payload.at);
        payload.at = (payload.at + take) % 4;
        payload.left -= take as u64;
        let last = payload.left == 0 && payload.fin;
        if payload.left > 0 {
            self.payload = Some(payload);
        }
        let message = self.message.as_ref().expect("a payload belongs to a message");
        if message.packed {
            self.packed.extend_from_slice(&bytes);
            if last {
                // Every message leaves these four bytes off.
                self.packed.extend_from_slice(&[0, 0, 0xff, 0xff]);
                self.ending = true;
            }
            return None;
        }
        let kind = message.kind;
        if last {
            self.message = None;
        }
        (last || !bytes.is_empty()).then(|| Piece { kind, bytes: bytes.freeze(), last })
    }

    /// Read a frame header once it is all here. A ping, pong or close is short
    /// and can sit between the parts of a message, so it is returned whole.
    fn header(&mut self) -> Result<Option<Piece>, ()> {
        let Some(&[first, second]) = self.input.get(..2).and_then(|b| b.first_chunk()) else {
            return Ok(None);
        };
        let (fin, packed, opcode) = (first & 0x80 != 0, first & 0x40 != 0, first & 0x0f);
        let (masked, short) = (second & 0x80 != 0, second & 0x7f);
        let extra = match short {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let size = 2 + extra + if masked { 4 } else { 0 };
        if self.input.len() < size {
            return Ok(None);
        }
        let left = match extra {
            0 => u64::from(short),
            _ => self.input[2..2 + extra].iter().fold(0, |n, b| n << 8 | u64::from(*b)),
        };
        let mask = masked.then(|| {
            *self.input[size - 4..].first_chunk().expect("the length was checked above")
        });
        let compressed_ok = !packed || (self.inflate.is_some() && matches!(opcode, 1 | 2));
        if first & 0x30 != 0 || !compressed_ok {
            return Err(());
        }
        let kind = match opcode {
            0 if self.message.is_some() => "",
            1 if self.message.is_none() => "text",
            2 if self.message.is_none() => "binary",
            8 => "close",
            9 => "ping",
            10 => "pong",
            _ => return Err(()),
        };
        if opcode >= 8 {
            if !fin || left > 125 {
                return Err(());
            }
            if self.input.len() < size + left as usize {
                return Ok(None);
            }
            self.input.advance(size);
            let mut bytes = self.input.split_to(left as usize);
            unmask(&mut bytes, mask, 0);
            return Ok(Some(Piece { kind, bytes: bytes.freeze(), last: true }));
        }
        self.input.advance(size);
        if opcode != 0 {
            self.message = Some(Message { kind, packed });
        }
        self.payload = Some(Payload { left, mask, at: 0, fin });
        Ok(None)
    }
}

fn unmask(bytes: &mut [u8], mask: Option<[u8; 4]>, at: usize) {
    let Some(mask) = mask else { return };
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte ^= mask[(at + i) % 4];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    const MASK: [u8; 4] = [1, 2, 3, 4];

    fn frame(first: u8, payload: &[u8], masked: bool) -> Vec<u8> {
        let bit = if masked { 0x80 } else { 0 };
        let mut out = vec![first];
        match payload.len() {
            n @ 0..=125 => out.push(bit | n as u8),
            n @ 126..=0xffff => {
                out.push(bit | 126);
                out.extend((n as u16).to_be_bytes());
            }
            n => {
                out.push(bit | 127);
                out.extend((n as u64).to_be_bytes());
            }
        }
        let mut body = payload.to_vec();
        if masked {
            out.extend(MASK);
            unmask(&mut body, Some(MASK), 0);
        }
        out.extend(body);
        out
    }

    /// Whole messages, put back together from the pieces.
    fn read(reader: &mut Reader, wire: &[u8], split: usize) -> Vec<(&'static str, Vec<u8>)> {
        let (mut got, mut open) = (Vec::new(), Vec::new());
        for part in wire.chunks(split) {
            reader.push(part);
            while let Some(piece) = reader.next() {
                if matches!(piece.kind, "ping" | "pong" | "close" | "raw") {
                    got.push((piece.kind, piece.bytes.to_vec()));
                    continue;
                }
                open.extend_from_slice(&piece.bytes);
                if piece.last {
                    got.push((piece.kind, std::mem::take(&mut open)));
                }
            }
        }
        got
    }

    fn deflated(enc: &mut Compress, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 256);
        enc.compress_vec(data, &mut out, FlushCompress::Sync).unwrap();
        assert_eq!(out[out.len() - 4..], [0, 0, 0xff, 0xff]);
        out.truncate(out.len() - 4);
        out
    }

    #[test]
    fn messages_of_every_length_come_through_from_both_sides() {
        for masked in [true, false] {
            let long = vec![b'x'; 70_000];
            let wire = [
                frame(0x81, b"hi", masked),
                frame(0x82, &[7; 300], masked),
                frame(0x81, b"", masked),
                frame(0x81, &long, masked),
            ]
            .concat();
            for split in [1, 1000, wire.len()] {
                let mut r = Reader::websocket("", masked);
                assert_eq!(
                    read(&mut r, &wire, split),
                    [
                        ("text", b"hi".to_vec()),
                        ("binary", vec![7; 300]),
                        ("text", vec![]),
                        ("text", long.clone()),
                    ],
                    "split at {split}"
                );
                assert!(!r.partial());
            }
        }
    }

    #[test]
    fn a_ping_between_the_parts_of_a_message_stands_alone() {
        let wire = [
            frame(0x01, b"one ", true),
            frame(0x89, b"?", true),
            frame(0x00, b"two ", true),
            frame(0x80, b"three", true),
            frame(0x88, &[0x03, 0xe8], true),
        ]
        .concat();
        assert_eq!(
            read(&mut Reader::websocket("", true), &wire, 3),
            [
                ("ping", b"?".to_vec()),
                ("text", b"one two three".to_vec()),
                ("close", vec![0x03, 0xe8]),
            ]
        );
    }

    #[test]
    fn compressed_messages_unpack_with_the_decoder_kept_between_them() {
        let mut enc = Compress::new(Compression::default(), false);
        let say = br#"{"kind":"price","symbol":"ABC"}"#;
        let (one, two) = (deflated(&mut enc, say), deflated(&mut enc, say));
        assert!(two.len() < one.len(), "the second refers back to the first");
        let (head, tail) = two.split_at(2);
        let wire = [
            frame(0xc1, &one, false),
            frame(0x81, b"plain", false),
            frame(0x41, head, false),
            frame(0x80, tail, false),
        ]
        .concat();
        for split in [1, wire.len()] {
            let mut r = Reader::websocket("permessage-deflate; client_max_window_bits=15", false);
            assert_eq!(
                read(&mut r, &wire, split),
                [("text", say.to_vec()), ("text", b"plain".to_vec()), ("text", say.to_vec())]
            );
        }
    }

    #[test]
    fn compressed_messages_unpack_with_a_fresh_decoder_for_each() {
        let say = b"the same words, the same words";
        let one = || deflated(&mut Compress::new(Compression::default(), false), say);
        let wire = [frame(0xc1, &one(), false), frame(0xc1, &one(), false)].concat();
        let mut r = Reader::websocket("permessage-deflate; server_no_context_takeover", false);
        assert_eq!(
            read(&mut r, &wire, wire.len()),
            [("text", say.to_vec()), ("text", say.to_vec())]
        );
    }

    #[test]
    fn bytes_that_are_not_websocket_are_passed_on() {
        let mut r = Reader::websocket("", true);
        assert_eq!(read(&mut r, b"\xffnot frames", 100), [("raw", b"\xffnot frames".to_vec())]);
        assert_eq!(read(&mut Reader::raw(), b"abc", 100), [("raw", b"abc".to_vec())]);
    }

    #[test]
    fn a_connection_lost_mid_message_says_so() {
        let wire = frame(0x81, b"hello there", true);
        let mut r = Reader::websocket("", true);
        read(&mut r, &wire[..10], 100);
        assert!(r.partial());
    }
}
