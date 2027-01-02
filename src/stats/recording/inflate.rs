//! Unpacks a compressed body piece by piece as it arrives.
//!
//! Every step hands back a bounded amount. A few bytes can unpack to gigabytes,
//! and the next step is only taken once the page has taken the last one.

use std::io::Write;

use brotli::{BrotliDecompressStream, BrotliResult, BrotliState, HeapAlloc, HuffmanCode};
use bytes::{Buf, Bytes, BytesMut};
use flate2::{Decompress, FlushDecompress, Status};

pub(super) const PIECE: usize = 64 * 1024;

/// More encodings than this on one body are left packed. No real server uses them,
/// and each can multiply the work of the one before.
const MAX_LAYERS: usize = 4;

/// How much is done before the caller gets its turn, when nothing comes out.
const STEPS_AT_ONCE: usize = 32;

/// The bytes could not be unpacked.
pub(super) struct Broken;

/// One `Content-Encoding`. A step takes what it can from `input` and returns
/// what came out; nothing out and nothing taken means it needs more input.
trait Codec: Send + Sync {
    fn step(&mut self, input: &mut BytesMut) -> Result<Bytes, Broken>;

    /// Whether the data was complete. Asked once, when no more is coming.
    fn done(&mut self) -> bool;
}

struct Gzip(flate2::write::MultiGzDecoder<Vec<u8>>);

impl Codec for Gzip {
    fn step(&mut self, input: &mut BytesMut) -> Result<Bytes, Broken> {
        if input.is_empty() {
            return Ok(Bytes::new());
        }
        let taken = self.0.write(input).map_err(|_| Broken)?;
        input.advance(taken);
        if input.is_empty() {
            self.0.flush().map_err(|_| Broken)?;
        }
        Ok(std::mem::take(self.0.get_mut()).into())
    }

    fn done(&mut self) -> bool {
        self.0.try_finish().is_ok()
    }
}

/// `deflate` is meant to have a zlib header. Some servers leave it out, and only
/// the first two bytes tell.
#[derive(Default)]
struct Deflate {
    inner: Option<Decompress>,
    done: bool,
}

impl Codec for Deflate {
    fn step(&mut self, input: &mut BytesMut) -> Result<Bytes, Broken> {
        if self.done {
            input.clear();
            return Ok(Bytes::new());
        }
        let inner = match &mut self.inner {
            Some(inner) => inner,
            None if input.len() < 2 => return Ok(Bytes::new()),
            None => {
                let zlib = input[0] & 0x0f == 8
                    && u16::from_be_bytes([input[0], input[1]]) % 31 == 0;
                self.inner.insert(Decompress::new(zlib))
            }
        };
        let (out, ended) = inflate_step(inner, input)?;
        self.done = ended;
        Ok(out)
    }

    fn done(&mut self) -> bool {
        self.done
    }
}

/// One bounded step of a raw or zlib stream, and whether it reached the end.
pub(super) fn inflate_step(
    inner: &mut Decompress,
    input: &mut BytesMut,
) -> Result<(Bytes, bool), Broken> {
    let mut out = Vec::with_capacity(PIECE);
    let before = inner.total_in();
    let status =
        inner.decompress_vec(input, &mut out, FlushDecompress::None).map_err(|_| Broken)?;
    input.advance((inner.total_in() - before) as usize);
    Ok((out.into(), status == Status::StreamEnd))
}

struct Brotli {
    state: Box<BrotliState<HeapAlloc<u8>, HeapAlloc<u32>, HeapAlloc<HuffmanCode>>>,
    done: bool,
}

impl Brotli {
    fn new() -> Self {
        let state = BrotliState::new(
            HeapAlloc::default(),
            HeapAlloc::default(),
            HeapAlloc::default(),
        );
        Self { state: Box::new(state), done: false }
    }
}

impl Codec for Brotli {
    fn step(&mut self, input: &mut BytesMut) -> Result<Bytes, Broken> {
        if self.done {
            input.clear();
            return Ok(Bytes::new());
        }
        let mut out = vec![0; PIECE];
        let (mut in_left, mut taken) = (input.len(), 0);
        let (mut out_left, mut made, mut total) = (out.len(), 0, 0);
        let result = BrotliDecompressStream(
            &mut in_left,
            &mut taken,
            input,
            &mut out_left,
            &mut made,
            &mut out,
            &mut total,
            &mut self.state,
        );
        input.advance(taken);
        out.truncate(made);
        match result {
            BrotliResult::ResultFailure => return Err(Broken),
            BrotliResult::ResultSuccess => self.done = true,
            BrotliResult::NeedsMoreInput | BrotliResult::NeedsMoreOutput => {}
        }
        Ok(out.into())
    }

    fn done(&mut self) -> bool {
        self.done
    }
}

/// Zstd works in blocks. Each is handed over only once all of it is here, as the
/// decoder cannot pick up in the middle of one.
///
/// Until a frame ends the decoder holds back its window (up to 100 MB), which
/// later blocks may refer to. So a zstd body shows up later than others do.
#[derive(Default)]
struct Zstd {
    frame: Option<ZstdFrame>,
    done: bool,
}

struct ZstdFrame {
    inner: ruzstd::decoding::FrameDecoder,
    checksum: usize,
}

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

impl Zstd {
    fn header_len(start: &[u8]) -> usize {
        let descriptor = start[4];
        let single_segment = descriptor & 0x20 != 0;
        let window = usize::from(!single_segment);
        let dictionary = [0, 1, 2, 4][usize::from(descriptor & 3)];
        let size = match descriptor >> 6 {
            0 => usize::from(single_segment),
            n => 1 << n,
        };
        5 + window + dictionary + size
    }
}

impl Codec for Zstd {
    fn step(&mut self, input: &mut BytesMut) -> Result<Bytes, Broken> {
        let frame = match &mut self.frame {
            Some(frame) => frame,
            None => {
                if input.len() >= 4 && input[..4] != ZSTD_MAGIC {
                    return Err(Broken);
                }
                if input.len() < 5 || input.len() < Self::header_len(input) {
                    return Ok(Bytes::new());
                }
                self.done = false;
                let checksum = if input[4] & 4 != 0 { 4 } else { 0 };
                let mut inner = ruzstd::decoding::FrameDecoder::new();
                inner.init(input.reader()).map_err(|_| Broken)?;
                self.frame.insert(ZstdFrame { inner, checksum })
            }
        };
        if input.len() < 3 {
            return Ok(Bytes::new());
        }
        let header = u32::from_le_bytes([input[0], input[1], input[2], 0]);
        let (last, run_length) = (header & 1 != 0, header >> 1 & 3 == 1);
        let content = if run_length { 1 } else { (header >> 3) as usize };
        if input.len() < 3 + content + if last { frame.checksum } else { 0 } {
            return Ok(Bytes::new());
        }
        let one = ruzstd::decoding::BlockDecodingStrategy::UptoBlocks(1);
        let ended = frame.inner.decode_blocks(input.reader(), one).map_err(|_| Broken)?;
        let out = frame.inner.collect().unwrap_or_default();
        if ended {
            self.frame = None;
            self.done = true;
        }
        Ok(out.into())
    }

    fn done(&mut self) -> bool {
        self.done
    }
}

struct Layer {
    codec: Box<dyn Codec>,
    input: BytesMut,
}

/// What went wrong while unpacking a body.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Trouble {
    /// None of it could be unpacked, so the bytes are as they were sent.
    Packed,
    /// It was unpacked up to a point, and the rest is missing.
    Cut,
}

/// A body on its way to the page, unpacked if it was compressed.
#[derive(Default)]
pub(super) struct Unpacker {
    /// Outermost first. Empty for a body that is passed on as it is.
    layers: Vec<Layer>,
    plain: BytesMut,
    /// What arrived before anything came out, to fall back on.
    kept: Vec<Bytes>,
    fed: bool,
    got_any: bool,
    trouble: Option<Trouble>,
}

impl Unpacker {
    pub fn new(content_encoding: &str) -> Self {
        let mut this = Self::default();
        for name in content_encoding.split(',').rev().map(|n| n.trim().to_ascii_lowercase()) {
            let codec: Box<dyn Codec> = match name.as_str() {
                "" | "identity" => continue,
                "gzip" | "x-gzip" => {
                    Box::new(Gzip(flate2::write::MultiGzDecoder::new(Vec::new())))
                }
                "deflate" => Box::new(Deflate::default()),
                "br" => Box::new(Brotli::new()),
                "zstd" => Box::new(Zstd::default()),
                _ => return Self::left_packed(),
            };
            if this.layers.len() == MAX_LAYERS {
                return Self::left_packed();
            }
            this.layers.push(Layer { codec, input: BytesMut::new() });
        }
        this
    }

    fn left_packed() -> Self {
        Self { trouble: Some(Trouble::Packed), ..Self::default() }
    }

    pub fn push(&mut self, bytes: Bytes) {
        if bytes.is_empty() || self.trouble == Some(Trouble::Cut) {
            return;
        }
        self.fed = true;
        match self.layers.first_mut() {
            Some(outer) => {
                outer.input.extend_from_slice(&bytes);
                if !self.got_any {
                    self.kept.push(bytes);
                }
            }
            None => self.plain.extend_from_slice(&bytes),
        }
    }

    /// The next piece that is ready, `None` until more is pushed. An empty one
    /// means there is more to do and nothing to show for it yet.
    pub fn next(&mut self) -> Option<Bytes> {
        while !self.layers.is_empty() {
            match self.step() {
                Ok(Some(piece)) => return Some(piece),
                Ok(None) => return None,
                Err(Broken) => self.give_up(),
            }
        }
        let take = self.plain.len().min(PIECE);
        (take > 0).then(|| self.plain.split_to(take).freeze())
    }

    /// The body is over. Anything still held back comes out of `next`.
    pub fn finish(&mut self) {
        if self.fed && !self.layers.iter_mut().all(|l| l.codec.done() && l.input.is_empty()) {
            self.give_up();
        }
    }

    pub fn trouble(&self) -> Option<Trouble> {
        self.trouble.filter(|_| self.fed)
    }

    fn step(&mut self) -> Result<Option<Bytes>, Broken> {
        // The innermost first, so what is already unpacked leaves before more is.
        let innermost = self.layers.len() - 1;
        let mut at = innermost;
        for _ in 0..STEPS_AT_ONCE {
            let layer = &mut self.layers[at];
            let before = layer.input.len();
            let out = layer.codec.step(&mut layer.input)?;
            let stuck = layer.input.len() == before;
            if out.is_empty() {
                match (stuck, at) {
                    (false, _) => {}
                    (true, 0) => return Ok(None),
                    (true, _) => at -= 1,
                }
            } else if at == innermost {
                self.got_any = true;
                self.kept.clear();
                return Ok(Some(out));
            } else {
                at += 1;
                self.layers[at].input.extend_from_slice(&out);
            }
        }
        Ok(Some(Bytes::new()))
    }

    fn give_up(&mut self) {
        self.layers.clear();
        if self.got_any {
            self.trouble = Some(Trouble::Cut);
        } else {
            self.trouble = Some(Trouble::Packed);
            for bytes in self.kept.drain(..) {
                self.plain.extend_from_slice(&bytes);
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use flate2::Compression;

    pub fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn raw_deflate(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn brotli(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = ::brotli::CompressorWriter::new(&mut out, 4096, 5, 20);
        enc.write_all(data).unwrap();
        drop(enc);
        out
    }

    /// A frame of stored and run-length blocks; there is no zstd encoder here.
    fn zstd(data: &[u8], zeros: u32) -> Vec<u8> {
        let mut out = ZSTD_MAGIC.to_vec();
        out.extend([0, 0x50]); // no checksum, a 1 MB window
        out.extend(&((data.len() as u32) << 3).to_le_bytes()[..3]);
        out.extend(data);
        out.extend(&(zeros << 3 | 1 << 1 | 1).to_le_bytes()[..3]);
        out.push(0);
        out
    }

    fn run(encoding: &str, wire: &[u8], split: usize) -> (Vec<u8>, Option<Trouble>) {
        let mut u = Unpacker::new(encoding);
        let mut got = Vec::new();
        for part in wire.chunks(split) {
            u.push(Bytes::copy_from_slice(part));
            while let Some(piece) = u.next() {
                got.extend_from_slice(&piece);
            }
        }
        u.finish();
        while let Some(piece) = u.next() {
            got.extend_from_slice(&piece);
        }
        (got, u.trouble())
    }

    fn sample() -> Vec<u8> {
        (0..40_000u32).flat_map(|i| (i % 977).to_string().into_bytes()).collect()
    }

    #[test]
    fn every_encoding_unpacks_however_it_is_split() {
        let data = sample();
        let twice = brotli(&gzip(&data));
        for (encoding, wire) in [
            ("", data.clone()),
            ("identity", data.clone()),
            ("gzip", gzip(&data)),
            ("X-GZIP", gzip(&data)),
            ("deflate", zlib(&data)),
            ("deflate", raw_deflate(&data)),
            ("br", brotli(&data)),
            ("gzip, br", twice),
        ] {
            for split in [1, 7, 4096, wire.len()] {
                let (got, trouble) = run(encoding, &wire, split);
                assert!(got == data, "{encoding} split at {split}: {} bytes", got.len());
                assert_eq!(trouble, None, "{encoding} split at {split}");
            }
        }
    }

    #[test]
    fn zstd_unpacks_however_it_is_split() {
        let data = &sample()[..50_000];
        let wire = zstd(data, 100_000);
        let want = [data, &[0u8; 100_000]].concat();
        for split in [1, 7, 4096, wire.len()] {
            let (got, trouble) = run("zstd", &wire, split);
            assert!(got == want, "split at {split}: {} bytes", got.len());
            assert_eq!(trouble, None);
        }
    }

    #[test]
    fn two_gzip_members_are_one_body() {
        let wire = [gzip(b"first "), gzip(b"second")].concat();
        for split in [1, 5, wire.len()] {
            assert_eq!(run("gzip", &wire, split), (b"first second".to_vec(), None), "{split}");
        }
    }

    #[test]
    fn a_piece_is_available_before_the_body_is_complete() {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"data: one\n\n").unwrap();
        enc.flush().unwrap();
        let mut u = Unpacker::new("gzip");
        u.push(Bytes::from(enc.get_ref().clone()));
        assert_eq!(u.next().unwrap(), "data: one\n\n");
    }

    #[test]
    fn a_body_that_is_not_what_it_says_comes_through_as_sent() {
        for encoding in ["gzip", "deflate", "br", "zstd", "compress"] {
            let (got, trouble) = run(encoding, b"\xffplain text after all", 3);
            assert_eq!(got, b"\xffplain text after all", "{encoding}");
            assert_eq!(trouble, Some(Trouble::Packed), "{encoding}");
        }
    }

    #[test]
    fn a_body_cut_short_keeps_what_came_through() {
        let data = sample();
        for (encoding, wire) in [("gzip", gzip(&data)), ("br", brotli(&data))] {
            let (got, trouble) = run(encoding, &wire[..wire.len() / 2], 512);
            assert!(!got.is_empty() && data.starts_with(&got), "{encoding}");
            assert_eq!(trouble, Some(Trouble::Cut), "{encoding}");
        }
    }

    #[test]
    fn a_body_packed_too_many_times_comes_through_as_sent() {
        let pack = |times| (0..times).fold(b"hello".to_vec(), |data, _| gzip(&data));
        assert_eq!(run("gzip, gzip, gzip, gzip", &pack(4), 9), (b"hello".to_vec(), None));
        let five = pack(5);
        let (got, trouble) = run("gzip, gzip, gzip, gzip, gzip", &five, 9);
        assert!(got == five && trouble == Some(Trouble::Packed));
    }

    #[test]
    fn unpacking_that_gives_nothing_still_stops_to_let_others_work() {
        // Millions of empty blocks: a lot to read, and no output.
        let empty = [0, 0, 0, 0xff, 0xff].repeat(4 * 1024 * 1024);
        let mut u = Unpacker::new("deflate, gzip");
        u.push(gzip(&empty).into());
        let mut turns = 0;
        while let Some(piece) = u.next() {
            assert!(piece.is_empty());
            turns += 1;
        }
        assert!(turns > 5, "{turns}");
    }

    #[test]
    fn an_empty_body_is_no_trouble() {
        assert_eq!(run("gzip", b"", 1), (Vec::new(), None));
        assert_eq!(run("compress", b"", 1), (Vec::new(), None));
    }

    #[test]
    fn a_small_body_that_unpacks_huge_comes_in_bounded_pieces() {
        let huge = vec![0u8; 64 * 1024 * 1024];
        for (encoding, wire) in [("gzip", gzip(&huge)), ("br", brotli(&huge))] {
            let mut u = Unpacker::new(encoding);
            u.push(Bytes::from(wire));
            let mut total = 0;
            while let Some(piece) = u.next() {
                assert!(piece.len() <= 2 * PIECE, "{encoding}: {}", piece.len());
                total += piece.len();
            }
            assert_eq!(total, huge.len(), "{encoding}");
        }
    }
}
