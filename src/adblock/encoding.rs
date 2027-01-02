//! Compressed bodies: what a site may send, and unpacking what Adblock has to read.

use std::borrow::Cow;
use std::io::{BufReader, Read};

use hyper::header::{HeaderMap, HeaderValue, ACCEPT_ENCODING, CONTENT_ENCODING};

/// A site rarely compresses a body twice, and never more often. Each round can take
/// as much work as a whole page, so more would let a site keep us busy.
const MAX_ROUNDS: usize = 2;

#[derive(Clone, Copy)]
enum Coding {
    Gzip,
    Deflate,
    Brotli,
}

impl Coding {
    fn named(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "deflate" => Some(Self::Deflate),
            "br" => Some(Self::Brotli),
            _ => None,
        }
    }
}

/// Narrow what the client accepts to what can be unpacked here. Only ever narrowed:
/// a body that is not changed goes on to the client as it came.
pub(super) fn narrow_accepted(headers: &mut HeaderMap) {
    let kept = headers
        .get_all(ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|offer| Coding::named(offer.split(';').next().unwrap_or("")).is_some())
        .collect::<Vec<_>>()
        .join(", ");
    let accepted = HeaderValue::from_str(&kept)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or(HeaderValue::from_static("identity"));
    headers.insert(ACCEPT_ENCODING, accepted);
}

/// How a body was packed, first step first. `None` when it can't be unpacked here.
fn codings(headers: &HeaderMap) -> Option<Vec<Coding>> {
    let mut found = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING) {
        for name in value.to_str().ok()?.split(',').map(str::trim) {
            if !name.is_empty() && !name.eq_ignore_ascii_case("identity") {
                found.push(Coding::named(name)?);
            }
        }
    }
    (found.len() <= MAX_ROUNDS).then_some(found)
}

pub(super) fn is_readable(headers: &HeaderMap) -> bool {
    codings(headers).is_some()
}

/// The body unpacked. An error when it is damaged from the start, or longer than
/// `limit`.
pub(super) fn unpacked<'a>(
    headers: &HeaderMap,
    body: &'a [u8],
    limit: usize,
) -> Result<Cow<'a, [u8]>, String> {
    let codings = codings(headers).ok_or("compressed in a way that can't be read")?;
    codings
        .into_iter()
        .rev()
        .try_fold(Cow::Borrowed(body), |body, coding| unpack(coding, &body, limit).map(Cow::Owned))
}

fn unpack(coding: Coding, body: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let body = BufReader::new(body);
    let mut plain: Box<dyn Read + '_> = match coding {
        Coding::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(body)),
        // The name means zlib, but some servers send the bare data.
        Coding::Deflate if is_zlib(body.get_ref()) => {
            Box::new(flate2::bufread::ZlibDecoder::new(body))
        }
        Coding::Deflate => Box::new(flate2::bufread::DeflateDecoder::new(body)),
        Coding::Brotli => Box::new(brotli::Decompressor::new(body, 4096)),
    };
    let mut out = Vec::new();
    match plain.by_ref().take(limit as u64 + 1).read_to_end(&mut out) {
        _ if out.len() > limit => Err(format!("longer than {limit} bytes unpacked")),
        // A browser shows what it could unpack when the end is missing or has junk
        // after it, so that much has to be filtered too.
        Err(e) if out.is_empty() => Err(format!("unpacking: {e}")),
        _ => Ok(out),
    }
}

fn is_zlib(body: &[u8]) -> bool {
    matches!(body, [a, b, ..] if a & 0x0f == 8 && u16::from_be_bytes([*a, *b]) % 31 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
    use flate2::Compression;
    use std::io::Write;

    fn packed(encoding: &'static str) -> HeaderMap {
        HeaderMap::from_iter([(CONTENT_ENCODING, HeaderValue::from_static(encoding))])
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn brotli(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        brotli::CompressorWriter::new(&mut out, 4096, 5, 22).write_all(data).unwrap();
        out
    }

    #[test]
    fn only_what_the_client_takes_and_we_can_read_is_asked_for() {
        for (sent, want) in [
            (Some("gzip, deflate, br, zstd"), "gzip, deflate, br"),
            (Some("gzip;q=0.5, br;q=1.0, *;q=0"), "gzip;q=0.5, br;q=1.0"),
            (Some("zstd, dcb"), "identity"),
            (Some("identity;q=1, *;q=0"), "identity"),
            (None, "identity"),
        ] {
            let mut headers = HeaderMap::new();
            if let Some(sent) = sent {
                headers.insert(ACCEPT_ENCODING, HeaderValue::from_static(sent));
            }
            narrow_accepted(&mut headers);
            assert_eq!(headers[ACCEPT_ENCODING], want, "client sent {sent:?}");
        }
    }

    #[test]
    fn unpacks_every_coding() {
        let data = b"<html>hello</html>".repeat(500);
        let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
        zlib.write_all(&data).unwrap();
        let mut bare = DeflateEncoder::new(Vec::new(), Compression::default());
        bare.write_all(&data).unwrap();
        let members = [gzip(&data[..100]), gzip(&data[100..])].concat();
        for (encoding, body) in [
            ("identity", data.clone()),
            ("gzip", gzip(&data)),
            ("X-GZIP", members),
            ("deflate", zlib.finish().unwrap()),
            ("deflate", bare.finish().unwrap()),
            ("br", brotli(&data)),
            ("gzip, br", brotli(&gzip(&data))),
        ] {
            let headers = packed(encoding);
            assert!(is_readable(&headers), "{encoding}");
            assert!(unpacked(&headers, &body, data.len()).unwrap() == data, "{encoding}");
        }
        assert!(!is_readable(&packed("zstd")));
        assert!(!is_readable(&packed("gzip, gzip, gzip")));
    }

    #[test]
    fn a_body_that_grows_past_the_limit_is_refused() {
        let data = vec![b'a'; 10_000];
        for (encoding, body) in [("gzip", gzip(&data)), ("br", brotli(&data))] {
            assert!(unpacked(&packed(encoding), &body, 9_999).is_err(), "{encoding}");
        }
    }

    #[test]
    fn a_damaged_end_keeps_what_came_before_it() {
        let data: Vec<u8> = (0..20_000u32).flat_map(|n| n.to_string().into_bytes()).collect();
        let whole = gzip(&data);
        let junk_after = [whole.as_slice(), b"junk"].concat();
        assert!(unpacked(&packed("gzip"), &junk_after, data.len()).unwrap() == data);

        for (encoding, body) in [("gzip", whole), ("br", brotli(&data))] {
            let cut = unpacked(&packed(encoding), &body[..body.len() / 2], data.len()).unwrap().into_owned();
            assert!(!cut.is_empty() && data.starts_with(&cut), "{encoding}");
            assert!(unpacked(&packed(encoding), b"not compressed", 100).is_err(), "{encoding}");
        }
    }
}
