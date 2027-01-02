//! Opens a picture, unless it is so big that holding it would take too much memory.
//! A file of a few kilobytes can hold a picture of gigabytes.

use std::io::Cursor;
use std::sync::{Condvar, Mutex};

use image::metadata::Orientation;
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader};

const MAX_PIXELS: u64 = 8192 * 8192;
const MAX_AT_ONCE: usize = 2;

static OPEN: Mutex<usize> = Mutex::new(0);
static CLOSED_ONE: Condvar = Condvar::new();

/// The right to have a picture open, until this is dropped.
pub(super) struct Turn;

/// Take this before opening a picture, and keep it for as long as the picture is
/// kept. Waits while two others are open.
pub(super) fn wait_turn() -> Turn {
    let open = OPEN.lock().expect("open pictures lock");
    *CLOSED_ONE.wait_while(open, |open| *open >= MAX_AT_ONCE).expect("open pictures lock") += 1;
    Turn
}

impl Drop for Turn {
    fn drop(&mut self) {
        *OPEN.lock().expect("open pictures lock") -= 1;
        CLOSED_ONE.notify_one();
    }
}

/// The picture the way up a browser shows it. A camera often saves it turned, with
/// a note that says so.
pub(super) fn open(bytes: &[u8]) -> Result<DynamicImage, String> {
    let reader =
        ImageReader::new(Cursor::new(bytes)).with_guessed_format().map_err(|e| e.to_string())?;
    // The AVIF decoder unpacks the picture before it tells the size.
    if reader.format() == Some(ImageFormat::Avif) {
        check(avif_pixels(bytes)?)?;
    }
    let mut decoder = reader.into_decoder().map_err(|e| e.to_string())?;
    let (w, h) = decoder.dimensions();
    check(u64::from(w) * u64::from(h))?;
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(decoder).map_err(|e| e.to_string())?;
    img.apply_orientation(orientation);
    Ok(img)
}

fn check(pixels: u64) -> Result<(), String> {
    match pixels <= MAX_PIXELS {
        true => Ok(()),
        false => Err(format!("too big to open: {pixels} pixels")),
    }
}

/// The most pixels this file can make the decoder unpack. Read from the picture
/// data itself, as the size in the file's own header does not have to be true.
fn avif_pixels(bytes: &[u8]) -> Result<u64, String> {
    let file = mp4parse::read_avif(&mut Cursor::new(bytes), mp4parse::ParseStrictness::Normal)
        .map_err(|e| e.to_string())?;
    let pictures = [file.primary_item_coded_data(), file.alpha_item_coded_data()];
    let mut most = 0;
    for data in pictures.into_iter().flatten() {
        most = most.max(av1_pixels(data).ok_or("unreadable AVIF picture")?);
    }
    Ok(most)
}

/// The biggest size in any sequence header of some AV1 data (AV1 spec, 5.3).
fn av1_pixels(mut data: &[u8]) -> Option<u64> {
    const SEQUENCE_HEADER: u8 = 1;
    let mut most = 0;
    while let Some((&head, rest)) = data.split_first() {
        let (kind, extended, sized) = (head >> 3 & 15, head & 4 != 0, head & 2 != 0);
        data = rest.get(usize::from(extended)..)?;
        let mut len = data.len();
        if sized {
            let end = data.iter().take(8).position(|b| b & 0x80 == 0)?;
            let size = data[..=end].iter().rev().fold(0, |n, b| n << 7 | u64::from(b & 0x7f));
            data = &data[end + 1..];
            len = usize::try_from(size).ok()?;
        }
        let content = data.get(..len)?;
        data = &data[len..];
        if kind == SEQUENCE_HEADER {
            most = most.max(sequence_pixels(Bits { data: content, at: 0 })?);
        }
    }
    Some(most)
}

/// The size in one sequence header (AV1 spec, 5.5), and what comes before it.
fn sequence_pixels(mut bits: Bits) -> Option<u64> {
    bits.take(4)?;
    let still = bits.flag()?;
    if still {
        bits.take(5)?;
    } else {
        let mut delay_bits = None;
        if bits.flag()? {
            bits.take(64)?;
            if bits.flag()? {
                let mut zeros = 0;
                while !bits.flag()? {
                    zeros += 1;
                }
                if zeros < 32 {
                    bits.take(zeros)?;
                }
            }
            if bits.flag()? {
                delay_bits = Some(bits.take(5)? as u32 + 1);
                bits.take(42)?;
            }
        }
        let display_delay = bits.flag()?;
        for _ in 0..=bits.take(5)? {
            bits.take(12)?;
            if bits.take(5)? > 7 {
                bits.take(1)?;
            }
            if let Some(n) = delay_bits {
                if bits.flag()? {
                    bits.take(2 * n + 1)?;
                }
            }
            if display_delay && bits.flag()? {
                bits.take(4)?;
            }
        }
    }
    let (w_bits, h_bits) = (bits.take(4)? as u32 + 1, bits.take(4)? as u32 + 1);
    let (w, h) = (bits.take(w_bits)? + 1, bits.take(h_bits)? + 1);
    // Only a still picture has to have this size. In the long form a frame can give
    // its own, as big as the number of bits allows.
    Some(if still { w * h } else { 1 << (w_bits + h_bits) })
}

struct Bits<'a> {
    data: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn flag(&mut self) -> Option<bool> {
        let byte = self.data.get(self.at / 8)?;
        let bit = byte >> (7 - self.at % 8) & 1;
        self.at += 1;
        Some(bit == 1)
    }

    /// The next `n` bits as a number. Past 64 only the last 64 count.
    fn take(&mut self, n: u32) -> Option<u64> {
        (0..n).try_fold(0, |value, _| Some(value << 1 | u64::from(self.flag()?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write each number in as many bits as it is paired with.
    fn bits(fields: &[(u64, u32)]) -> Vec<u8> {
        let mut out = vec![0u8; fields.iter().map(|f| f.1 as usize).sum::<usize>() / 8 + 1];
        let mut at = 0;
        for &(value, n) in fields {
            for i in (0..n).rev() {
                out[at / 8] |= ((value >> i & 1) as u8) << (7 - at % 8);
                at += 1;
            }
        }
        out
    }

    fn sequence(content: &[u8]) -> Vec<u8> {
        [&[1 << 3 | 2, content.len() as u8], content].concat()
    }

    fn still(w: u64, h: u64) -> Vec<u8> {
        sequence(&bits(&[(0, 3), (1, 1), (1, 1), (0, 5), (15, 4), (15, 4), (w - 1, 16), (h - 1, 16)]))
    }

    #[test]
    fn the_size_comes_from_the_picture_data() {
        assert_eq!(av1_pixels(&still(640, 480)), Some(640 * 480));
        assert_eq!(av1_pixels(&still(65536, 65536)), Some(1 << 32));
        let skipped = [0x12, 0];
        let two = [&skipped[..], &still(60000, 60000), &still(8, 8)].concat();
        assert_eq!(av1_pixels(&two), Some(60000 * 60000), "the biggest counts");
        assert_eq!(av1_pixels(&still(640, 480)[..6]), None, "cut short");
    }

    #[test]
    fn a_long_header_counts_as_big_as_its_frames_may_be() {
        let plain = [(0, 3), (0, 1), (0, 1), (0, 1), (0, 1), (0, 5), (0, 12), (8, 5), (0, 1)];
        let everything = [
            (0, 3), (0, 1), (0, 1),
            // timing, with a number of ticks, and a decoder model with 10-bit delays
            (1, 1), (1, 32), (1, 32), (1, 1), (0b00101, 5), (1, 1), (9, 5), (1, 32), (0, 5), (0, 5),
            // two operating points, the first with all its parts
            (1, 1), (1, 5),
            (0, 12), (9, 5), (1, 1), (1, 1), (0, 10), (0, 10), (0, 1), (1, 1), (3, 4),
            (0, 12), (0, 5), (0, 1), (0, 1),
        ];
        let size = [(9, 4), (8, 4), (639, 10), (479, 9)];
        for start in [&plain[..], &everything[..]] {
            let data = sequence(&bits(&[start, &size[..]].concat()));
            assert_eq!(av1_pixels(&data), Some(1024 * 512));
        }
    }

    #[test]
    fn a_turned_picture_is_put_upright() {
        let mut jpeg = Cursor::new(Vec::new());
        image::GrayImage::new(20, 10).write_to(&mut jpeg, ImageFormat::Jpeg).unwrap();
        // An EXIF block with one entry: orientation 6, a quarter turn to the right.
        let mut turned = b"\xff\xd8\xff\xe1\x00\x22Exif\0\0MM\0\x2a\0\0\0\x08\0\x01".to_vec();
        turned.extend_from_slice(b"\x01\x12\0\x03\0\0\0\x01\0\x06\0\0\0\0\0\0");
        turned.extend_from_slice(&jpeg.get_ref()[2..]);
        let size = |bytes| open(bytes).map(|img| (img.width(), img.height()));
        assert_eq!(size(jpeg.get_ref()), Ok((20, 10)));
        assert_eq!(size(&turned), Ok((10, 20)));
    }

    #[test]
    fn a_third_picture_waits_for_one_of_two_to_close() {
        let (first, _second) = (wait_turn(), wait_turn());
        let (tell, told) = std::sync::mpsc::channel();
        let third = std::thread::spawn(move || {
            let _turn = wait_turn();
            tell.send(()).unwrap();
        });
        let wait = std::time::Duration::from_millis(100);
        assert!(told.recv_timeout(wait).is_err(), "both places are taken");
        drop(first);
        told.recv_timeout(wait * 50).expect("its turn came");
        third.join().unwrap();
    }

    #[test]
    fn a_picture_too_big_is_refused_before_it_is_unpacked() {
        let png = |w: u32, h: u32| {
            let mut out = Cursor::new(Vec::new());
            image::GrayImage::new(w, h).write_to(&mut out, ImageFormat::Png).unwrap();
            out.into_inner()
        };
        assert_eq!(open(&png(20, 10)).unwrap().width(), 20);
        let why = open(&png(8193, 8192)).unwrap_err();
        assert!(why.contains("too big"), "{why}");
    }
}
