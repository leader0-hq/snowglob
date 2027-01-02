#![no_main]
//! `fs/src/codec.rs`: the file system codec. `Fs::decode_pages` reads the metadata of a stored
//! file system, `Fs::decode` reads a whole image framed in checksummed chunks, and
//! `decode_page_map` reads a page map. The fuzz input is fed to each: no panic, no hang, a foreign
//! layout is refused by its number, and damaged bytes cost one decode. One input takes no more than
//! `input_max` bytes: every count is paid for by input bytes before memory is reserved for it.
use libfuzzer_sys::fuzz_target;
use snowglob_flake::Frame;
use snowglob_fs::{decode_page_map, hash, Fs, PageSource};

#[path = "../alloc.rs"]
mod alloc;
#[path = "../cut.rs"]
mod cut;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one decode may take for an input of `n` bytes: the decoded `Fs` (inodes, directory entries
/// and page maps, each paid for by input bytes), the page source's frames and the image decoder's
/// chunk buffer (at most `CHUNK`). Four times the input and 4 MiB cover them.
fn input_max(n: usize) -> usize {
    n.saturating_mul(4).saturating_add(4 << 20)
}

/// A page source that hands out a zero page for every id, so a decode that names pages gets them.
struct ZeroPages;
impl PageSource for ZeroPages {
    fn page(&mut self, _id: u64) -> Option<Frame> {
        Some(Frame::from_slice(&[0; 4096]))
    }
}

/// A page source that hands out nothing: every page id is unknown and fails the decode.
struct NoPages;
impl PageSource for NoPages {
    fn page(&mut self, _id: u64) -> Option<Frame> {
        None
    }
}

fuzz_target!(|data: &[u8]| {
    let m = alloc::mark();
    // `decode_pages`: the metadata of a stored file system, with and without pages to resolve.
    let _ = Fs::decode_pages(None, data, &mut ZeroPages);
    let _ = Fs::decode_pages(None, data, &mut NoPages);
    // `decode_page_map`: a page map from the same bytes.
    let mut inp = data;
    let _ = decode_page_map(None, &mut inp, &mut ZeroPages);
    // `decode`: a whole image, framed in checksummed chunks.
    let mut r = data;
    let _ = Fs::decode(&mut r);
    // The input as the records of a chunk whose checksum fits: without it nothing behind the checksum is reached.
    let mut image = b"MOTEFS\0\x01".to_vec();
    image.extend_from_slice(&(data.len() as u32).to_le_bytes());
    image.extend_from_slice(&hash(data).to_le_bytes());
    image.extend_from_slice(data);
    let _ = Fs::decode(&mut &image[..]);
    // A truncated image must not hang or panic.
    let _ = Fs::decode(&mut cut::short(data));
    assert!(alloc::grew(m) <= input_max(data.len()), "fs decode of {} bytes took {} bytes", data.len(), alloc::grew(m));
});
