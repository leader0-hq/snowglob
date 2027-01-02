//! Pages that a machine takes from the disk, counted on whose machine it is.
use crate::vm::PageSource;
use snowglob_flake::{Frame, PAGE_SIZE};
use std::collections::HashMap;
use std::sync::Mutex;

/// Pages read from the disk before anybody could know whose they are. What a machine takes of them is counted on `number`.
pub struct Whose<'a> {
    pub from: &'a mut dyn PageSource,
    pub number: u16,
}
impl PageSource for Whose<'_> {
    fn page(&mut self, id: u64) -> Option<snowglob_flake::Frame> {
        let f = self.from.page(id)?;
        #[cfg(feature = "native")]
        f.assign(self.number);
        Some(f)
    }
}

/// Pages read at one start, by whom they count on and by their contents: one frame for each distinct page of a key, however many of its
/// sessions and copy points name it. A restart read every file into frames of its own, so copies of one machine shared no pages any more
/// and the server's memory grew with their number (issue #176). Two pages are shared only when their bytes are equal, so a hash that
/// meets another page's never gives one machine another's data (`snowglob_fs::hash` asks the same of its callers). What is shared is
/// shared as copies share while running: the usual copy-on-write when one of them writes.
///
/// Never between keys: a frame counts on one, and would go on doing so after that key had deleted all it had.
#[derive(Default)]
pub struct Seen {
    pages: Mutex<HashMap<(u16, u64), Frame>>,
    /// Runs once the pages of a file were compared, before anybody uses them: for what a test does to the disk in between.
    #[cfg(test)]
    pub compared: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Seen {
    /// The frame to use for a page of the key `number` read now: `f` itself, or the one that first named these contents. That one may stay
    /// in the file it was read from; it is noted that the file of `f` has it too, for when the other is deleted.
    pub fn share(&self, f: Frame, number: u16) -> Frame {
        // A page of an image that stays on the disk is nobody's, and its file is no session's that could be left to another.
        #[cfg(feature = "native")]
        if f.is_cold().is_some_and(|(from, _)| from.of() != Some(number)) {
            return f;
        }
        let mut mine = [0; PAGE_SIZE];
        if !f.peek(&mut mine) {
            // It cannot be read: as it is. Whoever needs the page hears of it, as without sharing.
            return f;
        }
        let first = {
            let mut pages = crate::util::lock(&self.pages);
            let first = pages.entry((number, snowglob_fs::hash(&mine))).or_insert_with(|| f.clone());
            // Its file turned out not to be wanted, and nobody else had the page: it goes, and isn't kept for this one.
            #[cfg(feature = "native")]
            if first.is_cold().is_some_and(|(from, _)| from.left()) {
                *first = f.clone();
            }
            first.clone()
        };
        let mut other = [0; PAGE_SIZE];
        if first.index() == f.index() || !first.peek(&mut other) || other != mine {
            return f;
        }
        #[cfg(feature = "native")]
        snowglob_flake::cold::also(&first, &f);
        first
    }
}

/// The pages of one file of the key `number` read at a start, each replaced by the frame that first named its contents, so that copies
/// whose files name the same page share it. Done before the machine is decoded and before its pager is made of the pages, so that both
/// hold the same frames, as they do of a machine that never stopped.
pub fn share_pages(pages: &mut crate::image::Pages, seen: &Seen, number: u16) {
    // In the order they have in the file, in which `cold::also` notes them in the least room.
    let mut all: Vec<&mut Frame> = pages.0.values_mut().collect();
    all.sort_unstable_by_key(|f| f.index());
    for f in all {
        *f = seen.share(f.clone(), number);
    }
    #[cfg(test)]
    seen.compared.iter().for_each(|f| f());
}

/// The pages of a template read at a start, shared as `share_pages` does: whose they are is known only once it is being decoded.
pub struct Shared<'a> {
    pub from: &'a mut dyn PageSource,
    pub seen: &'a Seen,
    pub number: u16,
}
impl PageSource for Shared<'_> {
    fn page(&mut self, id: u64) -> Option<Frame> {
        Some(self.seen.share(self.from.page(id)?, self.number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pages with the same contents come back as one frame, and pages with other contents never as another's.
    #[test]
    fn pages_are_shared_by_their_contents() {
        let seen = Seen::default();
        let a = Frame::from_slice(&[1; 64]);
        let b = Frame::from_slice(&[1; 64]);
        let c = Frame::from_slice(&[2; 64]);
        let (sa, sb, sc) = (seen.share(a.clone(), 1), seen.share(b.clone(), 1), seen.share(c.clone(), 1));
        assert_eq!(sa.index(), a.index(), "the first page keeps its frame");
        assert_eq!(sb.index(), sa.index(), "the same contents are one frame");
        assert_ne!(sc.index(), sa.index(), "other contents are another frame");
        assert_eq!(unsafe { sc.bytes() }[0], 2);
        let other = Frame::from_slice(&[1; 64]);
        assert_eq!(seen.share(other.clone(), 2).index(), other.index(), "a page of another key");
    }

    /// What is shared stays each machine's own when one writes: the copy-on-write of a frame, which the engine
    /// asks for every guest write (`PageMap::own_ptr`). That a guest write goes through it, and what happens when
    /// it is skipped, is proven where guests run (`copies_read_back_share_pages_and_keep_their_writes`).
    #[test]
    fn a_write_to_a_shared_page_changes_no_other() {
        let seen = Seen::default();
        let one = seen.share(Frame::from_slice(&[7; 64]), 1);
        let other = seen.share(Frame::from_slice(&[7; 64]), 1);
        assert_eq!(one.index(), other.index(), "the control: the pages are one frame");
        let mut mine = other.clone();
        unsafe { mine.make_mut()[0] = 9 };
        assert_eq!(unsafe { one.bytes() }[0], 7, "a write to a shared page changed the other");
        assert_eq!(unsafe { mine.bytes() }[0], 9);
        assert_ne!(mine.index(), one.index(), "the write did not copy the page");
    }
}
