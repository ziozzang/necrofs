pub(crate) mod attributes;
mod content;
mod dirent;
pub(crate) use dirent::escaped;
pub(crate) mod history;
pub(crate) mod jbd2;
pub(crate) mod layout;
pub(crate) mod live;
mod mapping;
pub(crate) mod recovery;
pub(crate) mod superblock;
mod volume;

mod carve;
mod formats;

mod auxiliary;
mod directory_names;
mod naming;

/// Select which metadata the recovery reader sees on a dirty filesystem.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MetadataView {
    BeforeReplay,
    AfterReplay,
}

impl MetadataView {
    fn install(
        self,
        vol: &mut volume::Volume<'_>,
        journal: &jbd2::Journal,
    ) -> crate::error::Result<usize> {
        if self == Self::AfterReplay && vol.fs.needs_recovery {
            let blocks = journal.overlay(true)?;
            let count = blocks.len();
            vol.install(blocks);
            return Ok(count);
        }
        Ok(0)
    }
}
