//! Browse local folders, to choose an image file or a recovery destination. Nothing is written here.
use super::{app::Cursor, link, text};
use std::{
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Kind {
    Up,
    Folder,
    File,
    Other,
}

pub(super) struct LocalFile {
    pub name: OsString,
    pub label: String,
    pub kind: Kind,
    pub size: u64,
}

pub(super) struct Folder {
    pub path: PathBuf,
    pub entries: Vec<LocalFile>,
    pub cursor: Cursor,
    pub error: Option<String>,
    pub free: Option<u64>,
}

/// A damaged or enormous directory must not hold the screen forever.
const MOST: usize = 200_000;

impl Folder {
    pub(super) fn open(path: &Path) -> Self {
        let path = std::path::absolute(path).unwrap_or_else(|_| path.into());
        let mut folder = Self {
            free: link::available_bytes(&path).ok(),
            path,
            entries: Vec::new(),
            cursor: Cursor::default(),
            error: None,
        };
        folder.load();
        folder
    }

    pub(super) fn label(&self) -> String {
        text::show(self.path.as_os_str().as_encoded_bytes())
    }

    fn load(&mut self) {
        if self.path.parent().is_some() {
            self.entries.push(LocalFile {
                name: "..".into(),
                label: "..".into(),
                kind: Kind::Up,
                size: 0,
            });
        }
        if let Err(e) = self.fill() {
            self.error = Some(text::show(e.to_string().as_bytes()));
        }
        self.entries
            .sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
    }

    fn fill(&mut self) -> io::Result<()> {
        for entry in fs::read_dir(&self.path)?.take(MOST) {
            let entry = entry?;
            // Follow links, so a linked folder can be entered. A broken one stays listed.
            let meta = fs::metadata(entry.path()).ok();
            let kind = match &meta {
                Some(m) if m.is_dir() => Kind::Folder,
                Some(m) if m.is_file() => Kind::File,
                _ => Kind::Other,
            };
            let name = entry.file_name();
            self.entries.push(LocalFile {
                label: text::show(name.as_encoded_bytes()),
                name,
                kind,
                size: meta.filter(|m| m.is_file()).map_or(0, |m| m.len()),
            });
        }
        Ok(())
    }

    /// Path of an entry.
    pub(super) fn chosen(&self, entry: usize) -> Option<PathBuf> {
        let entry = self.entries.get(entry)?;
        match entry.kind {
            Kind::Up => self.path.parent().map(Path::to_owned),
            _ => Some(self.path.join(&entry.name)),
        }
    }

    /// Enter a folder. `lead` counts rows the panel shows above the entries.
    pub(super) fn enter(&mut self, entry: usize, lead: usize) {
        match self.entries.get(entry).map(|e| e.kind) {
            Some(Kind::Up) => self.up(lead),
            Some(Kind::Folder) => {
                if let Some(path) = self.chosen(entry) {
                    *self = Self::open(&path);
                    self.cursor.at = lead;
                }
            }
            _ => {}
        }
    }

    /// Go to the parent and leave the cursor on the folder just left.
    pub(super) fn up(&mut self, lead: usize) {
        if let Some(parent) = self.path.parent().map(Path::to_owned) {
            let left = self.path.file_name().map(OsString::from);
            *self = Self::open(&parent);
            if let Some(name) = left {
                self.select(&name);
            }
            self.cursor.at += lead;
        }
    }

    pub(super) fn select(&mut self, name: &std::ffi::OsStr) {
        self.cursor.at = self
            .entries
            .iter()
            .position(|e| e.name == name)
            .unwrap_or(0);
    }

    /// A name for a new folder that does not exist yet.
    pub(super) fn unused(&self, stem: &str) -> PathBuf {
        (1u32..)
            .map(|n| {
                self.path.join(if n == 1 {
                    stem.to_owned()
                } else {
                    format!("{stem}-{n}")
                })
            })
            .find(|p| fs::symlink_metadata(p).is_err())
            .unwrap_or_else(|| self.path.join(stem))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_come_first_and_up_returns_to_the_same_place() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["b", "a"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        fs::write(dir.path().join("0.img"), b"xyz").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("absent", dir.path().join("broken")).unwrap();
        let mut f = Folder::open(dir.path());
        let kinds: Vec<_> = f
            .entries
            .iter()
            .map(|e| (e.label.as_str(), e.kind, e.size))
            .collect();
        assert_eq!(
            kinds,
            [
                ("..", Kind::Up, 0),
                ("a", Kind::Folder, 0),
                ("b", Kind::Folder, 0),
                ("0.img", Kind::File, 3),
                #[cfg(unix)]
                ("broken", Kind::Other, 0),
            ]
        );
        f.enter(2, 1);
        assert!(f.path.ends_with("b") && f.cursor.at == 1);
        f.enter(0, 1);
        assert_eq!(f.entries[f.cursor.at - 1].label, "b");
        assert_eq!(f.unused("a"), dir.path().join("a-2"));
        assert_eq!(f.unused("new"), dir.path().join("new"));
    }
}
