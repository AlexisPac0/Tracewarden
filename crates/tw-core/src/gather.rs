//! Puts together what `tw-sensor` sends in several events: the files of a folder, as they are. It has all the rights and reads nothing of them; here nothing has any.
//!
//! First comes an event that says who wrote them and which one it is about, then the list of those of which only the start was read, then each of the others with its
//! content in parts, and the end.

use tw_os::skills::{self, Piece};
use tw_schema::{Body, Event, FilePath, Process, Target};

/// Most files.
const MAX_FILES: usize = 4000;

/// What was put together.
#[derive(Debug)]
pub(crate) struct Gathered {
    /// The first event: who, and why.
    pub(crate) about: Event,
    pub(crate) actor: Process,
    /// The file that it is about.
    pub(crate) path: FilePath,
    list: Vec<u8>,
    pieces: Vec<Piece>,
    bytes: usize,
}

impl Gathered {
    /// All the files, those of the list among them.
    pub(crate) fn pieces(&mut self) -> Vec<Piece> {
        let mut pieces = std::mem::take(&mut self.pieces);
        pieces.extend(skills::from_list(&String::from_utf8_lossy(&self.list)));
        pieces
    }

    /// The folder of the file that it is about.
    pub(crate) fn folder(&self) -> Option<FilePath> {
        let (folder, _) = self.path.as_str().rsplit_once(['/', '\\'])?;
        FilePath::new(folder).ok()
    }

    /// Where the file `name` of this folder is, as its system writes it.
    pub(crate) fn place(&self, name: &str) -> Option<FilePath> {
        let (folder, _) = self.path.as_str().rsplit_once(['/', '\\'])?;
        let separator = if folder.contains('\\') { "\\" } else { "/" };
        let name = name.replace('/', separator);
        FilePath::new(format!("{folder}{separator}{name}")).ok()
    }
}

/// The parts that came so far.
#[derive(Debug)]
pub(crate) struct Gatherer {
    most_bytes: usize,
    coming: Option<Gathered>,
}

impl Gatherer {
    /// One that holds at most `most_bytes`.
    pub(crate) fn new(most_bytes: usize) -> Self {
        Self {
            most_bytes,
            coming: None,
        }
    }

    /// Adds a part; gives the whole once its end came.
    pub(crate) fn add(&mut self, event: &Event) -> Option<Gathered> {
        let record = match &event.body {
            Body::Act {
                actor,
                target: Target::File(file),
            } => {
                self.coming = Some(Gathered {
                    about: event.clone(),
                    actor: actor.clone(),
                    path: file.path.clone(),
                    list: Vec::new(),
                    pieces: Vec::new(),
                    bytes: 0,
                });
                return None;
            }
            Body::Log(log) => log.record().as_bytes(),
            _ => return None,
        };
        let action = event.action.as_str();
        if action == "end" {
            return self.coming.take();
        }
        let coming = self.coming.as_mut()?;
        coming.bytes += record.len();
        let has_room = coming.bytes <= self.most_bytes && coming.pieces.len() < MAX_FILES;
        let into = match action {
            "list" => Some(&mut coming.list),
            "file" => {
                coming.pieces.push(Piece {
                    name: String::from_utf8_lossy(record).into_owned(),
                    start: Vec::new(),
                });
                return None;
            }
            _ => coming.pieces.last_mut().map(|piece| &mut piece.start),
        };
        match into.filter(|_| has_room) {
            Some(into) => into.extend_from_slice(record),
            // A part was lost, or someone else sends them: the rest says nothing.
            None => self.coming = None,
        }
        None
    }
}
