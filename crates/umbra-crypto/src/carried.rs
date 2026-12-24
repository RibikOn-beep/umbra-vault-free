//! A part of the index that this edition does not use. It is read and written back exactly as it
//! was, so a vault that has it loses nothing here.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    id: [u8; 16],
    label: String,
    serial: u32,
    made_at: i64,
    folders: Vec<String>,
    with_codes: bool,
    key_file: String,
    ids: Vec<String>,
    number: Option<u64>,
    sealed: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    id: String,
    since: i64,
    flag: bool,
    tag: [u8; 16],
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Carried {
    records: Vec<Record>,
    marks: Vec<Mark>,
}

impl Carried {
    pub fn is_empty(&self) -> bool {
        self.records.is_empty() && self.marks.is_empty()
    }

    /// The folder names it holds: they follow a folder that is renamed.
    pub(crate) fn folders_mut(&mut self) -> impl Iterator<Item = &mut String> {
        self.records.iter_mut().flat_map(|r| r.folders.iter_mut())
    }
}
