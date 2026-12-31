//! The file of what is stopped for real, which only an administrator writes (ADR 0066).

use tw_schema::stopping::Stopping;

use crate::kept::Kept;

impl Kept for Stopping {
    const MAX_BYTES: usize = Self::MAX_BYTES;

    fn from_json(bytes: &[u8]) -> Result<Self, String> {
        Self::from_json(bytes)
    }

    fn to_json(&self) -> String {
        self.to_json()
    }
}
