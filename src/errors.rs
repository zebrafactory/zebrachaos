use crate::{Hash, Item, Kind};

/// Error encountered when decoding or encoding a tree.
#[derive(Debug, PartialEq)]
pub enum ChaosError {
    /// Length of full buffer does not match expected value.
    BufLen(usize, usize),

    /// Buffer length is outside of range `(BUF_MIN_LEN..=BUF_MAX_LEN)`.
    BufLenBounds(usize),

    /// Bytes needed for header are not available in buffer.
    HeaderLen(usize),

    /// Length of object data does not match expected value (FIXME: REMOVE)
    DataLen(usize, usize),

    /// Length of object data is zero or greater than `DATA_MAX_LEN` (FIXME: REMOVE).
    DataLenBounds(usize),

    /// Trying to extend a MutObject with empty data
    EmptyData,

    /// Not enough room in a mutable object.
    DataCapacity(usize, usize),

    /// Computed content hash does not match hash in framing header.
    Content(Hash, Hash),

    /// Hash in framing header does not match hash in index.
    Hash(Hash, Hash),

    /// Invalid Kind.
    Kind(u8),

    /// Kind is not the kind that was called for.
    ExpectedKind(Kind, Kind),

    /// Length of a directory item name is out of range `1..=256`.
    NameLenBounds(usize),

    /// Directory item name is not valid UTF-8.
    NameUtf8(std::string::FromUtf8Error),
    BadName(String),
    DuplicateName(String, Item),
    ItemKind(u8),
    EmptyTree,

    /// Less data than expected was available when decoding an object.
    DataNotAvailable(usize, usize),
    DataNotConsumed(usize),
    ObjectNotFound(Hash),
    TreeDepth(usize),
}

impl Into<std::io::Error> for ChaosError {
    fn into(self) -> std::io::Error {
        std::io::Error::other(self)
    }
}

impl core::fmt::Display for ChaosError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str(&format!("ChaosError::{self:?}"))
    }
}

impl core::error::Error for ChaosError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chaoserror_display_fmt() {
        let err = ChaosError::EmptyData;
        assert_eq!(format!("{err}"), "ChaosError::EmptyData");
    }
}
