//! Forensics tools. All of them stream, so file size is not limited by memory.
#![deny(missing_docs)]

use forge_core::Tool;

mod file_info;
mod flags;
mod hex_view;
mod strings;

pub use file_info::FileInfo;
pub use flags::FlagSearch;
pub use hex_view::HexView;
pub use strings::Strings;

/// Every tool in this module.
pub fn tools() -> &'static [&'static dyn Tool] {
    &[&FileInfo, &HexView, &Strings, &FlagSearch]
}
