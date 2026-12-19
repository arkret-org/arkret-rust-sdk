//! Grant relinquishment and owner authority.

use crate::{Result, WireError};

mod grants;
mod owner_authority;

pub use grants::*;
pub use owner_authority::*;
