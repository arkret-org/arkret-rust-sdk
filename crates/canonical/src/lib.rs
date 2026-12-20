//! Pure Rust Arkret v1 canonical encoding and digest primitives.

mod error;
mod optional_field;
pub use optional_field::OptionalField;
pub mod generated {
    pub mod binding_prefixes;
}

pub mod base64url;
pub mod canonical;
pub mod multibase;
pub mod public_jwk;
pub mod serde_helpers;
pub mod timestamp;
pub use timestamp::Timestamp;
#[cfg(feature = "timezone")]
pub mod timezone;

pub use base64url::{
    base64_standard_decode, base64_standard_encode, base64url_decode, base64url_encode,
};
pub use canonical::*;
pub use error::{CanonicalError, Result};
pub use multibase::{
    MULTICODEC_ED25519_PUB, decode_base58btc, decode_ed25519_multibase,
    decode_ed25519_signature_multibase, decode_multibase_base58btc, decode_multicodec_varint,
    ed25519_pubkey_to_did_key_multibase, encode_base58btc, encode_multibase_base58btc,
    sha256_multihash_base58btc,
};
pub use serde_helpers::*;

/// Define a marker whose single serialized value is fixed by the wire contract.
#[macro_export]
macro_rules! string_marker {
    ($name:ident, $variant:ident, $wire:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        #[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
        pub enum $name {
            #[serde(rename = $wire)]
            $variant,
        }
    };
}
