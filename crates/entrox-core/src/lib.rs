#![forbid(unsafe_code)]

pub mod ascii85_codec;
pub mod base32_codec;
pub mod base58_codec;
pub mod base64_codec;
pub mod binary_codec;
pub mod classical;
pub mod compression;
pub mod crypto;
pub mod decimal_codec;
pub mod error;
pub mod formats;
pub mod hashing;
pub mod hex_codec;
pub mod html_codec;
pub mod intel;
pub mod morse_codec;
mod pipeline;
pub mod registry;
pub mod secret;
pub mod spec;
mod stream;
pub mod text_codec;
pub mod traits;
pub mod url_codec;

pub use compression::DEFAULT_MAX_EXPANDED_BYTES;
pub use error::EntroxError;
pub use pipeline::Pipeline;
