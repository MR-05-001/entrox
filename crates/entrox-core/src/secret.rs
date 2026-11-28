use std::fmt;

use zeroize::{Zeroize, Zeroizing};

/// Owned secret bytes in a fixed-length heap allocation that is zeroized on drop.
///
/// This does not erase copies made by callers or backends, lock pages, or
/// prevent memory dumps. Avoid copying a secret into ordinary buffers.
pub struct SecretBytes(Zeroizing<Box<[u8]>>);

impl SecretBytes {
    /// Allocate a zero-filled buffer before reading a secret. The caller must
    /// bound `len` before passing in a size derived from external input.
    pub fn with_len(len: usize) -> Self {
        Self(Zeroizing::new(vec![0; len].into_boxed_slice()))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub fn clear(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::SecretBytes;

    #[test]
    fn debug_redacts_the_bytes_and_length() {
        for len in [0, 13, 32] {
            let mut secret = SecretBytes::with_len(len);
            secret.expose_mut().fill(b'a');
            assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");
        }
    }

    #[test]
    fn clears_in_place_without_changing_length() {
        let mut secret = SecretBytes::with_len(4);
        assert_eq!(secret.expose(), &[0; 4]);
        secret.expose_mut().copy_from_slice(b"test");
        assert_eq!(secret.expose(), b"test");
        secret.clear();
        assert_eq!(secret.expose(), &[0; 4]);
    }
}
