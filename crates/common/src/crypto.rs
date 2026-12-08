//! Cryptographic utility functions for the Wasm Cloud Platform.
//!
//! These functions are designed for security-sensitive operations where
//! timing side-channels must be avoided.

use subtle::ConstantTimeEq;

/// Constant-time comparison of two byte slices.
///
/// Returns `true` if they are equal, `false` otherwise.
/// Uses `subtle::ConstantTimeEq` so the compiler cannot short-circuit the
/// byte-by-byte comparison on secret material (tokens, API keys, MACs).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_eq_equal() {
        assert!(constant_time_eq(b"hello", b"hello"));
    }

    #[test]
    fn test_constant_time_eq_not_equal() {
        assert!(!constant_time_eq(b"hello", b"world"));
    }

    #[test]
    fn test_constant_time_eq_different_lengths() {
        assert!(!constant_time_eq(b"hello", b"helloworld"));
    }

    #[test]
    fn test_constant_time_eq_empty() {
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn test_constant_time_eq_single_char_equal() {
        assert!(constant_time_eq(b"a", b"a"));
    }

    #[test]
    fn test_constant_time_eq_single_char_not_equal() {
        assert!(!constant_time_eq(b"a", b"b"));
    }

    #[test]
    fn test_constant_time_eq_long_equal() {
        let a = b"a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456";
        let b = b"a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456";
        assert!(constant_time_eq(a, b));
    }

    #[test]
    fn test_constant_time_eq_long_diff_one_byte() {
        let a = b"a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456";
        let mut b = *a;
        b[63] = b'7'; // change last byte
        assert!(!constant_time_eq(a, &b));
    }

    #[test]
    fn test_constant_time_eq_binary_data() {
        let a: &[u8] = &[0x00, 0xff, 0x80, 0x7f];
        let b: &[u8] = &[0x00, 0xff, 0x80, 0x7f];
        assert!(constant_time_eq(a, b));
    }

    #[test]
    fn test_constant_time_eq_binary_data_diff() {
        let a: &[u8] = &[0x00, 0xff, 0x80, 0x7f];
        let b: &[u8] = &[0x00, 0xff, 0x80, 0x7e];
        assert!(!constant_time_eq(a, b));
    }
}
