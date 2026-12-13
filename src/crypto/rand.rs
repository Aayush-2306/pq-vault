//! Random bytes from the operating system.
//!
//! Every random value this crate creates (data keys, nonces, salts, key ids, the master
//! seed) comes from here. Calling `getrandom` directly, rather than through a `rand_core`
//! RNG type, keeps the RustCrypto crates' differing `rand_core` versions out of our code.

use super::CryptoError;

/// Fill `buf` with random bytes.
pub fn fill(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buf).map_err(|_| CryptoError::Random)
}

/// `N` random bytes. Callers holding key material wrap the result in `Zeroizing`.
pub fn array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrays_differ() {
        let a: [u8; 32] = array().unwrap();
        let b: [u8; 32] = array().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn fill_handles_empty_and_odd_lengths() {
        fill(&mut []).unwrap();
        let mut odd = [0u8; 37];
        fill(&mut odd).unwrap();
        assert!(odd.iter().any(|&b| b != 0));
    }
}
