//! Pure-Rust, zero-dependency cryptographic integrity & authentication primitives.
//!
//! - [`Sha256`] / [`sha256`]: Streaming FIPS 180-4 SHA-256 (zero heap allocation).
//! - [`hmac_sha256`]: Streaming RFC 2104 HMAC-SHA256 (zero heap allocation).
//! - [`ct_eq`]: Constant-time equality over fixed-length SHA-256 digests (no length leak,
//!   uses `core::hint::black_box` to inhibit short-circuit optimization).

use core::hint::black_box;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming FIPS 180-4 SHA-256 hasher with zero heap allocation.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            self.compress(block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        // FIPS 180-4 encodes bit length as a 64-bit big-endian integer (total_bytes * 8).
        let bit_len = (self.total_len as u128) * 8;
        let bit_len_u64 = bit_len as u64;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len_u64.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(hh);
    }
}

/// Compute the FIPS 180-4 SHA-256 digest of `data` with zero heap allocation.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Compute RFC 2104 HMAC-SHA256 with zero heap allocation.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// Constant-time byte-slice equality without leaking secret length.
/// Compares fixed-size SHA-256 digests with `black_box` to inhibit short-circuiting.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let da = sha256(a);
    let db = sha256(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff = black_box(diff | black_box(da[i] ^ db[i]));
    }
    black_box(diff) == 0 && (a.len() == b.len())
}

/// Constant-time comparison for fixed-length 32-byte tags/hashes.
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff = black_box(diff | black_box(a[i] ^ b[i]));
    }
    black_box(diff) == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyError {
    Unavailable,
}

/// Fill `out` with cryptographically strong OS randomness (never falls back to weak PRNGs).
#[cfg(unix)]
pub fn fill_random_bytes(out: &mut [u8]) -> Result<(), EntropyError> {
    use std::fs::File;
    use std::io::Read;
    let mut file = File::open("/dev/urandom").map_err(|_| EntropyError::Unavailable)?;
    file.read_exact(out).map_err(|_| EntropyError::Unavailable)
}

/// Windows OS CSPRNG via `BCryptGenRandom` with the system-preferred RNG.
///
/// `BCRYPT_USE_SYSTEM_PREFERRED_RNG` requires a null algorithm handle and draws from
/// the same kernel CSPRNG used by the rest of the OS. There is no userspace fallback.
#[cfg(windows)]
pub fn fill_random_bytes(out: &mut [u8]) -> Result<(), EntropyError> {
    if out.is_empty() {
        return Ok(());
    }

    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut core::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    let mut filled = 0usize;
    while filled < out.len() {
        let chunk = (out.len() - filled).min(u32::MAX as usize);
        // SAFETY: `out[filled..]` is a writable buffer of `chunk` bytes. A null
        // algorithm handle is required when using BCRYPT_USE_SYSTEM_PREFERRED_RNG.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                out[filled..].as_mut_ptr(),
                chunk as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        // NTSTATUS: STATUS_SUCCESS is 0; any other value is a failure.
        if status != 0 {
            return Err(EntropyError::Unavailable);
        }
        filled += chunk;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn fill_random_bytes(_out: &mut [u8]) -> Result<(), EntropyError> {
    Err(EntropyError::Unavailable)
}

/// Generate a fresh 32-byte cryptographic nonce/token from the OS CSPRNG.
pub fn random_bytes_32() -> Result<[u8; 32], EntropyError> {
    let mut out = [0u8; 32];
    fill_random_bytes(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn sha256_matches_nist_vectors_and_block_boundaries() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 56 bytes forces the extra padding block boundary.
        assert_eq!(
            to_hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Streaming update splits match one-shot digest.
        let mut s = Sha256::new();
        s.update(b"abcdbcde");
        s.update(b"cdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(s.finalize(), sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"));
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_case2_and_long_key() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(ct_eq(&mac, &hmac_sha256(b"Jefe", b"what do ya want for nothing?")));
        assert!(!ct_eq(&mac, &hmac_sha256(b"Jefe", b"tampered")));
        assert!(!ct_eq(b"short", b"much-longer-secret"));
        // RFC 4231 Test Case 6: 131-byte key > 64-byte block size.
        let long_key = [0xaau8; 131];
        let mac6 = hmac_sha256(&long_key, b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(
            to_hex(&mac6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn os_csprng_produces_distinct_nonces() {
        let a = random_bytes_32().unwrap();
        let b = random_bytes_32().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn os_csprng_fills_requested_buffer_lengths() {
        fill_random_bytes(&mut []).unwrap();
        let mut buf = [0u8; 64];
        fill_random_bytes(&mut buf).unwrap();
        assert_ne!(buf, [0u8; 64]);
    }
}
