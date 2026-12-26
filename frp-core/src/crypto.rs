//! AEAD stream encryption for V2 control channel.
//!
//! Matches Go frp `libcrypto.NewAEADStreamReader` / `libcrypto.NewAEADStreamWriter`.
//!
//! Wire format:
//!   [stream_nonce] [frame]*  (stream_nonce sent once, then repeated frames)
//!
//! Each frame:
//!   uint32 ciphertext_len (big-endian, includes AEAD overhead)
//!   AEAD ciphertext (authenticated + tag)
//!
//! AAD (authenticated additional data): stream_nonce || frame_header (4 bytes)
//! Nonce: starts as stream_nonce, increments by 1 per frame (big-endian)
//!
//! AES-256-GCM limit: 2^32 frames per stream
//! XChaCha20-Poly1305: no explicit limit (XChaCha internal limit is 2^64 blocks)

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(feature = "chacha20")]
use chacha20poly1305::aead::AeadInOut;
#[cfg(feature = "chacha20")]
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use rand::TryRng;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf::{Salt, HKDF_SHA256};

const AEAD_KEY_SIZE: usize = 32;
const AEAD_FRAME_HEADER_SIZE: usize = 4;
const DEFAULT_MAX_PAYLOAD_SIZE: usize = 64 * 1024;
const MAX_AES_GCM_FRAME_COUNT: u64 = 1u64 << 32;

// ---------------------------------------------------------------------------
// Algorithm enum
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    Aes256Gcm,
    #[cfg(feature = "chacha20")]
    XChaCha20Poly1305,
}

impl std::str::FromStr for AeadAlgorithm {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            #[cfg(feature = "chacha20")]
            "xchacha20-poly1305" => Ok(Self::XChaCha20Poly1305),
            _ => Err(()),
        }
    }
}

impl AeadAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            #[cfg(feature = "chacha20")]
            Self::XChaCha20Poly1305 => "xchacha20-poly1305",
        }
    }

    fn nonce_size(&self) -> usize {
        match self {
            Self::Aes256Gcm => 12, // AES-256-GCM standard nonce
            #[cfg(feature = "chacha20")]
            Self::XChaCha20Poly1305 => 24, // XChaCha20-Poly1305 extended nonce
        }
    }

    fn overhead(&self) -> usize {
        16 // Both algorithms use 16-byte authentication tag
    }

    fn max_frame_count(&self) -> Option<u64> {
        match self {
            Self::Aes256Gcm => Some(MAX_AES_GCM_FRAME_COUNT),
            #[cfg(feature = "chacha20")]
            Self::XChaCha20Poly1305 => None,
        }
    }
}

// ---------------------------------------------------------------------------
// AEAD trait for encrypt/decrypt
// ---------------------------------------------------------------------------

enum AeadCipher {
    /// ring-based AES-256-GCM (via LessSafeKey for non-96-bit nonce support).
    Aes256Gcm(Box<LessSafeKey>),
    #[cfg(feature = "chacha20")]
    XChaCha20Poly1305(XChaCha20Poly1305),
}

impl AeadCipher {
    fn new(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self, String> {
        if key.len() != AEAD_KEY_SIZE {
            return Err(format!(
                "AEAD key must be {} bytes, got {}",
                AEAD_KEY_SIZE,
                key.len()
            ));
        }
        match algorithm {
            AeadAlgorithm::Aes256Gcm => {
                let unbound = UnboundKey::new(&AES_256_GCM, key)
                    .map_err(|e| format!("aes-256-gcm init: {e}"))?;
                Ok(Self::Aes256Gcm(Box::new(LessSafeKey::new(unbound))))
            }
            #[cfg(feature = "chacha20")]
            AeadAlgorithm::XChaCha20Poly1305 => {
                let cipher = XChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| format!("xchacha20-poly1305 init: {e}"))?;
                Ok(Self::XChaCha20Poly1305(cipher))
            }
        }
    }

    /// Encrypts the last `plaintext_len` bytes of `buf` in place and appends the
    /// AEAD authentication tag.  `buf` must have been pre-extended with the
    /// plaintext bytes; after this call those bytes become ciphertext and 16
    /// bytes of tag are appended.  This avoids a separate `plaintext.to_vec()`
    /// allocation per encrypted frame.
    fn encrypt_suffix(
        &self,
        nonce: &[u8],
        plaintext_len: usize,
        buf: &mut Vec<u8>,
        aad: &[u8],
    ) -> Result<(), String> {
        let plaintext_start = buf.len() - plaintext_len;
        match self {
            Self::Aes256Gcm(key) => {
                let nonce = Nonce::try_assume_unique_for_key(nonce)
                    .map_err(|e| format!("aes-gcm nonce: {e}"))?;
                let aad = Aad::from(aad);
                let tag = key
                    .seal_in_place_separate_tag(nonce, aad, &mut buf[plaintext_start..])
                    .map_err(|e| format!("aes-gcm encrypt: {e}"))?;
                buf.extend_from_slice(tag.as_ref());
                Ok(())
            }
            #[cfg(feature = "chacha20")]
            Self::XChaCha20Poly1305(c) => {
                let nonce = chacha20poly1305::XNonce::try_from(nonce)
                    .map_err(|e| format!("xchacha20 nonce: {e}"))?;
                let inout =
                    chacha20poly1305::aead::inout::InOutBuf::from(&mut buf[plaintext_start..]);
                let tag = c
                    .encrypt_inout_detached(&nonce, aad, inout)
                    .map_err(|e| format!("xchacha20 encrypt: {e}"))?;
                buf.extend_from_slice(tag.as_ref());
                Ok(())
            }
        }
    }

    /// Decrypts `buf` (ciphertext || tag) in place, returning the plaintext
    /// length. Avoids the fresh `Vec` allocation + copy the old `decrypt`
    /// did per frame on the read path.
    fn decrypt_in_place(&self, nonce: &[u8], buf: &mut [u8], aad: &[u8]) -> Result<usize, String> {
        match self {
            Self::Aes256Gcm(key) => {
                let nonce = Nonce::try_assume_unique_for_key(nonce)
                    .map_err(|e| format!("aes-gcm nonce: {e}"))?;
                let aad = Aad::from(aad);
                let plaintext_len = key
                    .open_in_place(nonce, aad, buf)
                    .map_err(|e| format!("aes-gcm decrypt: {e}"))?
                    .len();
                Ok(plaintext_len)
            }
            #[cfg(feature = "chacha20")]
            Self::XChaCha20Poly1305(c) => {
                let nonce = chacha20poly1305::XNonce::try_from(nonce)
                    .map_err(|e| format!("xchacha20 nonce: {e}"))?;
                let tag_start = buf.len() - 16; // both algorithms use a 16-byte tag
                let (ciphertext, tag_bytes) = buf.split_at_mut(tag_start);
                let tag = chacha20poly1305::Tag::try_from(&*tag_bytes)
                    .map_err(|e| format!("xchacha20 tag: {e}"))?;
                let inout = chacha20poly1305::aead::inout::InOutBuf::from(ciphertext);
                c.decrypt_inout_detached(&nonce, aad, inout, &tag)
                    .map_err(|e| format!("xchacha20 decrypt: {e}"))?;
                Ok(tag_start)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Combined AeadStream (AsyncRead + AsyncWrite) — wraps Box<dyn AsyncReadWriteUnpin>
// ---------------------------------------------------------------------------

use crate::cipher_stream::{zeroize_bytes, AsyncReadWriteUnpin};

/// Read-half state for an AEAD stream.
struct AeadReadState {
    cipher: AeadCipher,
    /// Raw key copy retained so the key material this stream controls can be
    /// wiped on drop (ring's `LessSafeKey` does not zeroize its internal
    /// copy). Initialized once in `AeadStream::new`, never read otherwise.
    raw_key: Vec<u8>,
    nonce: Vec<u8>,
    stream_nonce: Option<Vec<u8>>,
    header_read: bool,
    frame_count: u64,
    max_frame_count: Option<u64>,
    /// Reusable frame buffer, allocated on demand: empty until the first
    /// frame, then grown to that frame's ciphertext length and thereafter
    /// reused for every frame that fits (a short frame reuses the tail of the
    /// larger buffer via `buf[..ciphertext_len]`). Growth is bounded by
    /// `DEFAULT_MAX_PAYLOAD_SIZE + overhead`, checked before any resize.
    /// Ciphertext is read into `buf[..ciphertext_len]`, decrypted in place,
    /// and served to callers via `buf_pos` — no per-frame allocation or copy
    /// (mirrors the `header_buf` pattern).
    buf: Vec<u8>,
    /// Bytes of decrypted plaintext currently available in `buf` to serve.
    buf_filled: usize,
    buf_pos: usize,
    err: Option<io::Error>,
    /// Target length of the read in flight (0 when no read is in flight;
    /// the target of a resumed read never changes, so this also
    /// distinguishes a fresh read from a resumed one).
    read_len: usize,
    /// Bytes of the read in flight already consumed from the inner stream.
    read_filled: usize,
    /// Per-frame header persisted across polls so a mid-ciphertext `Pending`
    /// does not re-read (and re-consume) the 4-byte length header.
    header_buf: [u8; AEAD_FRAME_HEADER_SIZE],
    header_have: bool,
    /// Reusable AAD buffer: stream_nonce || frame_header (4 bytes).
    /// Allocated once when stream_nonce is set, reused per frame.
    aad_buf: Vec<u8>,
}

/// Write-half state for an AEAD stream.
struct AeadWriteState {
    cipher: AeadCipher,
    /// Raw key copy retained so the key material this stream controls can be
    /// wiped on drop (see [`AeadReadState::raw_key`]).
    raw_key: Vec<u8>,
    nonce: Vec<u8>,
    stream_nonce: Vec<u8>,
    header_sent: bool,
    frame_count: u64,
    max_frame_count: Option<u64>,
    pending: Vec<u8>,
    pending_pos: usize,
    /// Bytes (and up to 16 leading bytes of plaintext identity) claimed from
    /// the caller's buf by the frame currently being flushed. Returned once
    /// the flush completes without re-encrypting the same buf, while rejecting
    /// a cancelled write followed by a different buffer.
    claimed: Option<(usize, [u8; 16])>,
    err: Option<io::Error>,
    /// Reusable AAD buffer: stream_nonce || frame_header (4 bytes).
    /// Allocated once, reused per frame.
    aad_buf: Vec<u8>,
}

/// Combined AEAD stream wrapping a bidirectional byte transport.
///
/// Internally manages independent read and write states, each with their own
/// nonce, cipher, and buffering. Matches Go frp's pattern of wrapping an
/// `io.ReadWriter` with separate AEAD reader/writer halves.
pub struct AeadStream {
    inner: Box<dyn AsyncReadWriteUnpin>,
    algorithm: AeadAlgorithm,
    read: AeadReadState,
    write: AeadWriteState,
}

impl AeadStream {
    /// Create a new AEAD stream wrapping `inner`.
    ///
    /// `read_key` and `write_key` are the derived directional AEAD keys
    /// (32 bytes each). `algorithm` selects AES-256-GCM or XChaCha20-Poly1305.
    ///
    /// SAFETY CONTRACT: This type uses `ring::aead::LessSafeKey` which bypasses
    /// nonce uniqueness checks. The caller MUST ensure nonces are never reused
    /// with the same key. This stream implementation guarantees uniqueness by
    /// incrementing a counter — any refactoring of nonce management must
    /// preserve this invariant.
    pub fn new(
        inner: Box<dyn AsyncReadWriteUnpin>,
        algorithm: AeadAlgorithm,
        read_key: &[u8],
        write_key: &[u8],
    ) -> Result<Self, String> {
        let read_cipher = AeadCipher::new(algorithm, read_key)?;
        let write_cipher = AeadCipher::new(algorithm, write_key)?;
        let nonce_size = algorithm.nonce_size();
        let write_nonce = generate_random(nonce_size)?;

        // Grow the read frame buffer lazily on demand up to `max_ciphertext`.
        // Idle or small-frame control streams avoid paying a 64 KiB+ eager
        // allocation and zero-fill at construction while still decrypting
        // every frame in place without per-frame allocations once sized.
        Ok(Self {
            inner,
            algorithm,
            read: AeadReadState {
                cipher: read_cipher,
                raw_key: read_key.to_vec(),
                nonce: vec![0u8; nonce_size],
                stream_nonce: None,
                header_read: false,
                frame_count: 0,
                max_frame_count: algorithm.max_frame_count(),
                buf: Vec::new(),
                buf_filled: 0,
                buf_pos: 0,
                err: None,
                read_len: 0,
                read_filled: 0,
                header_buf: [0u8; AEAD_FRAME_HEADER_SIZE],
                header_have: false,
                aad_buf: Vec::with_capacity(nonce_size + AEAD_FRAME_HEADER_SIZE),
            },
            write: AeadWriteState {
                cipher: write_cipher,
                raw_key: write_key.to_vec(),
                nonce: write_nonce.clone(),
                stream_nonce: write_nonce.clone(),
                header_sent: false,
                frame_count: 0,
                max_frame_count: algorithm.max_frame_count(),
                pending: Vec::new(),
                pending_pos: 0,
                claimed: None,
                err: None,
                aad_buf: Vec::with_capacity(nonce_size + AEAD_FRAME_HEADER_SIZE),
            },
        })
    }
}

impl Drop for AeadReadState {
    fn drop(&mut self) {
        // Wipe the raw key copy (defense-in-depth: ring's internal key copy
        // is out of our reach).
        zeroize_bytes(&mut self.raw_key);
    }
}

impl Drop for AeadWriteState {
    fn drop(&mut self) {
        // Wipe the raw key copy (defense-in-depth: ring's internal key copy
        // is out of our reach).
        zeroize_bytes(&mut self.raw_key);
    }
}

// --- AsyncRead impl ---

impl AsyncRead for AeadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read.err.is_some() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "previous read error",
            )));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        // Serve from buffered plaintext
        if self.read.buf_pos < self.read.buf_filled {
            let available = self.read.buf_filled - self.read.buf_pos;
            let to_copy = available.min(buf.remaining());
            buf.put_slice(&self.read.buf[self.read.buf_pos..self.read.buf_pos + to_copy]);
            self.read.buf_pos += to_copy;
            if self.read.buf_pos >= self.read.buf_filled {
                self.read.buf_pos = 0;
                self.read.buf_filled = 0;
            }
            return Poll::Ready(Ok(()));
        }

        // Read next frame
        let this = &mut *self;
        match this.poll_read_frame(cx) {
            Poll::Ready(Ok(true)) => {
                // Serve from new buffer
                let available = this.read.buf_filled - this.read.buf_pos;
                let to_copy = available.min(buf.remaining());
                buf.put_slice(&this.read.buf[this.read.buf_pos..this.read.buf_pos + to_copy]);
                this.read.buf_pos += to_copy;
                if this.read.buf_pos >= this.read.buf_filled {
                    this.read.buf_pos = 0;
                    this.read.buf_filled = 0;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(false)) => {
                // Clean EOF at frame boundary
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                this.read.err = Some(io::Error::new(e.kind(), e.to_string()));
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AeadStream {
    /// Read one AEAD frame. Returns `Ok(true)` when a frame was decoded,
    /// `Ok(false)` on clean EOF at frame boundary.
    fn poll_read_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        tracing::debug!(read_header_read = %self.read.header_read, read_frame_count = %self.read.frame_count, "[AEAD-READ] poll_read_frame called, read_header_read={}, read_frame_count={}",
            self.read.header_read, self.read.frame_count);
        // Read stream nonce on first frame, directly into its pre-allocated
        // slot (the fixed frame buffer is reserved for ciphertext).
        if !self.read.header_read {
            let nonce_len = self.read.nonce.len();
            match Self::poll_read_exact(
                &mut self.inner,
                cx,
                &mut self.read.read_len,
                &mut self.read.read_filled,
                &mut self.read.nonce,
                nonce_len,
            ) {
                Poll::Ready(Ok(())) => {
                    self.read.stream_nonce = Some(self.read.nonce.clone());
                    self.read.header_read = true;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        // Read 4-byte header. EOF here = clean end of stream. Persisted across
        // polls: once obtained, a mid-ciphertext `Pending` re-enters this fn but
        // must not re-read the header (those bytes are already consumed).
        if !self.read.header_have {
            match Self::poll_read_exact(
                &mut self.inner,
                cx,
                &mut self.read.read_len,
                &mut self.read.read_filled,
                &mut self.read.header_buf,
                AEAD_FRAME_HEADER_SIZE,
            ) {
                Poll::Ready(Ok(())) => {
                    self.read.header_have = true;
                }
                // Clean EOF only when the header read consumed ZERO bytes (we are
                // exactly at a frame boundary). A partial header followed by EOF is
                // a truncated stream and must surface as an error, not a clean end.
                Poll::Ready(Err(ref e))
                    if e.kind() == io::ErrorKind::UnexpectedEof && self.read.read_filled == 0 =>
                {
                    return Poll::Ready(Ok(false)); // clean EOF at frame boundary
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if !self.read.header_have
                        && self.read.read_filled == 0
                        && self.read.buf.capacity() > 4096
                    {
                        self.read.buf.clear();
                        self.read.buf.shrink_to(1024);
                    }
                    return Poll::Pending;
                }
            }
        }
        let header = self.read.header_buf;

        if let Some(ref max) = self.read.max_frame_count {
            if self.read.frame_count >= *max {
                return Poll::Ready(Err(io::Error::other(
                    "AEAD read frame count limit exceeded",
                )));
            }
        }

        let ciphertext_len = u32::from_be_bytes(header) as usize;
        let overhead = self.algorithm.overhead();
        if ciphertext_len < overhead {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("AEAD ciphertext length {ciphertext_len} < overhead {overhead}"),
            )));
        }
        let max_ciphertext = DEFAULT_MAX_PAYLOAD_SIZE + overhead;
        if ciphertext_len > max_ciphertext {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("AEAD ciphertext length {ciphertext_len} exceeds limit {max_ciphertext}"),
            )));
        }

        // Lazily grow the reusable frame buffer to fit this frame (bounded by
        // `max_ciphertext` above), then read and decrypt in place.
        if self.read.buf.len() < ciphertext_len {
            self.read.buf.resize(ciphertext_len, 0);
        }
        match Self::poll_read_exact(
            &mut self.inner,
            cx,
            &mut self.read.read_len,
            &mut self.read.read_filled,
            &mut self.read.buf,
            ciphertext_len,
        ) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        let stream_nonce = self
            .read
            .stream_nonce
            .as_ref()
            .expect("stream_nonce must be set");
        self.read.aad_buf.clear();
        self.read.aad_buf.extend_from_slice(stream_nonce);
        self.read.aad_buf.extend_from_slice(&header);

        let plaintext_len = match self.read.cipher.decrypt_in_place(
            &self.read.nonce,
            &mut self.read.buf[..ciphertext_len],
            &self.read.aad_buf,
        ) {
            Ok(len) => {
                tracing::debug!(frame = %self.read.frame_count, plaintext_len = %len, "[AEAD-READ] frame={} decrypt OK, plaintext_len={}", self.read.frame_count, len);
                len
            }
            Err(e) => {
                #[cfg(debug_assertions)]
                tracing::warn!(frame = %self.read.frame_count, error = %e, nonce = %crate::hex_encode(&self.read.nonce), stream_nonce = %crate::hex_encode(stream_nonce), "[AEAD-READ] frame={} decrypt FAILED: {} (nonce={}, stream_nonce={})",
                    self.read.frame_count, e,
                    crate::hex_encode(&self.read.nonce),
                    crate::hex_encode(stream_nonce));
                #[cfg(not(debug_assertions))]
                tracing::warn!(frame = %self.read.frame_count, error = %e, "[AEAD-READ] frame={} decrypt FAILED: {}", self.read.frame_count, e);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("AEAD decrypt: {e}"),
                )));
            }
        };

        if !increment_nonce(&mut self.read.nonce) {
            return Poll::Ready(Err(io::Error::other("AEAD read nonce exhausted")));
        }
        self.read.frame_count += 1;

        // Frame consumed: allow the next frame to read its own header.
        self.read.header_have = false;
        self.read.buf_filled = plaintext_len;
        self.read.buf_pos = 0;
        Poll::Ready(Ok(true))
    }

    /// Poll-read exactly `len` bytes from the inner stream into `dst`,
    /// resuming an in-progress read of the same length across `Pending`
    /// polls. `dst.len()` must be >= `len`; `dst` must be the same slice
    /// on resume (each call site passes its own fixed buffer).
    ///
    /// Fresh reads are distinguished from resumed ones by `read_len`: it is
    /// reset to 0 when a read completes, so a non-zero `read_len` equal to
    /// `len` means "resume". A length change mid-read is a state leak.
    fn poll_read_exact(
        inner: &mut Box<dyn AsyncReadWriteUnpin>,
        cx: &mut Context<'_>,
        read_len: &mut usize,
        read_filled: &mut usize,
        dst: &mut [u8],
        len: usize,
    ) -> Poll<io::Result<()>> {
        if *read_len != len {
            debug_assert!(
                *read_len == 0,
                "read_exact state leak: read_len={} len={}",
                *read_len,
                len,
            );
            *read_len = len;
            *read_filled = 0;
        }
        while *read_filled < len {
            let mut rb = ReadBuf::new(&mut dst[*read_filled..len]);
            let pin = Pin::new(&mut **inner);
            match pin.poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        // No progress on a Ready poll => inner reached EOF before `len` bytes.
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("AEAD stream: unexpected EOF (need {len}, got {read_filled})"),
                        )));
                    }
                    *read_filled += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending, // progress saved in read_filled
            }
        }
        // Completed: the counters are the fresh-read marker for the next read
        // (which may target a different buffer with a different length).
        *read_len = 0;
        Poll::Ready(Ok(()))
    }
}

// --- AsyncWrite impl ---

impl AsyncWrite for AeadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write.err.is_some() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "previous write error",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = &mut *self;

        // Validate caller buffer identity before continuing a parked flush: if
        // a previous `poll_write` was cancelled (e.g. write timeout) and a new
        // caller polls with a shorter or different buffer, poison the stream
        // immediately instead of truncating the new frame's leading bytes.
        if let Some((claimed, ref prefix)) = this.write.claimed {
            let check_len = claimed.min(prefix.len());
            if buf.len() < claimed || buf[..check_len] != prefix[..check_len] {
                let msg = "AEAD stream polled with a different buffer after an incomplete write";
                this.write.err = Some(io::Error::new(io::ErrorKind::InvalidInput, msg));
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, msg)));
            }
        }

        // If we have pending data to flush, try flushing first
        if this.write.pending_pos < this.write.pending.len() {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        // A frame built by a previous poll_write just finished flushing (its
        // flush was Pending on that poll, or a poll_flush/poll_shutdown
        // drained it in between). Deliver the claim — the number of bytes
        // accepted from that buf — WITHOUT building a new frame: the caller
        // re-polls with the same buf per the AsyncWrite contract, and
        // re-encrypting it with the next nonce would emit a duplicate frame
        // (both decrypt at the peer). Mirrors CipherWriterState.
        if let Some((claimed, _)) = this.write.claimed.take() {
            return Poll::Ready(Ok(claimed));
        }

        // Build a new frame
        if let Some(ref max) = this.write.max_frame_count {
            if this.write.frame_count >= *max {
                let e = io::Error::other("AEAD write frame count limit exceeded");
                this.write.err = Some(e);
                return Poll::Ready(Err(io::Error::other("frame count exceeded")));
            }
        }

        let chunk_size = buf.len().min(DEFAULT_MAX_PAYLOAD_SIZE);
        let plaintext = &buf[..chunk_size];

        // Send stream nonce first if needed
        if !this.write.header_sent {
            #[cfg(debug_assertions)]
            tracing::debug!(nonce = %crate::hex_encode(&this.write.nonce), "[AEAD-WRITE] first write: nonce={}", crate::hex_encode(&this.write.nonce));
            #[cfg(not(debug_assertions))]
            tracing::debug!("[AEAD-WRITE] first write");
            // Queue the nonce write
            let overhead = this.algorithm.overhead();
            let ciphertext_len = (plaintext.len() + overhead) as u32;
            let mut header = [0u8; AEAD_FRAME_HEADER_SIZE];
            header.copy_from_slice(&ciphertext_len.to_be_bytes());

            this.write.aad_buf.clear();
            this.write
                .aad_buf
                .extend_from_slice(&this.write.stream_nonce);
            this.write.aad_buf.extend_from_slice(&header);

            // Build pending directly in the reused buffer:
            // stream_nonce || frame_header || plaintext, then encrypt_suffix
            // encrypts the plaintext portion in place and appends the tag —
            // no intermediate plaintext.to_vec() allocation and no per-message
            // `Vec::with_capacity` (capacity is retained across frames).
            this.write.pending.clear();
            this.write
                .pending
                .extend_from_slice(&this.write.stream_nonce);
            this.write.pending.extend_from_slice(&header);
            this.write.pending.extend_from_slice(plaintext);

            if let Err(e) = this.write.cipher.encrypt_suffix(
                &this.write.nonce,
                plaintext.len(),
                &mut this.write.pending,
                &this.write.aad_buf,
            ) {
                let io_err = io::Error::other(e);
                this.write.err = Some(io_err);
                return Poll::Ready(Err(io::Error::other("encrypt failed")));
            }

            if !increment_nonce(&mut this.write.nonce) {
                return Poll::Ready(Err(io::Error::other("AEAD write nonce exhausted")));
            }
            this.write.frame_count += 1;
            this.write.header_sent = true;
            tracing::debug!(frame = %this.write.frame_count, pending_len = %this.write.pending.len(), "[AEAD-WRITE] frame={} encrypted, pending_len={}", this.write.frame_count, this.write.pending.len());

            this.write.pending_pos = 0;
        } else {
            let overhead = this.algorithm.overhead();
            let ciphertext_len = (plaintext.len() + overhead) as u32;
            let mut header = [0u8; AEAD_FRAME_HEADER_SIZE];
            header.copy_from_slice(&ciphertext_len.to_be_bytes());

            this.write.aad_buf.clear();
            this.write
                .aad_buf
                .extend_from_slice(&this.write.stream_nonce);
            this.write.aad_buf.extend_from_slice(&header);

            // Build pending directly in the reused buffer: frame_header ||
            // plaintext, then encrypt_suffix encrypts the plaintext portion in
            // place and appends the tag — no intermediate plaintext.to_vec()
            // allocation and no per-message `Vec::with_capacity`.
            this.write.pending.clear();
            this.write.pending.extend_from_slice(&header);
            this.write.pending.extend_from_slice(plaintext);

            if let Err(e) = this.write.cipher.encrypt_suffix(
                &this.write.nonce,
                plaintext.len(),
                &mut this.write.pending,
                &this.write.aad_buf,
            ) {
                let io_err = io::Error::other(e);
                this.write.err = Some(io_err);
                return Poll::Ready(Err(io::Error::other("encrypt failed")));
            }

            if !increment_nonce(&mut this.write.nonce) {
                return Poll::Ready(Err(io::Error::other("AEAD write nonce exhausted")));
            }
            this.write.frame_count += 1;

            this.write.pending_pos = 0;
        }

        // Claim this chunk: the flush below may park (Pending) mid-frame; on
        // the re-poll the claim is returned in place of a duplicate frame.
        let mut prefix = [0u8; 16];
        let prefix_len = chunk_size.min(prefix.len());
        prefix[..prefix_len].copy_from_slice(&buf[..prefix_len]);
        this.write.claimed = Some((chunk_size, prefix));

        // Flush the pending data
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {
                // Flush completed on this poll — the claim is delivered as
                // this return value; clear it so the NEXT poll_write builds a
                // fresh frame instead of re-reporting the old chunk.
                this.write.claimed = None;
                Poll::Ready(Ok(chunk_size))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // Flush any pending write data first
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {
                if this.write.pending.capacity() > 8192 {
                    this.write.pending.shrink_to(1024);
                }
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut *this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // Flush pending writes before shutdown
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut *this.inner).poll_shutdown(cx)
    }
}

impl AeadStream {
    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write.pending_pos < self.write.pending.len() {
            let pin = Pin::new(&mut *self.inner);
            match pin.poll_write(cx, &self.write.pending[self.write.pending_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write.pending_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write.pending.clear();
        self.write.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Key derivation (HKDF-SHA256)
// ---------------------------------------------------------------------------

/// Derive AEAD control keys using HKDF-SHA256.
///
/// Matches Go frp `deriveAEADControlKeys`:
/// - IKM = token bytes (raw, not PBKDF2-derived)
/// - salt = transcript_hash
/// - info = "frp wire v2 control aead <algorithm> <direction>"
/// - output = 32 bytes
pub fn derive_aead_control_keys(
    token: &[u8],
    algorithm: AeadAlgorithm,
    transcript_hash: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let client_to_server =
        derive_aead_control_key(token, algorithm, transcript_hash, "client-to-server")?;
    let server_to_client =
        derive_aead_control_key(token, algorithm, transcript_hash, "server-to-client")?;
    Ok((client_to_server, server_to_client))
}

fn derive_aead_control_key(
    token: &[u8],
    algorithm: AeadAlgorithm,
    transcript_hash: &[u8],
    direction: &str,
) -> Result<Vec<u8>, String> {
    let info = format!(
        "frp wire v2 control aead {} {}",
        algorithm.as_str(),
        direction
    );
    let salt = Salt::new(HKDF_SHA256, transcript_hash);
    let prk = salt.extract(token);
    let mut okm = vec![0u8; AEAD_KEY_SIZE];
    let info_refs = [info.as_bytes()];
    let okm_result = prk
        .expand(&info_refs, HKDF_SHA256)
        .map_err(|e| format!("HKDF expand: {e}"))?;
    okm_result
        .fill(&mut okm)
        .map_err(|e| format!("HKDF fill: {e}"))?;
    Ok(okm)
}

// ---------------------------------------------------------------------------
// Helper: increment nonce (big-endian, returns false on wrap)
// ---------------------------------------------------------------------------

fn increment_nonce(nonce: &mut [u8]) -> bool {
    for i in (0..nonce.len()).rev() {
        nonce[i] = nonce[i].wrapping_add(1);
        if nonce[i] != 0 {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Helper: generate random bytes
// ---------------------------------------------------------------------------

pub fn generate_random(len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    rand::rngs::SysRng
        .try_fill_bytes(&mut buf)
        .map_err(|e| format!("sys rng fill: {e}"))?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_increment_nonce() {
        let mut nonce = vec![0u8; 12];
        assert!(increment_nonce(&mut nonce));
        assert_eq!(nonce[11], 1);
        assert_eq!(nonce[0], 0);

        // Fill with max value
        nonce = vec![0xFFu8; 12];
        assert!(!increment_nonce(&mut nonce)); // wraps to all zeros
    }

    #[test]
    fn test_aead_algorithm_from_str() {
        assert_eq!(
            AeadAlgorithm::from_str("aes-256-gcm"),
            Ok(AeadAlgorithm::Aes256Gcm)
        );
        #[cfg(feature = "chacha20")]
        assert_eq!(
            AeadAlgorithm::from_str("xchacha20-poly1305"),
            Ok(AeadAlgorithm::XChaCha20Poly1305)
        );
        assert_eq!(AeadAlgorithm::from_str("unknown"), Err(()));
    }

    #[test]
    fn test_key_derivation_deterministic() {
        let token = b"test-token";
        let transcript = b"test-transcript-hash-32bytes!!";
        let (c2s1, s2c1) =
            derive_aead_control_keys(token, AeadAlgorithm::Aes256Gcm, transcript).unwrap();
        let (c2s2, s2c2) =
            derive_aead_control_keys(token, AeadAlgorithm::Aes256Gcm, transcript).unwrap();
        assert_eq!(c2s1, c2s2);
        assert_eq!(s2c1, s2c2);
        assert_ne!(c2s1, s2c1); // different directions should give different keys
    }

    /// Reproduce Go frp `TestDeriveAEADControlKeysUsesDistinctDirections` test vector
    /// from `pkg/util/net/conn_test.go` (commit 0e5383).
    ///
    /// Inputs: key = b"token", algorithm = xchacha20-poly1305, transcript_hash = 32×0x44.
    /// Guards against accidental regressions in the ring HKDF-SHA256 path.
    #[cfg(feature = "chacha20")]
    #[test]
    fn test_hkdf_go_frp_test_vector_xchacha20() {
        let key = b"token";
        let transcript = [0x44u8; 32];
        let (c2s, s2c) =
            derive_aead_control_keys(key, AeadAlgorithm::XChaCha20Poly1305, &transcript).unwrap();

        // Expected values from Go frp conn_test.go TestDeriveAEADControlKeysUsesDistinctDirections
        let expected_c2s: [u8; 32] = [
            0xa0, 0x58, 0xcd, 0x02, 0x5d, 0x96, 0x98, 0x5f, 0xeb, 0xeb, 0xff, 0x79, 0xa1, 0x9f,
            0x62, 0xb7, 0x15, 0xe0, 0x53, 0x91, 0x3d, 0xfc, 0x74, 0x77, 0x05, 0x91, 0x4c, 0x62,
            0x4b, 0xf3, 0xd4, 0x95,
        ];
        assert_eq!(c2s, expected_c2s, "client-to-server key mismatch");

        // server-to-client must differ (different direction → different info string)
        assert_ne!(c2s, s2c.as_slice(), "c2s and s2c must differ");
    }

    #[test]
    fn test_generate_random() {
        let r1 = generate_random(32).unwrap();
        let r2 = generate_random(32).unwrap();
        assert_eq!(r1.len(), 32);
        assert_eq!(r2.len(), 32);
        assert_ne!(r1, r2); // extremely unlikely to collide
    }

    #[tokio::test]
    async fn test_aead_stream_combined_roundtrip_aes256gcm() {
        test_aead_combined_roundtrip(AeadAlgorithm::Aes256Gcm).await;
    }

    #[cfg(feature = "chacha20")]
    #[tokio::test]
    async fn test_aead_stream_combined_roundtrip_xchacha20() {
        test_aead_combined_roundtrip(AeadAlgorithm::XChaCha20Poly1305).await;
    }

    async fn test_aead_combined_roundtrip(alg: AeadAlgorithm) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let key = generate_random(32).unwrap();
        // Use same key for both directions for test (simulates symmetric key)
        let read_key = key.clone();
        let write_key = key.clone();

        let (client, server) = tokio::io::duplex(65536);

        let mut client_aead =
            AeadStream::new(Box::new(client), alg, &read_key, &write_key).unwrap();

        let write_task = tokio::spawn(async move {
            client_aead
                .write_all(b"hello world this is a test of AEAD")
                .await
                .unwrap();
            client_aead.flush().await.unwrap();
        });

        let mut server_aead =
            AeadStream::new(Box::new(server), alg, &read_key, &write_key).unwrap();
        let mut buf = vec![0u8; 1024];
        let mut total = 0;
        loop {
            let n = server_aead.read(&mut buf[total..]).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        assert_eq!(&buf[..total], b"hello world this is a test of AEAD");

        write_task.await.unwrap();
    }

    /// Reproduces the `read_exact` partial-read bug: when the inner stream
    /// delivers a frame across multiple reads with a `Poll::Pending` in
    /// between (normal under network fragmentation), `read_exact` allocates a
    /// fresh buffer each poll and drops the bytes already consumed from the
    /// inner stream. Those bytes are lost from the wire, corrupting the AEAD
    /// frame → decrypt auth failure or length/content mismatch.
    #[tokio::test]
    async fn test_aead_stream_survives_fragmented_pending_reads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::{timeout, Duration};

        let key = generate_random(32).unwrap();

        // --- Produce a real multi-frame AEAD ciphertext stream ---
        // 100KB forces 2 frames since the max payload size is 64KB.
        let plaintext = (0..100_000u32).map(|i| i as u8).collect::<Vec<u8>>();

        let (client, server) = tokio::io::duplex(1 << 20);
        let mut writer =
            AeadStream::new(Box::new(client), AeadAlgorithm::Aes256Gcm, &key, &key).unwrap();

        let plaintext_for_task = plaintext.clone();
        let write_task = tokio::spawn(async move {
            writer.write_all(&plaintext_for_task).await.unwrap();
            writer.flush().await.unwrap();
            writer.shutdown().await.unwrap();
        });

        // Read the raw framed AEAD bytes (stream_nonce + frames) off the
        // server end of the duplex to EOF.
        let mut server = server;
        let mut ciphertext = Vec::new();
        server.read_to_end(&mut ciphertext).await.unwrap();
        write_task.await.unwrap();
        assert!(
            ciphertext.len() > 100_000,
            "expected framed ciphertext larger than plaintext, got {}",
            ciphertext.len()
        );

        // --- Mock reader: tiny 3-byte chunks with a Pending injected between
        // every delivery, guaranteeing partial-then-Pending sequences mid-frame.
        struct ChunkedPendingReader {
            ciphertext: Vec<u8>,
            pos: usize,
            toggle: bool,
        }

        impl ChunkedPendingReader {
            fn new(ciphertext: Vec<u8>) -> Self {
                Self {
                    ciphertext,
                    pos: 0,
                    toggle: false,
                }
            }
        }

        impl AsyncRead for ChunkedPendingReader {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                if this.pos >= this.ciphertext.len() {
                    // EOF: nothing filled.
                    return Poll::Ready(Ok(()));
                }
                this.toggle = !this.toggle;
                if this.toggle {
                    // "Pending turn": deliver no bytes, wake so the runtime
                    // re-polls immediately.
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                // "Deliver turn": hand over a tiny chunk.
                let n = (this.ciphertext.len() - this.pos)
                    .min(3)
                    .min(buf.remaining());
                let start = this.pos;
                buf.put_slice(&this.ciphertext[start..start + n]);
                this.pos += n;
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for ChunkedPendingReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut reader = AeadStream::new(
            Box::new(ChunkedPendingReader::new(ciphertext)),
            AeadAlgorithm::Aes256Gcm,
            &key,
            &key,
        )
        .unwrap();

        let got = timeout(Duration::from_secs(10), async move {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 4096];
            loop {
                let n = reader
                    .read(&mut buf[..])
                    .await
                    .expect("AEAD read failed — bug: read_exact lost partial data on Pending");
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            got
        })
        .await
        .expect("timed out — bug: read_exact loses partial data on Pending");

        assert_eq!(
            got.len(),
            100_000,
            "length mismatch: read_exact dropped bytes on Pending"
        );
        assert_eq!(
            got, plaintext,
            "content mismatch: AEAD frame corruption from lost partial reads"
        );
    }

    /// Inner transport whose `poll_write` stalls once per frame flush: the
    /// first call makes partial progress (1 byte), the second parks with
    /// `Pending`, then the remaining calls drain normally. Every frame built
    /// by the AEAD writer therefore crosses a mid-frame `Pending` boundary.
    struct StallEveryFlush<T> {
        inner: T,
        calls: usize,
    }

    impl<T: AsyncReadWriteUnpin> AsyncRead for StallEveryFlush<T> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncReadWriteUnpin> AsyncWrite for StallEveryFlush<T> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            this.calls += 1;
            match this.calls % 3 {
                // Partial progress: per the AsyncWrite contract, Ok(1) means
                // the first byte HAS reached the stream — write it for real,
                // then the drain (call 3) sends the rest.
                1 => Pin::new(&mut this.inner).poll_write(cx, &buf[..1]),
                2 => {
                    // Park mid-frame; self-wake so a runtime re-polls and the
                    // drain (call 3) completes the flush.
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                _ => Pin::new(&mut this.inner).poll_write(cx, buf),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// BLOCKER B1 regression: a flush that parks mid-frame (`Pending` after
    /// partial progress) and completes on the re-poll must NOT re-encrypt the
    /// same buf into a duplicate frame. The old code fell through to "Build a
    /// new frame" once the pending bytes drained, re-encrypting `buf[..chunk]`
    /// with the next nonce — the peer then decrypted the chunk TWICE (and
    /// with a multi-chunk write_all, poll_write never returned Ok at all: the
    /// payload was re-sent as fresh frames in an infinite duplicate loop).
    ///
    /// Drives `poll_write` manually (same-buf re-poll after `Pending`, as
    /// AsyncWrite mandates) over a stalling inner transport and asserts the
    /// peer decrypts EXACTLY one frame per chunk: 2 chunks in, 2 chunks out,
    /// with no further plaintext on the wire.
    #[tokio::test]
    async fn test_aead_stalling_inner_encrypts_exactly_one_frame_per_chunk() {
        use futures_util::task::noop_waker;
        use tokio::io::AsyncReadExt;
        use tokio::time::Duration;

        let key = generate_random(32).unwrap();
        let (write_half, read_half) = tokio::io::duplex(1 << 20);

        let mut writer = AeadStream::new(
            Box::new(StallEveryFlush {
                inner: write_half,
                calls: 0,
            }),
            AeadAlgorithm::Aes256Gcm,
            &key,
            &key,
        )
        .unwrap();
        let mut peer =
            AeadStream::new(Box::new(read_half), AeadAlgorithm::Aes256Gcm, &key, &key).unwrap();

        let chunk_len = DEFAULT_MAX_PAYLOAD_SIZE;
        let expected: Vec<u8> = (0..2 * chunk_len).map(|i| (i % 251) as u8).collect();
        let expect_len = expected.len();
        let reader_task = tokio::spawn(async move {
            let mut got = vec![0u8; expect_len];
            peer.read_exact(&mut got)
                .await
                .expect("peer must decrypt both chunks");
            // No duplicate may follow: any further plaintext is a
            // re-encrypted copy of a chunk already delivered.
            let extra =
                tokio::time::timeout(Duration::from_millis(500), peer.read(&mut [0u8; 16])).await;
            (got, extra)
        });

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        for chunk_idx in 0..2 {
            let chunk = &expected[chunk_idx * chunk_len..(chunk_idx + 1) * chunk_len];
            // Poll 1: frame built, flush parks mid-frame → Pending.
            match Pin::new(&mut writer).poll_write(&mut cx, chunk) {
                Poll::Pending => {}
                other => panic!(
                    "chunk {chunk_idx}: expected Pending from the stalled flush, got {other:?}"
                ),
            }
            // Poll 2: flush completes — the claim must be returned WITHOUT
            // building a duplicate frame from the same buf.
            match Pin::new(&mut writer).poll_write(&mut cx, chunk) {
                Poll::Ready(Ok(n)) => assert_eq!(n, chunk_len, "chunk {chunk_idx} claim"),
                other => panic!("chunk {chunk_idx}: expected Ok(chunk_len), got {other:?}"),
            }
        }

        let (got, extra) = tokio::time::timeout(Duration::from_secs(10), reader_task)
            .await
            .expect("peer read must complete within 10s")
            .expect("peer task must not panic");
        assert_eq!(
            got, expected,
            "peer must decrypt exactly the original chunks"
        );
        match extra {
            Err(_) => {}    // no duplicate arrived (timeout)
            Ok(Ok(0)) => {} // writer dropped: clean EOF
            Ok(Ok(n)) => panic!("duplicate frame: peer decrypted {n} extra bytes"),
            Ok(Err(e)) => panic!("peer read error: {e}"),
        }
    }

    #[tokio::test]
    async fn test_aead_stream_lazy_read_buffer_grows_on_demand() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let key = generate_random(32).unwrap();
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut writer =
            AeadStream::new(Box::new(a), AeadAlgorithm::Aes256Gcm, &key, &key).unwrap();
        let mut reader =
            AeadStream::new(Box::new(b), AeadAlgorithm::Aes256Gcm, &key, &key).unwrap();

        // Construction must not eagerly allocate a 64 KiB read frame buffer.
        assert_eq!(reader.read.buf.capacity(), 0);

        // Small frame: buffer grows only to the received frame size.
        let small = b"hello lazy aead read buf";
        writer.write_all(small).await.unwrap();
        writer.flush().await.unwrap();
        let mut got_small = vec![0u8; small.len()];
        reader.read_exact(&mut got_small).await.unwrap();
        assert_eq!(got_small, small);
        assert!(
            reader.read.buf.len() < 1024,
            "small frame should not allocate a 64 KiB buffer (len={})",
            reader.read.buf.len()
        );

        // Larger frame: buffer grows smoothly and decrypts in place.
        let large: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
        writer.write_all(&large).await.unwrap();
        writer.flush().await.unwrap();
        let mut got_large = vec![0u8; large.len()];
        reader.read_exact(&mut got_large).await.unwrap();
        assert_eq!(got_large, large);
        assert!(reader.read.buf.len() >= large.len());
    }

    #[tokio::test]
    async fn test_aead_stream_smaller_write_after_cancelled_pending_write_errors_without_panic() {
        use std::task::{Context, Poll};
        use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

        let key = generate_random(32).unwrap();
        // Tiny duplex capacity so the first AEAD frame (nonce + header + 12B + tag)
        // parks in Poll::Pending mid-flush.
        let (a, mut b) = tokio::io::duplex(8);
        let mut writer =
            AeadStream::new(Box::new(a), AeadAlgorithm::Aes256Gcm, &key, &key).unwrap();

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let first_frame = [0x42u8; 12];
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &first_frame),
            Poll::Pending
        ));

        // Drain the peer so the buffered pending bytes can flush on the next poll,
        // then simulate a caller that cancelled the 12B write and issued a smaller
        // 4B write_all (must error or clamp, NEVER slice-panic inside WriteAll).
        let drain_task = tokio::spawn(async move {
            let mut sink = [0u8; 256];
            while let Ok(n) = b.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });

        let res = writer.write_all(b"tiny").await;
        assert!(
            res.is_err(),
            "re-polling AeadStream with a shorter buffer after a cancelled write must return Err, got: {res:?}"
        );
        // Once poisoned, subsequent writes must fail with BrokenPipe.
        let poisoned = writer.write_all(b"after-poison").await.unwrap_err();
        assert_eq!(poisoned.kind(), io::ErrorKind::BrokenPipe);
        drop(writer);
        let _ = drain_task.await;
    }

    #[tokio::test]
    async fn test_aead_stream_larger_different_write_after_cancelled_pending_write_errors_and_poisons(
    ) {
        use std::task::{Context, Poll};
        use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

        let key = generate_random(32).unwrap();
        let (a, mut b) = tokio::io::duplex(8);
        let mut writer =
            AeadStream::new(Box::new(a), AeadAlgorithm::Aes256Gcm, &key, &key).unwrap();

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let first_frame = [0x42u8; 12];
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &first_frame),
            Poll::Pending
        ));

        let drain_task = tokio::spawn(async move {
            let mut sink = [0u8; 256];
            while let Ok(n) = b.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });

        // A LARGER (>= 12B) different control frame after a cancelled 12B write
        // must ALSO be rejected and poison the stream instead of silently eating
        // the new frame's first 12 bytes!
        let second_frame = [0x99u8; 24];
        let res = writer.write_all(&second_frame).await;
        assert!(
            res.is_err(),
            "re-polling AeadStream with a different >= claimed buffer after a cancelled write must return Err, got: {res:?}"
        );
        let poisoned = writer.write_all(&second_frame).await.unwrap_err();
        assert_eq!(poisoned.kind(), io::ErrorKind::BrokenPipe);
        drop(writer);
        let _ = drain_task.await;
    }
}
