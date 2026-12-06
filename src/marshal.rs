//! Big-endian marshalling, the bedrock every TPM structure rests on.
//!
//! TPM 2.0 "canonical form" (Part 1, §3.3.4 and Part 4) is plain big-endian
//! with no padding or alignment: integers in network byte order, fixed arrays
//! laid out in order, and `TPM2B_*` buffers prefixed by a `UINT16` byte count.
//! Discriminated unions (`TPMU_*`) are *not* self-describing — the selector
//! that picks the active member lives in a separate field — so they cannot
//! implement these traits on their own; the enclosing `TPMT_*`/`TPMS_*`
//! structure marshals them given the selector.
//!
//! [`Marshal`] appends to a byte vector; [`Unmarshal`] reads from a [`Reader`]
//! that tracks position and refuses to run off the end.

use alloc::vec::Vec;

use crate::error::{Error, Result};

mod sealed {
    /// Seals [`Marshal`](super::Marshal) and [`Unmarshal`](super::Unmarshal):
    /// only this crate implements them, so methods can be added.
    pub trait Sealed {}
}

pub(crate) use sealed::Sealed;

/// A type that can be written in TPM canonical (big-endian) form.
///
/// Sealed: implemented by this crate's TPM types (and `u8`..`u64`) only, so
/// that methods can be added in a minor release. Use it as a bound, or call
/// [`to_bytes`](Self::to_bytes), freely.
pub trait Marshal: Sealed {
    /// Appends the canonical encoding of `self` to `out`.
    fn marshal(&self, out: &mut Vec<u8>);

    /// Convenience: marshal into a fresh vector.
    fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.marshal(&mut v);
        v
    }
}

/// A type that can be parsed from TPM canonical (big-endian) form.
///
/// Sealed, like [`Marshal`].
pub trait Unmarshal: Sized + Sealed {
    /// Reads one value from `r`, advancing it past the bytes consumed.
    fn unmarshal(r: &mut Reader<'_>) -> Result<Self>;
}

/// A bounds-checked cursor over a TPM byte buffer.
///
/// Every read advances [`pos`](Reader::pos) and fails with
/// [`Error::Malformed`] rather than panicking if the buffer is too short, so a
/// truncated or hostile response can never index out of bounds.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Wraps `buf` in a reader positioned at its start.
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    /// The number of unread bytes.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// The current read offset from the start of the buffer.
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// `true` once every byte has been consumed.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Borrows the next `n` bytes without copying, advancing past them.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(Error::Malformed("unexpected end of TPM buffer"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Reads a single byte.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// Reads a big-endian `u16`.
    pub fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Reads a big-endian `u32`.
    pub fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a big-endian `u64`.
    pub fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a `TPM2B`: a big-endian `UINT16` byte count followed by that many
    /// bytes, returned by reference.
    pub fn tpm2b(&mut self) -> Result<&'a [u8]> {
        let len = self.u16()? as usize;
        self.take(len)
    }

    /// Splits off the next `n` bytes as an independent sub-reader, advancing
    /// past them. Parsing a nested, size-prefixed structure through a
    /// sub-reader guarantees it can never read beyond its declared size.
    pub fn sub(&mut self, n: usize) -> Result<Reader<'a>> {
        Ok(Reader::new(self.take(n)?))
    }

    /// Reads a `TPM2B` and returns a sub-reader over its payload, for sized
    /// structures such as `TPM2B_PUBLIC` whose body is itself a structure
    /// (Part 2, §10.4). The payload's own nested sizes are then confined to
    /// the outer `UINT16` count.
    pub fn tpm2b_reader(&mut self) -> Result<Reader<'a>> {
        let len = self.u16()? as usize;
        self.sub(len)
    }

    /// Reads the `UINT32` element count that heads a `TPML_*` list (Part 2,
    /// §10.9) and checks it is plausible: `count * min_elem_size` must not
    /// exceed the bytes left.
    ///
    /// `min_elem_size` is the smallest wire size of one element (`0` is
    /// treated as `1`). A hostile count is therefore rejected *before* the
    /// caller reserves capacity for it, so `Vec::with_capacity(count)` is
    /// bounded by the input length.
    pub fn list_count(&mut self, min_elem_size: usize) -> Result<usize> {
        let count = self.u32()? as usize;
        let need = count
            .checked_mul(min_elem_size.max(1))
            .ok_or(Error::Malformed("TPML count overflows"))?;
        if need > self.remaining() {
            return Err(Error::Malformed("TPML count exceeds remaining bytes"));
        }
        Ok(count)
    }

    /// Fails with [`Error::Malformed`] unless every byte has been consumed —
    /// for structures whose encoding must fill their container exactly.
    pub fn expect_end(&self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed("trailing bytes after TPM structure"))
        }
    }
}

macro_rules! prim {
    ($($t:ty),*) => {$(
        impl Sealed for $t {}
        impl Marshal for $t {
            #[inline]
            fn marshal(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_be_bytes());
            }
        }
        impl Unmarshal for $t {
            #[inline]
            fn unmarshal(r: &mut Reader<'_>) -> Result<Self> {
                let b = r.take(core::mem::size_of::<$t>())?;
                Ok(<$t>::from_be_bytes(b.try_into().expect("size checked")))
            }
        }
    )*};
}

prim!(u8, u16, u32, u64);

/// Marshals a `TPM2B`: a `UINT16` length prefix followed by `data`.
///
/// Returns [`Error::Malformed`] if `data` is longer than a `UINT16` can
/// describe (65535 bytes), the structural limit of every `TPM2B`.
pub fn marshal_tpm2b(data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let len: u16 = data
        .len()
        .try_into()
        .map_err(|_| Error::Malformed("TPM2B exceeds 65535 bytes"))?;
    len.marshal(out);
    out.extend_from_slice(data);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_round_trip() {
        let mut out = Vec::new();
        0x1122u16.marshal(&mut out);
        0x33445566u32.marshal(&mut out);
        0xAAu8.marshal(&mut out);
        assert_eq!(out, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xAA]);

        let mut r = Reader::new(&out);
        assert_eq!(u16::unmarshal(&mut r).unwrap(), 0x1122);
        assert_eq!(u32::unmarshal(&mut r).unwrap(), 0x33445566);
        assert_eq!(u8::unmarshal(&mut r).unwrap(), 0xAA);
        assert!(r.is_empty());
    }

    #[test]
    fn tpm2b_round_trip() {
        let mut out = Vec::new();
        marshal_tpm2b(&[0xDE, 0xAD, 0xBE, 0xEF], &mut out).unwrap();
        assert_eq!(out, [0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF]);

        let mut r = Reader::new(&out);
        assert_eq!(r.tpm2b().unwrap(), &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(r.is_empty());
    }

    #[test]
    fn short_read_is_error() {
        let mut r = Reader::new(&[0x00]);
        assert!(u32::unmarshal(&mut r).is_err());
    }

    #[test]
    fn truncated_primitives_error_without_consuming() {
        for len in 0..8 {
            let buf = alloc::vec![0xA5u8; len];
            let mut r = Reader::new(&buf);
            assert_eq!(r.u64().is_ok(), len >= 8);
            // A failed read leaves the cursor where it was.
            assert_eq!(r.pos(), 0);
            assert_eq!(r.u32().is_ok(), len >= 4);
        }
        let mut r = Reader::new(&[]);
        assert!(r.u8().is_err());
        assert!(r.u16().is_err());
        assert!(r.take(1).is_err());
        assert!(r.take(0).unwrap().is_empty());
        assert!(r.expect_end().is_ok());
    }

    #[test]
    fn tpm2b_size_over_remaining_rejected() {
        // Declares 5 bytes, carries 4.
        let mut r = Reader::new(&[0x00, 0x05, 1, 2, 3, 4]);
        assert!(r.tpm2b().is_err());
        // Maximum declared size with nothing behind it.
        let mut r = Reader::new(&[0xFF, 0xFF]);
        assert!(r.tpm2b().is_err());
        // Truncated size prefix itself.
        let mut r = Reader::new(&[0x00]);
        assert!(r.tpm2b().is_err());
        // Zero-length TPM2B is valid and empty.
        let mut r = Reader::new(&[0x00, 0x00]);
        assert!(r.tpm2b().unwrap().is_empty());
        assert!(r.is_empty());
    }

    #[test]
    fn nested_sizes_confined_to_outer() {
        // Outer TPM2B of 4 bytes whose inner TPM2B claims 3 bytes but only 2
        // fit inside the outer one; a third byte *does* follow the outer
        // buffer, which the inner parse must not reach.
        let buf = [0x00, 0x04, 0x00, 0x03, 0xAA, 0xBB, 0xCC];
        let mut r = Reader::new(&buf);
        let mut inner = r.tpm2b_reader().unwrap();
        assert!(inner.tpm2b().is_err());
        assert_eq!(r.remaining(), 1);

        // Well-formed nesting: inner exactly fills the outer.
        let buf = [0x00, 0x04, 0x00, 0x02, 0xAA, 0xBB];
        let mut r = Reader::new(&buf);
        let mut inner = r.tpm2b_reader().unwrap();
        assert_eq!(inner.tpm2b().unwrap(), &[0xAA, 0xBB]);
        assert!(inner.expect_end().is_ok());
        assert!(r.is_empty());

        // Inner shorter than outer leaves trailing bytes that expect_end flags.
        let buf = [0x00, 0x03, 0x00, 0x00, 0xEE];
        let mut r = Reader::new(&buf);
        let mut inner = r.tpm2b_reader().unwrap();
        assert!(inner.tpm2b().unwrap().is_empty());
        assert!(inner.expect_end().is_err());

        // Outer size over the remaining length fails up front.
        let mut r = Reader::new(&[0x00, 0x09, 0x00, 0x00]);
        assert!(r.tpm2b_reader().is_err());
        assert!(r.sub(3).is_err());
    }

    #[test]
    fn list_count_bounded_by_remaining() {
        // count = 2, element size 4, 8 bytes follow: accepted.
        let buf = [0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2];
        assert_eq!(Reader::new(&buf).list_count(4).unwrap(), 2);
        // Same count, one byte short.
        assert!(Reader::new(&buf[..11]).list_count(4).is_err());
        // Hostile count that would overflow / allocate gigabytes.
        let buf = [0xFF, 0xFF, 0xFF, 0xFF];
        assert!(Reader::new(&buf).list_count(1).is_err());
        assert!(Reader::new(&buf).list_count(usize::MAX).is_err());
        // Zero count with a zero element size is fine.
        assert_eq!(Reader::new(&[0, 0, 0, 0]).list_count(0).unwrap(), 0);
        // Truncated count.
        assert!(Reader::new(&[0, 0, 0]).list_count(1).is_err());
    }

    #[test]
    fn tpm2b_max_len_round_trip() {
        let data = alloc::vec![0x5Au8; 0xFFFF];
        let mut out = Vec::new();
        marshal_tpm2b(&data, &mut out).unwrap();
        assert_eq!(&out[..2], &[0xFF, 0xFF]);
        let mut r = Reader::new(&out);
        assert_eq!(r.tpm2b().unwrap().len(), 0xFFFF);
        assert!(r.is_empty());
    }

    #[test]
    fn tpm2b_overlong_payload_rejected() {
        let big = alloc::vec![0u8; 0x1_0000];
        let mut out = Vec::new();
        assert!(marshal_tpm2b(&big, &mut out).is_err());
    }
}
