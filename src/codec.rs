//! RESP2 codec with a per-frame size limit.
//!
//! `redis_protocol::codec::Resp2` has no size limit, so a client could send
//! `$999999999\r\n` and make us buffer data until memory runs out. [`LimitedResp2`]
//! wraps it and rejects any single frame larger than `max_frame_bytes`:
//!
//! - **Incomplete frame:** when the decoder returns `Ok(None)`, every complete frame
//!   before it has already been consumed, so the whole buffer is the start of one frame.
//!   If the buffer is already over the limit, that frame is too large.
//! - **Complete frame:** a large frame can also arrive in one read and decode in one go.
//!   We measure how many bytes the decode consumed and reject it if that is over the limit.
//!
//! We deliberately do *not* limit the total buffer. A pipelined batch of many small
//! commands can legitimately exceed the limit, and it is consumed one frame at a time.

use bytes::BytesMut;
use redis_protocol::codec::Resp2;
use redis_protocol::error::{RedisProtocolError, RedisProtocolErrorKind};
use redis_protocol::resp2::types::BytesFrame;
use tokio_util::codec::{Decoder, Encoder};

#[derive(Debug, Clone)]
pub struct LimitedResp2 {
    inner: Resp2,
    max_frame_bytes: usize,
}

impl LimitedResp2 {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            inner: Resp2::default(),
            max_frame_bytes,
        }
    }

    fn too_large(&self) -> RedisProtocolError {
        RedisProtocolError::new(
            RedisProtocolErrorKind::DecodeError,
            format!("request larger than {} bytes", self.max_frame_bytes),
        )
    }
}

impl Decoder for LimitedResp2 {
    type Item = BytesFrame;
    type Error = RedisProtocolError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<BytesFrame>, Self::Error> {
        let before = src.len();
        match self.inner.decode(src)? {
            Some(frame) => {
                let consumed = before - src.len();
                if consumed > self.max_frame_bytes {
                    return Err(self.too_large());
                }
                Ok(Some(frame))
            }
            None if src.len() > self.max_frame_bytes => Err(self.too_large()),
            None => Ok(None),
        }
    }
}

impl Encoder<BytesFrame> for LimitedResp2 {
    type Error = RedisProtocolError;

    fn encode(&mut self, item: BytesFrame, dst: &mut BytesMut) -> Result<(), Self::Error> {
        self.inner.encode(item, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn command(parts: &[&[u8]]) -> BytesFrame {
        BytesFrame::Array(
            parts
                .iter()
                .map(|p| BytesFrame::BulkString(Bytes::copy_from_slice(p)))
                .collect(),
        )
    }

    fn encoded(frame: BytesFrame) -> BytesMut {
        let mut buf = BytesMut::new();
        Resp2::default().encode(frame, &mut buf).unwrap();
        buf
    }

    #[test]
    fn decodes_a_valid_frame() {
        let mut codec = LimitedResp2::new(1024);
        let mut buf = encoded(command(&[b"GET", b"k"]));
        assert_eq!(
            codec.decode(&mut buf).unwrap(),
            Some(command(&[b"GET", b"k"]))
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn decodes_a_frame_split_across_reads() {
        let mut codec = LimitedResp2::new(1024);
        let full = encoded(command(&[b"SET", b"k", b"value-1"]));
        let mut buf = BytesMut::from(&full[..10]);
        assert_eq!(codec.decode(&mut buf).unwrap(), None);
        buf.extend_from_slice(&full[10..]);
        assert_eq!(
            codec.decode(&mut buf).unwrap(),
            Some(command(&[b"SET", b"k", b"value-1"]))
        );
    }

    #[test]
    fn frame_of_exactly_the_limit_is_accepted() {
        let frame = command(&[b"SET", b"k", b"v"]);
        let len = encoded(frame.clone()).len();
        let mut codec = LimitedResp2::new(len);
        assert_eq!(
            codec.decode(&mut encoded(frame.clone())).unwrap(),
            Some(frame)
        );
    }

    #[test]
    fn oversized_incomplete_frame_is_rejected() {
        let mut codec = LimitedResp2::new(1024);
        // Declares a 10 MB bulk string, then sends 2 KB of it.
        let mut buf = BytesMut::from(&b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$10000000\r\n"[..]);
        buf.extend_from_slice(&[b'x'; 2048]);
        assert!(codec.decode(&mut buf).is_err());
    }

    #[test]
    fn oversized_frame_arriving_in_one_read_is_rejected() {
        let limit = 1024 * 1024;
        let mut codec = LimitedResp2::new(limit);
        let big = vec![b'x'; limit + 1];
        let mut buf = encoded(command(&[b"SET", b"k", &big]));
        assert!(codec.decode(&mut buf).is_err());
    }

    #[test]
    fn pipelined_batch_larger_than_the_limit_succeeds() {
        let limit = 1024 * 1024;
        let mut codec = LimitedResp2::new(limit);
        let value = vec![b'v'; 1000];
        let mut buf = BytesMut::new();
        let count = 2000; // ~2 MB in total, each frame ~1 KB
        for _ in 0..count {
            buf.extend_from_slice(&encoded(command(&[b"SET", b"k", &value])));
        }
        assert!(buf.len() > limit);

        let mut decoded = 0;
        while let Some(frame) = codec.decode(&mut buf).unwrap() {
            assert_eq!(frame, command(&[b"SET", b"k", &value]));
            decoded += 1;
        }
        assert_eq!(decoded, count);
        assert!(buf.is_empty());
    }

    #[test]
    fn encodes_through_the_inner_codec() {
        let mut codec = LimitedResp2::new(1024);
        let mut buf = BytesMut::new();
        codec
            .encode(
                BytesFrame::SimpleString(Bytes::from_static(b"OK")),
                &mut buf,
            )
            .unwrap();
        assert_eq!(&buf[..], b"+OK\r\n");
    }
}
