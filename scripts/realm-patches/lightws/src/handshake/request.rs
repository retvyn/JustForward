//! Client upgrade request.

use super::static_headers::*;
use super::MAX_ALLOW_HEADERS;
use super::{filter_header, header_has_token, write_header};
use super::{handshake_check, HeaderHelper, HttpHeader};
use super::{HTTP_HEADER_SP, HTTP_LINE_BREAK, HTTP_METHOD, HTTP_VERSION};

use crate::bleed::Writer;
use crate::error::HandshakeError;

/// Http request presentation.
pub struct Request<'h, 'b: 'h, const N: usize = MAX_ALLOW_HEADERS> {
    pub path: &'b [u8],
    pub host: &'b [u8],
    pub sec_key: &'b [u8],
    pub other_headers: &'h mut [HttpHeader<'b>],
}

impl<'h, 'b: 'h, const N: usize> HeaderHelper for Request<'h, 'b, N> {
    const SIZE: usize = N;
}

impl<'h, 'b: 'h> Request<'h, 'b> {
    #[inline]
    pub const fn new(path: &'b [u8], host: &'b [u8], sec_key: &'b [u8]) -> Self {
        Self {
            path,
            host,
            sec_key,
            other_headers: &mut [],
        }
    }

    #[inline]
    pub const fn new_with_headers(
        path: &'b [u8],
        host: &'b [u8],
        sec_key: &'b [u8],
        other_headers: &'h mut [HttpHeader<'b>],
    ) -> Self {
        Self {
            path,
            host,
            sec_key,
            other_headers,
        }
    }

    #[inline]
    pub const fn new_storage(other_headers: &'h mut [HttpHeader<'b>]) -> Self {
        Self {
            path: &[],
            host: &[],
            sec_key: &[],
            other_headers,
        }
    }
}

impl<'h, 'b: 'h, const N: usize> Request<'h, 'b, N> {
    #[inline]
    pub const fn new_custom_storage(other_headers: &'h mut [HttpHeader<'b>]) -> Self {
        Self {
            path: &[],
            host: &[],
            sec_key: &[],
            other_headers,
        }
    }

    pub fn encode(&self, buf: &mut [u8]) -> Result<usize, HandshakeError> {
        let mut w = Writer::new(buf);

        // GET {path} HTTP/1.1\r\n (bounds-checked against long paths / small buffers)
        w.write_or_err(HTTP_METHOD, || HandshakeError::NotEnoughCapacity)?;
        w.write_or_err(b" ", || HandshakeError::NotEnoughCapacity)?;
        w.write_or_err(self.path, || HandshakeError::NotEnoughCapacity)?;
        w.write_or_err(b" ", || HandshakeError::NotEnoughCapacity)?;
        w.write_or_err(HTTP_VERSION, || HandshakeError::NotEnoughCapacity)?;
        w.write_or_err(HTTP_LINE_BREAK, || HandshakeError::NotEnoughCapacity)?;

        write_header!(w, HEADER_HOST_NAME, self.host);
        write_header!(w, HEADER_UPGRADE_NAME, HEADER_UPGRADE_VALUE);
        write_header!(w, HEADER_CONNECTION_NAME, HEADER_CONNECTION_VALUE);
        write_header!(w, HEADER_SEC_WEBSOCKET_KEY_NAME, self.sec_key);
        write_header!(
            w,
            HEADER_SEC_WEBSOCKET_VERSION_NAME,
            HEADER_SEC_WEBSOCKET_VERSION_VALUE
        );

        for hdr in self.other_headers.iter() {
            write_header!(w, hdr)
        }

        w.write_or_err(HTTP_LINE_BREAK, || HandshakeError::NotEnoughCapacity)?;

        Ok(w.pos())
    }

    pub fn decode(&mut self, buf: &'b [u8]) -> Result<usize, HandshakeError> {
        debug_assert!(self.other_headers.len() >= <Self as HeaderHelper>::SIZE);

        let mut headers = [httparse::EMPTY_HEADER; N];
        let mut request = httparse::Request::new(&mut headers);

        let decode_n = match request.parse(buf)? {
            httparse::Status::Complete(n) => n,
            httparse::Status::Partial => return Err(HandshakeError::NotEnoughData),
        };

        let Some(method) = request.method else {
            return Err(HandshakeError::HttpMethod);
        };
        if method.as_bytes() != HTTP_METHOD {
            return Err(HandshakeError::HttpMethod);
        }

        if request.version != Some(1_u8) {
            return Err(HandshakeError::HttpVersion);
        }

        let headers = request.headers;

        let mut required_headers = [
            HEADER_HOST,
            HEADER_UPGRADE,
            HEADER_CONNECTION,
            HEADER_SEC_WEBSOCKET_KEY,
            HEADER_SEC_WEBSOCKET_VERSION,
        ];

        let other_header_len = filter_header(headers, &mut required_headers, self.other_headers);

        let [host_hdr, upgrade_hdr, connection_hdr, sec_key_hdr, sec_version_hdr] = required_headers;

        if !required_headers.iter().all(|h| !h.value.is_empty()) {
            handshake_check!(host_hdr, HandshakeError::HttpHost);
            handshake_check!(upgrade_hdr, HandshakeError::Upgrade);
            handshake_check!(connection_hdr, HandshakeError::Connection);
            handshake_check!(sec_key_hdr, HandshakeError::SecWebSocketKey);
            handshake_check!(sec_version_hdr, HandshakeError::SecWebSocketVersion);
        }

        handshake_check!(upgrade_hdr, HEADER_UPGRADE_VALUE, HandshakeError::Upgrade);

        let has_upgrade_conn = headers.iter().any(|h| {
            h.name.as_bytes().eq_ignore_ascii_case(HEADER_CONNECTION_NAME)
                && header_has_token(h.value, HEADER_CONNECTION_VALUE)
        });
        if !has_upgrade_conn {
            return Err(HandshakeError::Connection);
        }

        handshake_check!(
            sec_version_hdr,
            HEADER_SEC_WEBSOCKET_VERSION_VALUE,
            HandshakeError::SecWebSocketVersion
        );

        let Some(path) = request.path else {
            return Err(HandshakeError::NotEnoughData);
        };
        self.path = path.as_bytes();
        self.host = host_hdr.value;
        self.sec_key = sec_key_hdr.value;

        let other_headers: &'h mut [HttpHeader<'b>] = unsafe { &mut *(self.other_headers as *mut _) };
        self.other_headers = &mut other_headers[..other_header_len];

        Ok(decode_n)
    }
}

#[cfg(test)]
mod test {
    use super::super::test::{make_headers, TEMPLATE_HEADERS};
    use super::super::HttpHeader;
    use super::*;
    use {rand::prelude::*, rand::rng};

    #[test]
    fn client_handshake() {
        for i in 0..64 {
            let hdr_len: usize = rng().random_range(1..128);
            let headers = format!(
                "GET / HTTP/1.1\r\n{}\r\n",
                make_headers(i, hdr_len, TEMPLATE_HEADERS)
            );

            let mut other_headers = HttpHeader::new_custom_storage::<1024>();
            let mut request = Request::<1024>::new_custom_storage(&mut other_headers);
            let decode_n = request.decode(headers.as_bytes()).unwrap();

            assert_eq!(decode_n, headers.len());
            assert_eq!(request.path, b"/");
            assert_eq!(request.host, b"www.example.com");
            assert_eq!(request.sec_key, b"dGhlIHNhbXBsZSBub25jZQ==");

            macro_rules! match_other {
                ($name: expr, $value: expr) => {{
                    request
                        .other_headers
                        .iter()
                        .find(|hdr| hdr.name == $name && hdr.value == $value)
                        .unwrap();
                }};
            }
            match_other!(b"sec-websocket-accept", b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

            let mut buf: Vec<u8> = vec![0; 0x4000];
            let encode_n = request.encode(&mut buf).unwrap();
            assert_eq!(encode_n, decode_n);
        }
    }

    #[test]
    fn client_handshake_accepts_multi_token_connection_and_checks_capacity() {
        let raw = b"GET /jf-1234 HTTP/1.1\r\nHost: WWW.EXAMPLE.COM\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let mut other = HttpHeader::new_storage();
        let mut req = Request::new_storage(&mut other);
        let n = req.decode(raw).unwrap();
        assert_eq!(n, raw.len());
        assert_eq!(req.path, b"/jf-1234");
        assert_eq!(req.host, b"WWW.EXAMPLE.COM");

        // Encoding into a tiny buffer returns NotEnoughCapacity instead of overflowing.
        let long_path = vec![b'a'; 128];
        let req2 = Request::new(&long_path, b"example.com", b"dGhlIHNhbXBsZSBub25jZQ==");
        let mut tiny = [0u8; 32];
        assert_eq!(req2.encode(&mut tiny), Err(HandshakeError::NotEnoughCapacity));

        // Duplicate empty required header before valid one must not miscount other_headers or panic.
        let dup_empty = b"GET /ws HTTP/1.1\r\nHost: \r\nHost: real.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let mut other3 = HttpHeader::new_storage();
        let mut req3 = Request::new_storage(&mut other3);
        let n3 = req3.decode(dup_empty).unwrap();
        assert_eq!(n3, dup_empty.len());
        assert_eq!(req3.host, b"real.example.com");
        assert_eq!(req3.other_headers.len(), 0);
    }
}
