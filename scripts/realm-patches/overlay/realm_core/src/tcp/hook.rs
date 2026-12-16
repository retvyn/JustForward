use std::io::{Error, ErrorKind, Result};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout_at};
use realm_hook::pre_conn::{self, decide_remote_idx, first_pkt_len};

use crate::endpoint::RemoteAddr;

const PRE_CONNECT_PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PRE_CONNECT_PEEK_BYTES: usize = 64 * 1024;

fn validate_first_pkt_len(raw_len: u32) -> Result<usize> {
    let len = raw_len as usize;
    if len > MAX_PRE_CONNECT_PEEK_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("pre-connect hook requested {} peek bytes (max {})", len, MAX_PRE_CONNECT_PEEK_BYTES),
        ));
    }
    Ok(len)
}

async fn peek_exact_bounded(local: &TcpStream, buf: &mut [u8], timeout: Duration) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let deadline = Instant::now() + timeout;
    let mut backoff = Duration::from_millis(5);

    loop {
        let n = match timeout_at(deadline, local.peek(buf)).await {
            Ok(res) => res?,
            Err(_) => {
                return Err(Error::new(
                    ErrorKind::TimedOut,
                    "timed out waiting for pre-connect hook bytes",
                ));
            }
        };
        if n == 0 {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "client closed before pre-connect hook bytes arrived",
            ));
        }
        if n >= buf.len() {
            return Ok(());
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(Error::new(
                ErrorKind::TimedOut,
                "timed out waiting for remaining pre-connect hook bytes",
            ));
        }
        let wait = backoff.min(deadline.saturating_duration_since(now));
        sleep(wait).await;
        backoff = (backoff * 2).min(Duration::from_millis(50));
    }
}

pub async fn pre_connect_hook<'a>(
    local: &mut TcpStream,
    raddr: &'a RemoteAddr,
    extra_raddrs: &'a [RemoteAddr],
) -> Result<Option<&'a RemoteAddr>> {
    if !pre_conn::is_loaded() {
        return Ok(None);
    }

    let len = validate_first_pkt_len(first_pkt_len())?;
    let mut buf = Vec::<u8>::new();

    if len != 0 {
        buf.resize(len, 0);
        peek_exact_bounded(local, &mut buf, PRE_CONNECT_PEEK_TIMEOUT).await?;
    }

    let max_idx = i32::try_from(extra_raddrs.len()).unwrap_or(i32::MAX);
    static EMPTY_SENTINEL: [u8; 1] = [0u8; 1];
    let ptr = if buf.is_empty() {
        EMPTY_SENTINEL.as_ptr()
    } else {
        buf.as_ptr()
    };
    let idx = decide_remote_idx(max_idx, ptr);

    match idx {
        0 => Ok(Some(raddr)),
        i if i >= 1 && i <= max_idx => match extra_raddrs.get((i as usize).saturating_sub(1)) {
            Some(addr) => Ok(Some(addr)),
            None => Err(Error::other("pre-connect hook returned out-of-range remote index")),
        },
        _ => Err(Error::other("rejected by pre-connect hook")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn peek_exact_bounded_returns_unexpected_eof_and_times_out_on_partial() {
        // EOF immediately returns UnexpectedEof without spinning.
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let s = TcpStream::connect(addr).await.unwrap();
            drop(s);
        });
        let (srv, _) = lis.accept().await.unwrap();
        let mut buf = [0u8; 8];
        let err = peek_exact_bounded(&srv, &mut buf, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        client.await.unwrap();

        // Partial bytes without completion times out cleanly.
        let lis2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = lis2.local_addr().unwrap();
        let client2 = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr2).await.unwrap();
            s.write_all(b"abc").await.unwrap();
            sleep(Duration::from_millis(250)).await;
        });
        let (srv2, _) = lis2.accept().await.unwrap();
        let mut buf2 = [0u8; 8];
        let err2 = peek_exact_bounded(&srv2, &mut buf2, Duration::from_millis(60))
            .await
            .unwrap_err();
        assert_eq!(err2.kind(), ErrorKind::TimedOut);
        client2.await.unwrap();
    }

    #[tokio::test]
    async fn validate_first_pkt_len_caps_ffi_size_and_empty_peek_succeeds() {
        assert_eq!(validate_first_pkt_len(0).unwrap(), 0);
        assert_eq!(validate_first_pkt_len(128).unwrap(), 128);
        assert_eq!(
            validate_first_pkt_len(MAX_PRE_CONNECT_PEEK_BYTES as u32).unwrap(),
            MAX_PRE_CONNECT_PEEK_BYTES
        );
        let err = validate_first_pkt_len((MAX_PRE_CONNECT_PEEK_BYTES as u32) + 1).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        let err_max = validate_first_pkt_len(u32::MAX).unwrap_err();
        assert_eq!(err_max.kind(), ErrorKind::InvalidData);

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let _s = TcpStream::connect(addr).await.unwrap();
        });
        let (srv, _) = lis.accept().await.unwrap();
        let mut empty = [];
        peek_exact_bounded(&srv, &mut empty, Duration::from_millis(50))
            .await
            .unwrap();
        client.await.unwrap();
    }
}
