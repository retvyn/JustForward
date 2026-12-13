use std::io::{Error, ErrorKind, Result};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout_at};
use realm_hook::pre_conn::{self, decide_remote_idx, first_pkt_len};

use crate::endpoint::RemoteAddr;

const PRE_CONNECT_PEEK_TIMEOUT: Duration = Duration::from_secs(5);

async fn peek_exact_bounded(local: &TcpStream, buf: &mut [u8], timeout: Duration) -> Result<()> {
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

    let raw_len = first_pkt_len();
    let len = if raw_len > 0 { raw_len as usize } else { 0 };
    let mut buf = Vec::<u8>::new();

    if len != 0 {
        buf.resize(len, 0);
        peek_exact_bounded(local, &mut buf, PRE_CONNECT_PEEK_TIMEOUT).await?;
    }

    let max_idx = extra_raddrs.len() as i32;
    let idx = decide_remote_idx(max_idx, buf.as_ptr());

    match idx {
        0 => Ok(Some(raddr)),
        i if i >= 1 && i <= max_idx => Ok(Some(&extra_raddrs[i as usize - 1])),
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
}
