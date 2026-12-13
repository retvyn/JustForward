use std::io::Result;
use std::fmt::{Display, Formatter};

use super::{IOStream, AsyncAccept, AsyncConnect};
use super::nop::{NopAccept, NopConnect};
use super::ws::{WsConf, WsAccept, WsConnect};
use super::tls::{TlsClientConf, TlsServerConf, TlsAccept, TlsConnect};

// ========== client ==========
#[derive(Debug, Clone)]
pub struct MixClientConf {
    pub ws: Option<WsConf>,
    pub tls: Option<TlsClientConf>,
}

#[derive(Debug, Clone)]
pub enum MixConnect {
    Plain(NopConnect),
    Ws(WsConnect<NopConnect>),
    Tls(TlsConnect<NopConnect>),
    Wss(WsConnect<TlsConnect<NopConnect>>),
}

impl MixConnect {
    pub fn new(conf: MixClientConf) -> Self {
        use MixConnect::*;
        let MixClientConf { ws, tls } = conf;
        match (ws, tls) {
            (None, None) => Plain(NopConnect {}),
            (Some(ws), None) => Ws(WsConnect::new(NopConnect {}, ws)),
            (None, Some(tls)) => Tls(TlsConnect::new(NopConnect {}, tls)),
            (Some(ws), Some(tls)) => Wss(WsConnect::new(TlsConnect::new(NopConnect {}, tls), ws)),
        }
    }

    pub fn try_new_shared(conf: MixClientConf) -> std::result::Result<Self, String> {
        use MixConnect::*;
        let MixClientConf { ws, tls } = conf;
        match (ws, tls) {
            (None, None) => Ok(Plain(NopConnect {})),
            (Some(ws), None) => Ok(Ws(WsConnect::new(NopConnect {}, ws))),
            (None, Some(tls)) => Ok(Tls(TlsConnect::try_new_shared(NopConnect {}, tls)?)),
            (Some(ws), Some(tls)) => Ok(Wss(WsConnect::new(
                TlsConnect::try_new_shared(NopConnect {}, tls)?,
                ws,
            ))),
        }
    }

    pub fn new_shared(conf: MixClientConf) -> Self {
        Self::try_new_shared(conf).unwrap_or_else(|e| panic!("{e}"))
    }
}

impl<S: IOStream> AsyncConnect<S> for MixConnect {
    type Stream = stream::MixClientStream<S>;

    async fn connect(&self, stream: S, buf: &mut [u8]) -> Result<Self::Stream> {
        use MixConnect::*;
        use stream::MixClientStream as MixS;

        match self {
            Plain(cc) => cc.connect(stream, buf).await.map(MixS::Plain),
            Ws(cc) => cc.connect(stream, buf).await.map(MixS::Ws),
            Tls(cc) => cc.connect(stream, buf).await.map(MixS::Tls),
            Wss(cc) => cc.connect(stream, buf).await.map(MixS::Wss),
        }
    }
}

// ========== server ==========
#[derive(Debug, Clone)]
pub struct MixServerConf {
    pub ws: Option<WsConf>,
    pub tls: Option<TlsServerConf>,
}

#[derive(Debug, Clone)]
pub enum MixAccept {
    Plain(NopAccept),
    Ws(WsAccept<NopAccept>),
    Tls(TlsAccept<NopAccept>),
    Wss(WsAccept<TlsAccept<NopAccept>>),
}

impl MixAccept {
    pub fn new(conf: MixServerConf) -> Self {
        use MixAccept::*;
        let MixServerConf { ws, tls } = conf;
        match (ws, tls) {
            (None, None) => Plain(NopAccept {}),
            (Some(ws), None) => Ws(WsAccept::new(NopAccept {}, ws)),
            (None, Some(tls)) => Tls(TlsAccept::new(NopAccept {}, tls)),
            (Some(ws), Some(tls)) => Wss(WsAccept::new(TlsAccept::new(NopAccept {}, tls), ws)),
        }
    }

    pub fn try_new_shared(conf: MixServerConf) -> std::result::Result<Self, String> {
        use MixAccept::*;
        let MixServerConf { ws, tls } = conf;
        match (ws, tls) {
            (None, None) => Ok(Plain(NopAccept {})),
            (Some(ws), None) => Ok(Ws(WsAccept::new(NopAccept {}, ws))),
            (None, Some(tls)) => Ok(Tls(TlsAccept::try_new_shared(NopAccept {}, tls)?)),
            (Some(ws), Some(tls)) => Ok(Wss(WsAccept::new(
                TlsAccept::try_new_shared(NopAccept {}, tls)?,
                ws,
            ))),
        }
    }

    pub fn new_shared(conf: MixServerConf) -> Self {
        Self::try_new_shared(conf).unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn cert_generation(&self) -> Option<u64> {
        match self {
            MixAccept::Plain(_) | MixAccept::Ws(_) => None,
            MixAccept::Tls(t) => Some(t.cert_generation()),
            MixAccept::Wss(w) => Some(w.inner().cert_generation()),
        }
    }
}

impl<S: IOStream> AsyncAccept<S> for MixAccept {
    type Stream = stream::MixServerStream<S>;

    async fn accept(&self, stream: S, buf: &mut [u8]) -> Result<Self::Stream> {
        use MixAccept::*;
        use stream::MixServerStream as MixS;

        match self {
            Plain(ac) => ac.accept(stream, buf).await.map(MixS::Plain),
            Ws(ac) => ac.accept(stream, buf).await.map(MixS::Ws),
            Tls(ac) => ac.accept(stream, buf).await.map(MixS::Tls),
            Wss(ac) => ac.accept(stream, buf).await.map(MixS::Wss),
        }
    }
}

// ========== stream ==========
pub use stream::{MixClientStream, MixServerStream};

mod stream {
    use std::io::{IoSlice, Result};
    use std::pin::Pin;
    use std::task::{Poll, Context};
    use tokio::io::{ReadBuf, AsyncRead, AsyncWrite};
    use crate::ws::{WsClientStream, WsServerStream};
    use crate::tls::{TlsClientStream, TlsServerStream};

    #[allow(clippy::large_enum_variant)]
    #[derive(Debug)]
    pub enum MixClientStream<T> {
        Plain(T),
        Ws(WsClientStream<T>),
        Tls(TlsClientStream<T>),
        Wss(WsClientStream<TlsClientStream<T>>),
    }

    #[allow(clippy::large_enum_variant)]
    #[derive(Debug)]
    pub enum MixServerStream<T> {
        Plain(T),
        Ws(WsServerStream<T>),
        Tls(TlsServerStream<T>),
        Wss(WsServerStream<TlsServerStream<T>>),
    }

    macro_rules! call_each {
        ($this: ident || $( $name: ident, )+ || $func: ident, $cx: ident, $buf: ident) => {
            match $this.get_mut() {
                $(
                    $name(x) => Pin::new(x).$func($cx, $buf),
                )+
            }
        };
        ($this: ident || $( $name: ident, )+ || $func: ident, $cx: ident) => {
            match $this.get_mut() {
                $(
                    $name(x) => Pin::new(x).$func($cx),
                )+
            }
        };
    }

    macro_rules! impl_async_read {
        ($stream: ident) => {
            impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for $stream<T> {
                fn poll_read(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<Result<()>> {
                    use $stream::*;
                    match self.get_mut() {
                        Plain(x) => Pin::new(x).poll_read(cx, buf),
                        Tls(x) => Pin::new(x).poll_read(cx, buf),
                        Ws(x) => {
                            let before = buf.filled().len();
                            let res = Pin::new(&mut *x).poll_read(cx, buf);
                            if x.has_pending_pong() {
                                if let Poll::Ready(Err(e)) = x.poll_flush_pong(cx) {
                                    if buf.filled().len() == before {
                                        return Poll::Ready(Err(e));
                                    }
                                }
                            }
                            res
                        }
                        Wss(x) => {
                            let before = buf.filled().len();
                            let res = Pin::new(&mut *x).poll_read(cx, buf);
                            if x.has_pending_pong() {
                                if let Poll::Ready(Err(e)) = x.poll_flush_pong(cx) {
                                    if buf.filled().len() == before {
                                        return Poll::Ready(Err(e));
                                    }
                                }
                            }
                            res
                        }
                    }
                }
            }
        };
    }

    macro_rules! impl_async_write {
        ($stream: ident) => {
            impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for $stream<T> {
                fn poll_write(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<Result<usize>> {
                    use $stream::*;
                    call_each!(self || Plain, Ws, Tls, Wss, || poll_write, cx, buf)
                }

                fn poll_write_vectored(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    bufs: &[IoSlice<'_>],
                ) -> Poll<Result<usize>> {
                    use $stream::*;
                    call_each!(self || Plain, Ws, Tls, Wss, || poll_write_vectored, cx, bufs)
                }

                fn is_write_vectored(&self) -> bool {
                    use $stream::*;
                    match self {
                        Plain(x) => x.is_write_vectored(),
                        Ws(x) => x.is_write_vectored(),
                        Tls(x) => x.is_write_vectored(),
                        Wss(x) => x.is_write_vectored(),
                    }
                }

                fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
                    use $stream::*;
                    call_each!(self || Plain, Ws, Tls, Wss, || poll_flush, cx)
                }

                fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
                    use $stream::*;
                    call_each!(self || Plain, Ws, Tls, Wss, || poll_shutdown, cx)
                }
            }
        };
    }

    impl_async_read!(MixClientStream);
    impl_async_write!(MixClientStream);
    impl_async_read!(MixServerStream);
    impl_async_write!(MixServerStream);
}

// ========== type cast ==========

macro_rules! impl_type_cast {
    ($mix: ident || $([$func: ident :: $member: ident => $ret: ty], )+ ) => {
        impl $mix {
            $(
                pub fn $func(&self) -> Option<&$ret> {
                    use $mix::*;
                    if let $member(x) = self {
                        Some(x)
                    } else {
                        None
                    }
                }
            )+
        }
    };
}

impl_type_cast!(
    MixConnect ||
        [as_plain :: Plain => NopConnect],
        [as_ws :: Ws => WsConnect<NopConnect>],
        [as_tls :: Tls => TlsConnect<NopConnect>],
        [as_wss :: Wss => WsConnect<TlsConnect<NopConnect>>],
);

impl_type_cast!(
    MixAccept ||
        [as_plain :: Plain => NopAccept],
        [as_ws :: Ws => WsAccept<NopAccept>],
        [as_tls :: Tls => TlsAccept<NopAccept>],
        [as_wss :: Wss => WsAccept<TlsAccept<NopAccept>>],
);

// ========== display ==========

macro_rules! impl_display {
    ($mix: ident || $($member: ident,)+ ) => {
        impl Display for $mix {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                use $mix::*;
                match self {
                    $(
                        $member(x) => write!(f, "{}", x),
                    )+
                }
            }
        }
    };
}

impl_display!(MixConnect || Plain, Ws, Tls, Wss,);
impl_display!(MixAccept || Plain, Ws, Tls, Wss,);
