#![allow(async_fn_in_trait)]

use std::io::Result;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait IOStream: AsyncRead + AsyncWrite + Unpin + 'static {}

impl<T> IOStream for T where T: AsyncRead + AsyncWrite + Unpin + 'static {}

pub trait AsyncConnect<S: IOStream> {
    type Stream: IOStream;
    async fn connect(&self, stream: S, buf: &mut [u8]) -> Result<Self::Stream>;
}

pub trait AsyncAccept<S: IOStream> {
    type Stream: IOStream;
    async fn accept(&self, stream: S, buf: &mut [u8]) -> Result<Self::Stream>;
}

pub mod nop;
pub mod opt;
pub mod trick;

#[cfg(feature = "ws")]
pub mod ws;

#[cfg(feature = "tls")]
pub mod tls;

#[cfg(feature = "uot")]
pub mod uot;

#[cfg(feature = "mix")]
pub mod mix;

#[cfg(feature = "tls")]
pub use tls::install_provider as install_tls_provider;
