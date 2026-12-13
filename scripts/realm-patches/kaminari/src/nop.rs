use std::io::Result;
use std::fmt::{Display, Formatter};

use super::{IOStream, AsyncAccept, AsyncConnect};

#[derive(Debug, Clone, Copy)]
pub struct NopConnect {}

#[derive(Debug, Clone, Copy)]
pub struct NopAccept {}

impl Display for NopConnect {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result { write!(f, "[plain]") }
}

impl Display for NopAccept {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result { write!(f, "[plain]") }
}

impl<S> AsyncConnect<S> for NopConnect
where
    S: IOStream,
{
    type Stream = S;

    async fn connect(&self, stream: S, _: &mut [u8]) -> Result<Self::Stream> {
        Ok(stream)
    }
}

impl<S> AsyncAccept<S> for NopAccept
where
    S: IOStream,
{
    type Stream = S;

    async fn accept(&self, stream: S, _: &mut [u8]) -> Result<Self::Stream> {
        Ok(stream)
    }
}
