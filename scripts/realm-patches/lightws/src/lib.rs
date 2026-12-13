#![allow(clippy::blocks_in_conditions)]

//! Lightweight websocket implement for stream transmission.
//!
//! Patched by JustForward to compile on stable Rust without `#![feature(specialization)]`.

mod bleed;

pub mod role;
pub mod error;
pub mod frame;
pub mod stream;
pub mod endpoint;
pub mod handshake;
