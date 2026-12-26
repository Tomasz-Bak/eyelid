//! Terminal UI framework: terminal backend, key decoding, styled cell buffer with diff
//! flushing, layout, widgets and an event loop.
//!
//! All `unsafe` lives in [`term`]. Untrusted text reaches the screen only through the
//! sanitizing [`buffer::Buffer`] write path (or [`text::sanitize`] for string renderers).

pub mod app;
pub mod buffer;
pub mod keys;
pub mod layout;
pub mod style;
pub mod term;
pub mod text;
pub mod widgets;
pub mod worker;
