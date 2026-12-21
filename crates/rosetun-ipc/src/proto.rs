//! The messages of the helper's protocol and their framing. Nothing here opens
//! a socket or a pipe; that is `transport`.

mod codec;
mod message;

pub use codec::{CodecError, MAX_FRAME_BYTES, read_frame, write_frame};
pub use message::*;
