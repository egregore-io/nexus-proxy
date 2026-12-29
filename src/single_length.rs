//! Refuses a request head that gives its length twice. The HTTP library takes
//! two equal lengths for one, but on the control channel nothing may be open to
//! more than one reading.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Passes a connection through and looks at the lines of its first head.
pub struct SingleLength<S> {
    stream: S,
    line: Vec<u8>,
    lengths: usize,
    done: bool,
}

/// Longer lines cannot be the one looked for.
const NAME: &[u8] = b"content-length:";

impl<S> SingleLength<S> {
    pub fn new(stream: S) -> Self {
        Self { stream, line: Vec::new(), lengths: 0, done: false }
    }

    fn look_at(&mut self, bytes: &[u8]) -> io::Result<()> {
        for byte in bytes {
            if self.done {
                break;
            }
            if *byte != b'\n' {
                if self.line.len() < NAME.len() {
                    self.line.push(byte.to_ascii_lowercase());
                }
                continue;
            }
            self.lengths += usize::from(self.line == NAME);
            self.done = self.line.is_empty() || self.line == b"\r";
            self.line.clear();
        }
        if self.lengths > 1 { Err(io::ErrorKind::InvalidData.into()) } else { Ok(()) }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SingleLength<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buffer))?;
        Poll::Ready(self.look_at(&buffer.filled()[before..]))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SingleLength<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepted(text: &str) -> bool {
        let mut whole = SingleLength::new(());
        let mut pieces = SingleLength::new(());
        let one_by_one = text.bytes().all(|byte| pieces.look_at(&[byte]).is_ok());
        assert_eq!(whole.look_at(text.as_bytes()).is_ok(), one_by_one);
        one_by_one
    }

    #[test]
    fn a_second_length_is_refused_wherever_it_is_cut() {
        assert!(!accepted("POST / HTTP/1.1\r\nContent-Length: 2\r\ncontent-LENGTH: 2\r\n\r\n{}"));
        assert!(accepted("POST / HTTP/1.1\r\nContent-Length: 2\r\nX-Content-Length: 2\r\n\r\n{}"));
        assert!(accepted("POST / HTTP/1.1\r\nContent-Length: 40\r\n\r\ncontent-length: 1\ncontent-length: 1\n"));
    }
}
