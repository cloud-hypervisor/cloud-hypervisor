// Copyright © 2021 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::VecDeque;
use std::io::Write;
use std::io::{self};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

mod socket;
pub use socket::SocketConsole;

const MAX_BUFFER_SIZE: usize = 1 << 20;

// Circular buffer implementation for serial output.
// Read from head; push to tail
pub struct SerialBuffer {
    buffer: VecDeque<u8>,
    out: Box<dyn Write + Send>,
    write_out: Arc<AtomicBool>,
}

impl SerialBuffer {
    pub fn new(out: Box<dyn Write + Send>, write_out: Arc<AtomicBool>) -> Self {
        Self {
            buffer: VecDeque::new(),
            out,
            write_out,
        }
    }

    fn fill_buffer(&mut self, buf: &[u8]) {
        if buf.len() >= MAX_BUFFER_SIZE {
            let offset = buf.len() - MAX_BUFFER_SIZE;
            self.buffer = VecDeque::from(buf[offset..].to_vec());
            return;
        }

        let num_allowed_bytes = MAX_BUFFER_SIZE - buf.len();
        if self.buffer.len() > num_allowed_bytes {
            let num_bytes_to_remove = self.buffer.len() - num_allowed_bytes;
            self.buffer.drain(..num_bytes_to_remove);
        }

        self.buffer.extend(buf);
    }

    /// Replaces the downstream writer, leaving any buffered bytes intact.
    pub fn set_out(&mut self, out: Box<dyn Write + Send>) {
        self.out = out;
    }
}

impl Write for SerialBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // Simply fill the buffer if we're not allowed to write to the out
        // device.
        if !self.write_out.load(Ordering::Acquire) {
            self.fill_buffer(data);
            return Ok(data.len());
        }

        // In case we're allowed to write to the out device, we flush the
        // content of the buffer.
        self.flush()?;

        // If after flushing the buffer, it's still not empty, that means
        // only a subset of the bytes was written and we should fill the buffer
        // with what's coming from the serial.
        if !self.buffer.is_empty() {
            self.fill_buffer(data);
            return Ok(data.len());
        }

        // First try writing directly to the output device; if that fails,
        // buffer the data in memory for later.
        let mut offset = 0;
        while offset < data.len() {
            match self.out.write(&data[offset..]) {
                Ok(0) => {
                    self.fill_buffer(&data[offset..]);
                    break;
                }
                Ok(written) => {
                    offset += written;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.fill_buffer(&data[offset..]);
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        // Make sure we flush anything that might have been written to the
        // out device.
        self.out.flush()?;

        Ok(data.len())
    }

    // This function flushes the content of the buffer to the out device if
    // it is allowed to, otherwise this is a no-op.
    fn flush(&mut self) -> io::Result<()> {
        if !self.write_out.load(Ordering::Acquire) {
            return Ok(());
        }

        while !self.buffer.is_empty() {
            let (front, _) = self.buffer.as_slices();
            match self.out.write(front) {
                Ok(0) => break,
                Ok(written) => {
                    self.buffer.drain(..written);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // Keep the rest for the next flush
                Err(_) => break,
            }
        }
        self.out.flush()
    }
}

/// Duplicates writes and flushes to two sinks, even if one fails.
pub struct TeeWriter {
    first: Box<dyn Write + Send>,
    second: Box<dyn Write + Send>,
}

impl TeeWriter {
    pub fn new(
        first: Box<dyn Write + Send>,
        second: Box<dyn Write + Send>,
    ) -> Self {
        Self { first, second }
    }

    pub fn combine(
        first: Option<Box<dyn Write + Send>>,
        second: Option<Box<dyn Write + Send>>,
    ) -> Option<Box<dyn Write + Send>> {
        match (first, second) {
            (Some(first), Some(second)) => {
                Some(Box::new(Self::new(first, second)))
            }
            (Some(sink), None) | (None, Some(sink)) => Some(sink),
            (None, None) => None,
        }
    }
}

impl Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let first_res = self.first.write_all(buf);
        let second_res = self.second.write_all(buf);
        first_res.and(second_res).map(|()| buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let first_res = self.first.flush();
        let second_res = self.second.flush();
        first_res.and(second_res)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::io::{self};
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;

    use super::SerialBuffer;
    use super::TeeWriter;

    // A writer that appends into a shared Vec so tests can inspect what the
    // buffer wrote through to its downstream sink.
    #[derive(Clone)]
    struct TestSink(Arc<Mutex<Vec<u8>>>);

    impl TestSink {
        fn new() -> Self {
            TestSink(Arc::new(Mutex::new(Vec::new())))
        }
        fn taken(&self) -> Vec<u8> {
            self.0.lock().unwrap().clone()
        }
    }

    impl Write for TestSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // With no client attached (write_out == false) output is retained in the
    // ring and replayed in order once a client connects (set_out + write_out).
    #[test]
    fn accumulates_while_detached_then_replays_on_connect() {
        let write_out = Arc::new(AtomicBool::new(false));
        let mut buf =
            SerialBuffer::new(Box::new(io::sink()), Arc::clone(&write_out));

        buf.write_all(b"boot: hello\n").unwrap();
        buf.write_all(b"login: ").unwrap();

        let sink = TestSink::new();
        buf.set_out(Box::new(sink.clone()));
        write_out.store(true, Ordering::Release);
        buf.flush().unwrap();

        assert_eq!(sink.taken(), b"boot: hello\nlogin: ");
    }

    // Output produced while no client is attached is buffered and delivered to
    // the next client to connect; bytes already drained by a previous client
    // are not resent.
    #[test]
    fn output_while_detached_goes_to_next_client() {
        let write_out = Arc::new(AtomicBool::new(false));
        let mut buf =
            SerialBuffer::new(Box::new(io::sink()), Arc::clone(&write_out));

        // First client: connects, drains "early\n", then disconnects.
        let first = TestSink::new();
        buf.set_out(Box::new(first.clone()));
        write_out.store(true, Ordering::Release);
        buf.write_all(b"early\n").unwrap();
        assert_eq!(first.taken(), b"early\n");

        // Disconnect: detach to a discarding sink, keep accumulating.
        write_out.store(false, Ordering::Release);
        buf.set_out(Box::new(io::sink()));
        buf.write_all(b"while-away\n").unwrap();

        // Second client: receives what was produced while no one was attached.
        let second = TestSink::new();
        buf.set_out(Box::new(second.clone()));
        write_out.store(true, Ordering::Release);
        buf.flush().unwrap();
        assert_eq!(second.taken(), b"while-away\n");
    }

    // Bytes are delivered once: a second client connecting after the first
    // already drained the backlog, with no new output in between, gets nothing.
    #[test]
    fn drained_bytes_are_not_resent_to_a_second_client() {
        let write_out = Arc::new(AtomicBool::new(false));
        let mut buf =
            SerialBuffer::new(Box::new(io::sink()), Arc::clone(&write_out));

        buf.write_all(b"boot log\n").unwrap();

        // First client drains the backlog.
        let first = TestSink::new();
        buf.set_out(Box::new(first.clone()));
        write_out.store(true, Ordering::Release);
        buf.flush().unwrap();
        assert_eq!(first.taken(), b"boot log\n");

        // First disconnects; no new output is produced while detached.
        write_out.store(false, Ordering::Release);
        buf.set_out(Box::new(io::sink()));

        // Second client connects: nothing left to deliver.
        let second = TestSink::new();
        buf.set_out(Box::new(second.clone()));
        write_out.store(true, Ordering::Release);
        buf.flush().unwrap();
        assert!(second.taken().is_empty());
    }

    struct FailingSink;

    impl Write for FailingSink {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    #[test]
    fn tee_writer_duplicates_to_both_sinks() {
        let first = TestSink::new();
        let second = TestSink::new();
        let mut tee =
            TeeWriter::new(Box::new(first.clone()), Box::new(second.clone()));

        tee.write_all(b"hello console\n").unwrap();
        tee.flush().unwrap();

        assert_eq!(first.taken(), b"hello console\n");
        assert_eq!(second.taken(), b"hello console\n");
    }

    #[test]
    fn tee_writer_writes_second_even_when_first_fails() {
        let second = TestSink::new();
        let mut tee =
            TeeWriter::new(Box::new(FailingSink), Box::new(second.clone()));

        assert_eq!(
            tee.write_all(b"still logged").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(second.taken(), b"still logged");
    }

    #[test]
    fn tee_writer_writes_first_even_when_second_fails() {
        let first = TestSink::new();
        let mut tee =
            TeeWriter::new(Box::new(first.clone()), Box::new(FailingSink));

        assert_eq!(
            tee.write_all(b"still primary").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(first.taken(), b"still primary");
    }

    #[test]
    fn tee_writer_combine() {
        assert!(TeeWriter::combine(None, None).is_none());

        let only = TestSink::new();
        let mut single =
            TeeWriter::combine(Some(Box::new(only.clone())), None).unwrap();
        single.write_all(b"one").unwrap();
        assert_eq!(only.taken(), b"one");

        let only_second = TestSink::new();
        let mut single_second =
            TeeWriter::combine(None, Some(Box::new(only_second.clone())))
                .unwrap();
        single_second.write_all(b"two").unwrap();
        assert_eq!(only_second.taken(), b"two");

        let first = TestSink::new();
        let second = TestSink::new();
        let mut both = TeeWriter::combine(
            Some(Box::new(first.clone())),
            Some(Box::new(second.clone())),
        )
        .unwrap();
        both.write_all(b"both").unwrap();
        assert_eq!(first.taken(), b"both");
        assert_eq!(second.taken(), b"both");
    }
}
