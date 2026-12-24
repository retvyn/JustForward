mod ebpf_sockmap;
mod epoll_proxy;
mod guard;
mod inspect;
mod protocol;
mod proxy_proto;
mod ratelimit;
mod simd;
mod sys;
#[cfg(test)]
mod tests;

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use guard::{EventEmitter, GuardManager};
use protocol::{format_ack, format_stats, parse_command, Command};
use sys::{StdioPipeReader, WakePipe};

const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;
const STDIO_RAW_LINE_INIT_CAP: usize = 4096;
const STDIO_RAW_LINE_SHRINK_THRESHOLD: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoundedLine {
    Eof,
    Line,
    TooLong,
}

pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLine> {
    buf.clear();
    let mut overflow = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return if overflow {
                Ok(BoundedLine::TooLong)
            } else if buf.is_empty() {
                Ok(BoundedLine::Eof)
            } else {
                Ok(BoundedLine::Line)
            };
        }
        let nl = simd::find_byte(available, b'\n');
        let consume_len = match nl {
            Some(pos) => pos + 1,
            None => available.len(),
        };
        let content_len = nl.unwrap_or(available.len());
        if !overflow {
            if buf.len().saturating_add(content_len) > max_bytes {
                overflow = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&available[..content_len]);
            }
        }
        reader.consume(consume_len);
        if nl.is_some() {
            return Ok(if overflow { BoundedLine::TooLong } else { BoundedLine::Line });
        }
    }
}

pub(crate) fn write_ndjson_bytes<W: Write>(out: &mut W, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        match out.write(data) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "stdout write zero")),
            Ok(w) => data = &data[w..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    loop {
        match out.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

pub(crate) fn make_stdio_emitter<W: Write + Send + 'static>(
    writer: W,
    stdout_broken: Arc<AtomicBool>,
    wake: Option<Arc<WakePipe>>,
) -> EventEmitter {
    let out = Arc::new(Mutex::new(writer));
    Arc::new(move |mut line: String| {
        if stdout_broken.load(Ordering::Acquire) {
            return;
        }
        if !line.ends_with('\n') {
            line.push('\n');
        }
        let mut guard = ratelimit::lock_unpoison(&out);
        if stdout_broken.load(Ordering::Acquire) {
            return;
        }
        if write_ndjson_bytes(&mut *guard, line.as_bytes()).is_err() {
            stdout_broken.store(true, Ordering::Release);
            if let Some(ref w) = wake {
                w.wake();
            }
        }
    })
}

#[cfg(test)]
pub(crate) fn run_stdio_loop_with_limit<R: BufRead>(
    reader: R,
    guards: &mut GuardManager,
    emit_line: &EventEmitter,
    max_line_bytes: usize,
) {
    let broken = AtomicBool::new(false);
    run_stdio_loop_with_limit_and_stop(reader, guards, emit_line, max_line_bytes, &broken);
}

pub(crate) fn run_stdio_loop_with_limit_and_stop<R: BufRead>(
    mut reader: R,
    guards: &mut GuardManager,
    emit_line: &EventEmitter,
    max_line_bytes: usize,
    stdout_broken: &AtomicBool,
) {
    let mut active_guards: Vec<String> = Vec::new();
    let mut raw_line = Vec::with_capacity(STDIO_RAW_LINE_INIT_CAP);
    let mut stopped = false;
    loop {
        if raw_line.capacity() > STDIO_RAW_LINE_SHRINK_THRESHOLD {
            raw_line = Vec::with_capacity(STDIO_RAW_LINE_INIT_CAP);
        }
        if stdout_broken.load(Ordering::Acquire) {
            break;
        }
        match read_bounded_line(&mut reader, &mut raw_line, max_line_bytes) {
            Ok(BoundedLine::Eof) | Err(_) => break,
            Ok(BoundedLine::TooLong) => {
                (emit_line)(format_ack(0, false, &active_guards, Some("command line too large")));
                if stdout_broken.load(Ordering::Acquire) {
                    break;
                }
                continue;
            }
            Ok(BoundedLine::Line) => {}
        }
        if stdout_broken.load(Ordering::Acquire) {
            break;
        }
        let Ok(line) = std::str::from_utf8(&raw_line) else {
            (emit_line)(format_ack(0, false, &active_guards, Some("invalid utf8 command line")));
            if stdout_broken.load(Ordering::Acquire) {
                break;
            }
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut should_exit = false;
        match parse_command(trimmed) {
            Ok(Command::Apply { id, guards: specs }) => {
                let (active, err) = guards.apply(specs);
                active_guards = active;
                (emit_line)(format_ack(id, err.is_none(), &active_guards, err.as_deref()));
            }
            Ok(Command::Ping { id }) => {
                (emit_line)(format_ack(id, true, &active_guards, None));
            }
            Ok(Command::Snapshot { id }) => {
                let stats = guards.snapshot();
                (emit_line)(format_stats(id, &stats));
            }
            Ok(Command::Shutdown { id }) => {
                guards.stop_all();
                stopped = true;
                (emit_line)(format_ack(id, true, &[], None));
                should_exit = true;
            }
            Err(e) => (emit_line)(format_ack(0, false, &active_guards, Some(&e))),
        }
        if should_exit || stdout_broken.load(Ordering::Acquire) {
            break;
        }
    }
    if !stopped {
        guards.stop_all();
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-v") {
        println!("justforward-dataplane {}", VERSION);
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("Usage: justforward-dataplane [--stdio | --version]");
        return;
    }
    if !args.iter().any(|a| a == "--stdio") {
        eprintln!("Usage: justforward-dataplane [--stdio | --version]");
        std::process::exit(2);
    }

    let stdout_broken = Arc::new(AtomicBool::new(false));
    let stdio_wake = WakePipe::new().ok().map(Arc::new);
    let emit_line = make_stdio_emitter(io::stdout(), Arc::clone(&stdout_broken), stdio_wake.clone());

    let mut guards = GuardManager::new(emit_line.clone());
    if let Some(wake) = stdio_wake {
        let stdin_fd = io::stdin().as_raw_fd();
        let stdout_fd = io::stdout().as_raw_fd();
        let reader = BufReader::new(StdioPipeReader::new(
            stdin_fd,
            stdout_fd,
            Arc::clone(&stdout_broken),
            wake,
        ));
        run_stdio_loop_with_limit_and_stop(
            reader,
            &mut guards,
            &emit_line,
            MAX_STDIO_LINE_BYTES,
            &stdout_broken,
        );
    } else {
        run_stdio_loop_with_limit_and_stop(
            io::stdin().lock(),
            &mut guards,
            &emit_line,
            MAX_STDIO_LINE_BYTES,
            &stdout_broken,
        );
    }
}
