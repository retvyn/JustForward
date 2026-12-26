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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::undocumented_unsafe_blocks)]
mod tests;

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use guard::{EventEmitter, GuardManager};
use protocol::{extract_request_id, format_ack, format_stats, parse_command, Command};
use sys::{StdioPipeReader, WakePipe};

const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;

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
            return Ok(if overflow {
                BoundedLine::TooLong
            } else if buf.is_empty() {
                BoundedLine::Eof
            } else {
                BoundedLine::Line
            });
        }
        let nl = simd::find_byte(available, b'\n');
        let content_len = nl.unwrap_or(available.len());
        if !overflow {
            if buf.len().saturating_add(content_len) > max_bytes {
                overflow = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&available[..content_len]);
            }
        }
        let consume_len = nl.map_or(available.len(), |p| p + 1);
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
    while let Err(e) = out.flush() {
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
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
        if !stdout_broken.load(Ordering::Acquire) && write_ndjson_bytes(&mut *guard, line.as_bytes()).is_err() {
            stdout_broken.store(true, Ordering::Release);
            if let Some(ref w) = wake {
                w.wake();
            }
        }
    })
}

pub(crate) fn run_stdio_loop_with_limit_and_stop<R: BufRead>(
    mut reader: R,
    guards: &mut GuardManager,
    emit_line: &EventEmitter,
    max_line_bytes: usize,
    stdout_broken: &AtomicBool,
) {
    let (mut active_guards, mut raw_line, mut stopped) = (Vec::new(), Vec::with_capacity(4096), false);
    while !stdout_broken.load(Ordering::Acquire) {
        if raw_line.capacity() > 64 * 1024 {
            raw_line = Vec::with_capacity(4096);
        }
        match read_bounded_line(&mut reader, &mut raw_line, max_line_bytes) {
            Ok(BoundedLine::Eof) | Err(_) => break,
            Ok(BoundedLine::TooLong) => {
                emit_line(format_ack(0, false, &active_guards, Some("command line too large")));
                continue;
            }
            Ok(BoundedLine::Line) => {}
        }
        if stdout_broken.load(Ordering::Acquire) {
            break;
        }
        let Ok(line) = std::str::from_utf8(&raw_line) else {
            emit_line(format_ack(0, false, &active_guards, Some("invalid utf8 command line")));
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_command(trimmed) {
            Ok(Command::Apply { id, guards: specs }) => {
                let (active, err) = guards.apply(specs);
                active_guards = active;
                emit_line(format_ack(id, err.is_none(), &active_guards, err.as_deref()));
            }
            Ok(Command::Ping { id }) => emit_line(format_ack(id, true, &active_guards, None)),
            Ok(Command::Snapshot { id }) => emit_line(format_stats(id, &guards.snapshot())),
            Ok(Command::Shutdown { id }) => {
                guards.stop_all();
                stopped = true;
                emit_line(format_ack(id, true, &[], None));
                break;
            }
            Err(e) => emit_line(format_ack(extract_request_id(trimmed), false, &active_guards, Some(&e))),
        }
    }
    if !stopped {
        guards.stop_all();
    }
}

fn main() {
    let (mut stdio, mut version, mut help) = (false, false, false);
    for a in std::env::args().skip(1) {
        match a.as_str() {
            "--version" | "-v" => version = true,
            "--help" | "-h" => help = true,
            "--stdio" => stdio = true,
            _ => {}
        }
    }
    if version {
        return println!("justforward-dataplane {}", VERSION);
    }
    if help || !stdio {
        let usage = "Usage: justforward-dataplane [--stdio | --version]";
        if help {
            return println!("{}", usage);
        }
        eprintln!("{}", usage);
        std::process::exit(2);
    }
    let (stdout_broken, stdio_wake) = (Arc::new(AtomicBool::new(false)), WakePipe::new().ok().map(Arc::new));
    let emit_line = make_stdio_emitter(io::stdout(), stdout_broken.clone(), stdio_wake.clone());
    let mut guards = GuardManager::new(emit_line.clone());
    if let Some(wake) = stdio_wake {
        let reader = BufReader::new(StdioPipeReader::new(
            io::stdin().as_raw_fd(),
            io::stdout().as_raw_fd(),
            stdout_broken.clone(),
            wake,
        ));
        run_stdio_loop_with_limit_and_stop(reader, &mut guards, &emit_line, MAX_STDIO_LINE_BYTES, &stdout_broken);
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
