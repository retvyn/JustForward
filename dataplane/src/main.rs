mod guard;
mod inspect;
mod protocol;
mod proxy_proto;
mod ratelimit;
mod sys;
#[cfg(test)]
mod tests;

use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};

use guard::GuardManager;
use protocol::{format_ack, format_stats, parse_command, Command};

const VERSION: &str = env!("CARGO_PKG_VERSION");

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

    let stdout_lock = Arc::new(Mutex::new(io::stdout()));
    let emit_line = {
        let out = stdout_lock.clone();
        Arc::new(move |line: String| {
            let mut guard = ratelimit::lock_unpoison(&out);
            let _ = writeln!(guard, "{}", line);
            let _ = guard.flush();
        })
    };

    let mut guards = GuardManager::new(emit_line.clone());
    let mut active_guards: Vec<String> = Vec::new();

    for line_res in io::stdin().lock().lines() {
        let Ok(line) = line_res else { break; };
        let trimmed = line.trim();
        if trimmed.is_empty() { continue; }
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
                (emit_line)(format_ack(id, true, &[], None));
                break;
            }
            Err(e) => (emit_line)(format_ack(0, false, &active_guards, Some(&e))),
        }
    }
    guards.stop_all();
}
