use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use oskit_agent::{parse_args, run_agent_loop};

fn main() -> ExitCode {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("oskit-agent: {e}");
            return ExitCode::from(2);
        }
    };

    #[cfg(windows)]
    if cfg.service {
        return match oskit_agent::platform::run_windows_service(cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("oskit-agent: service error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let stop = Arc::new(AtomicBool::new(false));
    match run_agent_loop(&cfg, &stop) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oskit-agent: {e}");
            ExitCode::FAILURE
        }
    }
}
