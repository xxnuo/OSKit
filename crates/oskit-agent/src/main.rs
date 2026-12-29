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
    {
        if cfg.service {
            return match oskit_agent::platform::run_windows_service(cfg) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("oskit-agent: service error: {e}");
                    ExitCode::FAILURE
                }
            };
        }
        if cfg.tcp_addr.is_none() && cfg.unix_socket.is_none() && !cfg.once {
            match oskit_agent::platform::try_run_windows_service_auto(cfg.clone()) {
                Ok(true) => return ExitCode::SUCCESS,
                Ok(false) => {}
                Err(e) => {
                    eprintln!("oskit-agent: service error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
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
