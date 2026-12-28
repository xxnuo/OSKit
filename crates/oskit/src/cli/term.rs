//! Host terminal raw mode guard, `SIGWINCH` window-resize forwarding, and interactive stream pump.

use std::future::Future;
use std::io::{self, Write};

use anyhow::Result;
use oskit_client::{HijackedStream, StreamType};
use tokio::io::AsyncReadExt;

/// RAII guard restoring host terminal attributes on drop.
pub struct RawTerminalGuard {
    #[cfg(unix)]
    orig: Option<libc::termios>,
}

impl RawTerminalGuard {
    pub fn enter_if_tty(enable: bool) -> Self {
        #[cfg(unix)]
        {
            if !enable || !stdin_is_tty() {
                return Self { orig: None };
            }
            unsafe {
                let mut orig: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(libc::STDIN_FILENO, &mut orig) != 0 {
                    return Self { orig: None };
                }
                let mut raw = orig;
                libc::cfmakeraw(&mut raw);
                if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) != 0 {
                    return Self { orig: None };
                }
                Self { orig: Some(orig) }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = enable;
            Self {}
        }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(ref orig) = self.orig {
            unsafe {
                let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, orig);
            }
        }
    }
}

pub fn stdin_is_tty() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub fn query_terminal_size() -> Option<(u16, u16)> {
    #[cfg(unix)]
    {
        unsafe {
            let mut ws: libc::winsize = std::mem::zeroed();
            for fd in [libc::STDOUT_FILENO, libc::STDIN_FILENO, libc::STDERR_FILENO] {
                if libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) == 0
                    && ws.ws_col > 0
                    && ws.ws_row > 0
                {
                    return Some((ws.ws_col, ws.ws_row));
                }
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Bridges a [`HijackedStream`] to local stdin/stdout/stderr with optional raw TTY mode and
/// `SIGWINCH` terminal resize forwarding.
pub async fn pump_interactive_stream<F, Fut>(
    stream: HijackedStream,
    forward_stdin: bool,
    tty: bool,
    on_resize: F,
) -> Result<()>
where
    F: Fn(u16, u16) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let _raw_guard = RawTerminalGuard::enter_if_tty(forward_stdin && tty);

    if tty
        && let Some((cols, rows)) = query_terminal_size()
    {
        on_resize(cols, rows).await;
    }

    #[cfg(unix)]
    let resize_task = if tty && stdin_is_tty() {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sig) = signal(SignalKind::window_change()) {
            Some(tokio::spawn(async move {
                while sig.recv().await.is_some() {
                    if let Some((cols, rows)) = query_terminal_size() {
                        on_resize(cols, rows).await;
                    }
                }
            }))
        } else {
            None
        }
    } else {
        None
    };

    let (mut reader, mut writer) = stream.into_mux_split();

    let stdin_task = if forward_stdin {
        Some(tokio::spawn(async move {
            let mut stdin = tokio::io::stdin();
            let mut buf = [0u8; 4096];
            loop {
                match stdin.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        if !tty {
                            let _ = writer.shutdown().await;
                        }
                        break;
                    }
                    Ok(n) => {
                        if writer.write_stdin(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }))
    } else {
        None
    };

    while let Some(frame) = reader.next_frame().await? {
        match frame.stream {
            StreamType::Stderr if !tty => {
                let mut err = io::stderr().lock();
                let _ = err.write_all(&frame.data);
                let _ = err.flush();
            }
            _ => {
                let mut out = io::stdout().lock();
                let _ = out.write_all(&frame.data);
                let _ = out.flush();
            }
        }
    }

    if let Some(t) = stdin_task {
        t.abort();
    }
    #[cfg(unix)]
    if let Some(rt) = resize_task {
        rt.abort();
    }
    Ok(())
}
