//! Registers process stop notifications before the worker advertises readiness.

#![expect(
    clippy::integer_division_remainder_used,
    reason = "tokio::select! uses remainder in generated polling code"
)]

use std::{future::Future, io};

#[cfg(unix)]
pub fn listen() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            biased;
            _ = terminate.recv() => (),
            _ = interrupt.recv() => (),
        }
    })
}

#[cfg(windows)]
pub fn listen() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::windows::{ctrl_break, ctrl_c};
    let mut interrupt = ctrl_c()?;
    let mut stop = ctrl_break()?;
    Ok(async move {
        tokio::select! {
            biased;
            _ = interrupt.recv() => (),
            _ = stop.recv() => (),
        }
    })
}
