//! A signal that asks this process to stop is never missed.
//!
//! This file holds a single test because it sends signals to its own
//! process.
#![cfg(feature = "exec")]

use locket::events::cancel_on_signal;
use nix::sys::signal::{Signal, raise};
use std::time::Duration;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const PATIENCE: Duration = Duration::from_secs(5);

#[tokio::test]
async fn a_signal_counts_even_if_nobody_waits_for_it_yet() {
    let (interactive, service) = (CancellationToken::new(), CancellationToken::new());
    cancel_on_signal(interactive.clone(), true);
    cancel_on_signal(service.clone(), false);

    raise(Signal::SIGINT).unwrap();
    let stopped = timeout(PATIENCE, service.cancelled()).await;
    assert!(stopped.is_ok(), "SIGINT stops a service");
    assert!(!interactive.is_cancelled(), "SIGINT is for the child");

    raise(Signal::SIGTERM).unwrap();
    let stopped = timeout(PATIENCE, interactive.cancelled()).await;
    assert!(stopped.is_ok(), "SIGTERM stops an interactive run");
}
