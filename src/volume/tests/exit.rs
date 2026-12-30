//! What becomes of Docker's calls when the plugin is asked to stop.

use super::*;
use crate::volume::serve;
use crate::volume::service::DockerPluginService;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

async fn call(docker: &mut UnixStream, call: &str, body: serde_json::Value) -> io::Result<String> {
    let body = body.to_string();
    let length = body.len();
    let request = format!(
        "POST /VolumeDriver.{call} HTTP/1.1\r\nHost: plugin\r\nContent-Length: {length}\r\n\r\n{body}"
    );
    docker.write_all(request.as_bytes()).await?;

    let mut answer = [0; 1024];
    let read = docker.read(&mut answer).await?;
    Ok(String::from_utf8_lossy(&answer[..read]).into_owned())
}

#[tokio::test]
async fn running_calls_finish_and_later_ones_find_nobody() {
    let host = Host::new();
    let service = DockerPluginService::new(Arc::new(host.start().await));
    let socket = host.fx.root().join("plugin.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let stop = CancellationToken::new();
    let server = tokio::spawn(serve(listener, service, stop.clone().cancelled_owned()));

    let create =
        |name| serde_json::json!({ "Name": name, "Opts": { "secret.key": "{{ test:key }}" } });
    let [mut idle, mut busy, _unused] = [
        UnixStream::connect(&socket).await.unwrap(),
        UnixStream::connect(&socket).await.unwrap(),
        UnixStream::connect(&socket).await.unwrap(),
    ];
    let created = call(&mut idle, "Create", create("app")).await.unwrap();
    assert!(created.ends_with("{}"), "{created}");

    host.providers.stalled.store(true, Ordering::SeqCst);
    let mount = serde_json::json!({ "Name": "app", "ID": mount_id().as_str() });
    let mounting = tokio::spawn(async move { call(&mut busy, "Mount", mount).await });
    while !host.mounter.holds(&host.mountpoint("app")) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    stop.cancel();
    while UnixStream::connect(&socket).await.is_ok() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let late = call(&mut idle, "Create", create("late"));
    let late = tokio::time::timeout(Duration::from_secs(2), late).await;
    let late = late.expect("the idle connection is closed");
    assert_eq!(late.unwrap_or_default(), "", "nobody answers");
    assert!(!server.is_finished());

    host.providers.stalled.store(false, Ordering::SeqCst);
    let mounted = mounting.await.unwrap().unwrap();
    assert!(
        mounted.contains(host.mountpoint("app").to_str().unwrap()),
        "{mounted}"
    );
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("a connection that was never used does not hold up the exit")
        .unwrap();
}
