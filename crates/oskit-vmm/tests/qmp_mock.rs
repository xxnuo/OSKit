use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use oskit_store::{
    AioBackend, DiskAttachment, DiskCacheConfig, DiskCachePolicy, DiskFormat, ROOT_IOTHREAD_ID,
};
use oskit_vmm::{QmpClient, QmpError, QmpEvent};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixListener;

fn test_tmp_dir(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");
    let base = root
        .join(".tmp/test-vmm")
        .join(name)
        .join(format!("{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create .tmp/test-vmm dir");
    base
}

#[cfg(unix)]
#[tokio::test]
async fn qmp_client_unix_handshake_events_migration_and_blockdev_reopen() {
    let dir = test_tmp_dir("qmp-mock");
    let sock_path = dir.join("qmp.sock");
    let vmstate_out = dir.join("vmstate.bin");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let vmstate_out_srv = vmstate_out.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = stream.into_split();
        let mut reader = BufReader::new(rd);

        wr.write_all(
            b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":2,\"micro\":0},\"package\":\"oskit\"},\"capabilities\":[\"oob\"]}}\n",
        )
        .await
        .unwrap();

        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            let req: Value = serde_json::from_str(&line).unwrap();
            let cmd = req["execute"].as_str().unwrap();
            let id = req.get("id").cloned().unwrap_or(Value::Null);

            match cmd {
                "qmp_capabilities" => {
                    wr.write_all(format!("{}\n", json!({ "return": {}, "id": id })).as_bytes())
                        .await
                        .unwrap();
                }
                "query-status" => {
                    wr.write_all(
                        format!(
                            "{}\n",
                            json!({
                                "return": { "running": false, "singlestep": false, "status": "paused" },
                                "id": id
                            })
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                }
                "stop" => {
                    wr.write_all(b"{\"event\":\"STOP\",\"timestamp\":{\"seconds\":1,\"microseconds\":0}}\n")
                        .await
                        .unwrap();
                    wr.write_all(format!("{}\n", json!({ "return": {}, "id": id })).as_bytes())
                        .await
                        .unwrap();
                }
                "cont" => {
                    wr.write_all(b"{\"event\":\"RESUME\",\"timestamp\":{\"seconds\":2,\"microseconds\":0}}\n")
                        .await
                        .unwrap();
                    wr.write_all(format!("{}\n", json!({ "return": {}, "id": id })).as_bytes())
                        .await
                        .unwrap();
                }
                "migrate-set-capabilities" => {
                    let caps = &req["arguments"]["capabilities"];
                    assert_eq!(caps[0]["capability"], "x-ignore-shared");
                    assert_eq!(caps[0]["state"], true);
                    wr.write_all(format!("{}\n", json!({ "return": {}, "id": id })).as_bytes())
                        .await
                        .unwrap();
                }
                "migrate" => {
                    let uri = req["arguments"]["uri"].as_str().unwrap();
                    assert_eq!(uri, format!("file:{}", vmstate_out_srv.display()));
                    fs::write(&vmstate_out_srv, b"mock-vmstate").unwrap();
                    wr.write_all(format!("{}\n", json!({ "return": {}, "id": id })).as_bytes())
                        .await
                        .unwrap();
                    wr.write_all(
                        b"{\"event\":\"MIGRATION\",\"data\":{\"status\":\"active\"}}\n",
                    )
                    .await
                    .unwrap();
                    wr.write_all(
                        b"{\"event\":\"MIGRATION\",\"data\":{\"status\":\"completed\"}}\n",
                    )
                    .await
                    .unwrap();
                }
                "query-migrate" => {
                    wr.write_all(
                        format!(
                            "{}\n",
                            json!({ "return": { "status": "completed" }, "id": id })
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                }
                "migrate-incoming" => {
                    wr.write_all(format!("{}\n", json!({ "return": {}, "id": id })).as_bytes())
                        .await
                        .unwrap();
                    wr.write_all(
                        b"{\"event\":\"MIGRATION\",\"data\":{\"status\":\"completed\"}}\n",
                    )
                    .await
                    .unwrap();
                }
                "blockdev-add" => {
                    assert_eq!(req["arguments"]["node-name"], "inst-root");
                    wr.write_all(format!("{}\n", json!({ "return": {}, "id": id })).as_bytes())
                        .await
                        .unwrap();
                }
                "blockdev-reopen" => {
                    let opts = &req["arguments"]["options"];
                    assert_eq!(opts[0]["node-name"], "slot0");
                    assert_eq!(opts[0]["driver"], "raw");
                    wr.write_all(format!("{}\n", json!({ "return": {}, "id": id })).as_bytes())
                        .await
                        .unwrap();
                }
                "blockdev-del" => {
                    let node = req["arguments"]["node-name"].as_str().unwrap();
                    if node == "busy-node" {
                        wr.write_all(
                            format!(
                                "{}\n",
                                json!({
                                    "error": { "class": "GenericError", "desc": "Node busy" },
                                    "id": id
                                })
                            )
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                    } else {
                        wr.write_all(
                            format!("{}\n", json!({ "return": {}, "id": id })).as_bytes(),
                        )
                        .await
                        .unwrap();
                    }
                }
                "quit" => {
                    wr.write_all(
                        b"{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":false,\"reason\":\"host-qmp-quit\"}}\n",
                    )
                    .await
                    .unwrap();
                    wr.write_all(format!("{}\n", json!({ "return": {}, "id": id })).as_bytes())
                        .await
                        .unwrap();
                    break;
                }
                other => panic!("unexpected QMP command: {other}"),
            }
        }
    });

    let client = QmpClient::connect_unix(&sock_path, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(client.version().to_string(), "11.2.0");

    let mut events = client.subscribe_events();

    client.stop().await.unwrap();
    let st = client.query_status().await.unwrap();
    assert!(!st.running);
    assert_eq!(st.status, "paused");

    client
        .set_migration_capabilities(&[("x-ignore-shared", true)])
        .await
        .unwrap();
    client.migrate_to_file(&vmstate_out).await.unwrap();
    assert_eq!(fs::read(&vmstate_out).unwrap(), b"mock-vmstate");

    client.migrate_incoming_file(&vmstate_out).await.unwrap();

    let disk = DiskAttachment {
        path: dir.join("root.raw"),
        format: DiskFormat::Raw,
        backing_path: None,
        virtual_size_bytes: 64 * 1024 * 1024,
        iothread_id: ROOT_IOTHREAD_ID.to_string(),
        num_queues: 4,
        queue_size: 256,
        aio: AioBackend::Threads,
        cache_policy: DiskCachePolicy::EphemeralUnsafe,
        cache_config: DiskCacheConfig::for_target(false, DiskCachePolicy::EphemeralUnsafe),
        readonly: false,
        serial: "oskit-slot-00".to_string(),
        write_cache: true,
        reflink_used: true,
    };
    client
        .attach_disk_to_slot(0, &disk, "inst-root")
        .await
        .unwrap();
    client
        .detach_slot_to_null(0, Some("inst-root"))
        .await
        .unwrap();

    let err = client.blockdev_del("busy-node").await.unwrap_err();
    match err {
        QmpError::Command { class, desc } => {
            assert_eq!(class, "GenericError");
            assert_eq!(desc, "Node busy");
        }
        other => panic!("expected QmpError::Command, got {other:?}"),
    }

    client.cont().await.unwrap();
    client.quit().await.unwrap();
    server.await.unwrap();

    let mut seen_stop = false;
    let mut seen_resume = false;
    let mut seen_migration = false;
    let mut seen_shutdown = false;
    while let Ok(ev) = events.try_recv() {
        match ev {
            QmpEvent::Stop => seen_stop = true,
            QmpEvent::Resume => seen_resume = true,
            QmpEvent::Migration { status } if status == "completed" => seen_migration = true,
            QmpEvent::Shutdown { reason, .. } => {
                assert_eq!(reason.as_deref(), Some("host-qmp-quit"));
                seen_shutdown = true;
            }
            _ => {}
        }
    }
    assert!(seen_stop && seen_resume && seen_migration && seen_shutdown);

    let _ = fs::remove_dir_all(&dir);
}
