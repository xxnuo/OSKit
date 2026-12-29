use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::Parser;
use oskit::cli::service::{
    LAUNCHD_LABEL, LAUNCHD_PLIST_NAME, SYSTEMD_UNIT_NAME, WINDOWS_SCRIPT_NAME, install_service,
    render_launchd_plist, render_systemd_unit, render_windows_service_script, uninstall_service,
};
use oskit::cli::{Cli, Commands, EngineCommand};
use oskit::daemon::{DaemonConfig, RunningDaemon};
use oskit::paths::OskitPaths;
use oskit_client::{ClientError, Endpoint, OskitClient};

fn test_tmp_dir(name: &str) -> PathBuf {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.tmp/test-vmm-cli")
        .join(name)
        .join(format!("{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create .tmp/test-vmm-cli dir");
    base
}

#[test]
fn render_systemd_launchd_and_windows_service_units() {
    let exe = Path::new("/opt/oskit bin/oskit");
    let home = Path::new("/home/alice/.oskit");
    let log = Path::new("/home/alice/.oskit/run/oskitd.log");
    let tcp: SocketAddr = "127.0.0.1:2375".parse().unwrap();

    let unit = render_systemd_unit(exe, home, Some(tcp));
    assert!(unit.contains("[Unit]"));
    assert!(unit.contains("[Service]"));
    assert!(unit.contains("[Install]"));
    assert!(unit.contains("ExecStart=\"/opt/oskit bin/oskit\" --home /home/alice/.oskit daemon --tcp 127.0.0.1:2375"));
    assert!(unit.contains("Restart=on-failure"));
    assert!(unit.contains("Environment=OSKIT_HOME=/home/alice/.oskit"));

    let plist = render_launchd_plist(exe, home, log, Some(tcp));
    assert!(plist.contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(plist.contains(LAUNCHD_LABEL));
    assert!(plist.contains("<key>KeepAlive</key>\n    <true/>"));
    assert!(plist.contains("<key>RunAtLoad</key>\n    <true/>"));
    assert!(plist.contains("<string>--tcp</string>"));
    assert!(plist.contains("<string>127.0.0.1:2375</string>"));
    assert!(plist.contains("<string>/opt/oskit bin/oskit</string>"));

    let win = render_windows_service_script(
        Path::new(r"C:\Program Files\OSKit\oskit.exe"),
        Path::new(r"C:\Users\alice\.oskit"),
        Some(tcp),
    );
    assert!(win.contains("sc.exe create oskitd"));
    assert!(win.contains("--windows-service"));
    assert!(win.contains("--tcp 127.0.0.1:2375"));
    assert!(win.contains("sc.exe start oskitd"));
    assert!(win.contains("schtasks /Create /TN oskitd /SC ONLOGON"));
}

#[test]
fn install_and_uninstall_service_dry_run_writes_unit_file() {
    let dir = test_tmp_dir("service-dry-run");
    let paths = OskitPaths::from_root(dir.join("oskit-home"));
    let out_dir = dir.join("units");
    let tcp: SocketAddr = "127.0.0.1:2375".parse().unwrap();

    let rep = install_service(&paths, Some(tcp), true, Some(&out_dir)).expect("dry-run install");
    assert!(rep.dry_run);
    assert!(!rep.registered);
    assert!(rep.unit_path.is_file());

    let expected_name = if cfg!(target_os = "macos") {
        LAUNCHD_PLIST_NAME
    } else if cfg!(windows) {
        WINDOWS_SCRIPT_NAME
    } else {
        SYSTEMD_UNIT_NAME
    };
    assert_eq!(
        rep.unit_path.file_name().and_then(|s| s.to_str()),
        Some(expected_name)
    );

    let body = fs::read_to_string(&rep.unit_path).expect("read generated service file");
    assert!(body.contains("daemon"));
    assert!(body.contains("127.0.0.1:2375"));

    let rm_rep = uninstall_service(&paths, true, Some(&out_dir)).expect("dry-run uninstall");
    assert!(rm_rep.dry_run);
    assert!(rep.unit_path.is_file(), "dry-run uninstall must not delete unit file");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_vnc_and_service_commands_parse_correctly() {
    let run_cli = Cli::try_parse_from(["oskit", "run", "--vnc", "auto", "alpine"]).unwrap();
    match run_cli.command {
        Commands::Run(args) => assert_eq!(args.vnc.as_deref(), Some("auto")),
        other => panic!("expected Run, got {other:?}"),
    }

    let vnc_cli = Cli::try_parse_from(["oskit", "vnc", "my-vm"]).unwrap();
    match vnc_cli.command {
        Commands::Vnc { container } => assert_eq!(container, "my-vm"),
        other => panic!("expected Vnc, got {other:?}"),
    }

    let inst_cli = Cli::try_parse_from([
        "oskit",
        "engine",
        "install-service",
        "--tcp",
        "127.0.0.1:2375",
        "--dry-run",
        "--output-dir",
        ".tmp/out",
    ])
    .unwrap();
    match inst_cli.command {
        Commands::Engine(EngineCommand::InstallService {
            tcp,
            dry_run,
            output_dir,
        }) => {
            assert_eq!(tcp, Some("127.0.0.1:2375".parse().unwrap()));
            assert!(dry_run);
            assert_eq!(output_dir, Some(PathBuf::from(".tmp/out")));
        }
        other => panic!("expected Engine::InstallService, got {other:?}"),
    }

    let uninst_cli = Cli::try_parse_from([
        "oskit",
        "engine",
        "uninstall-service",
        "--dry-run",
        "--output-dir",
        ".tmp/out",
    ])
    .unwrap();
    match uninst_cli.command {
        Commands::Engine(EngineCommand::UninstallService {
            dry_run,
            output_dir,
        }) => {
            assert!(dry_run);
            assert_eq!(output_dir, Some(PathBuf::from(".tmp/out")));
        }
        other => panic!("expected Engine::UninstallService, got {other:?}"),
    }

    let daemon_cli = Cli::try_parse_from(["oskit", "daemon", "--windows-service"]).unwrap();
    match daemon_cli.command {
        Commands::Daemon {
            windows_service, ..
        } => assert!(windows_service),
        other => panic!("expected Daemon, got {other:?}"),
    }
}

#[tokio::test]
async fn daemon_vnc_endpoint_returns_404_for_missing_container() {
    let dir = test_tmp_dir("daemon-vnc");
    let paths = OskitPaths::from_root(dir.join("home"));
    let cfg = DaemonConfig::from_paths(paths.clone(), None);
    let daemon = RunningDaemon::start(cfg).await.expect("start daemon");

    let client = OskitClient::new(Endpoint::parse(&daemon.endpoint_uri).unwrap());
    let err = client.container_vnc("nonexistent-vm").await.unwrap_err();
    assert!(matches!(err, ClientError::Api { status: 404, .. }));

    daemon.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
