//! `oskit` CLI argument definitions (`clap`) covering Docker-compatible commands,
//! `oskit compose`, and OSKit VM extension subcommands.

pub mod autostart;
pub mod completions;
pub mod ext_handlers;
pub mod handlers;
pub mod service;
pub mod term;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, CommandFactory, Parser, Subcommand};

use crate::cli::completions::CompletionShell;
use crate::paths::OskitPaths;

#[derive(Debug, Parser)]
#[command(
    name = "oskit",
    version,
    about = "Docker-compatible high-performance multi-OS virtualization CLI and daemon"
)]
pub struct Cli {
    /// Override OSKit state directory (defaults to `OSKIT_HOME` or `~/.oskit`).
    #[arg(long, global = true)]
    pub home: Option<PathBuf>,

    /// Daemon endpoint URI (`unix://...`, `npipe://...`, `tcp://...`).
    #[arg(short = 'H', long = "host", global = true)]
    pub host: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    // -----------------------------------------------------------------------
    // Docker-compatible container & exec commands
    // -----------------------------------------------------------------------
    /// Create and run a new VM/container from an image.
    Run(RunArgs),
    /// Create a new VM/container without starting it.
    Create(RunArgs),
    /// Execute a command inside a running VM/container.
    Exec(ExecArgs),
    /// List VMs/containers.
    Ps(PsArgs),
    /// Fetch the logs of a VM/container.
    Logs(LogsArgs),
    /// Attach local standard input, output, and error streams to a running VM/container.
    Attach(AttachArgs),
    /// Start one or more stopped VMs/containers.
    Start {
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Stop one or more running VMs/containers.
    Stop {
        #[arg(short = 't', long = "time")]
        time: Option<u64>,
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Restart one or more VMs/containers.
    Restart {
        #[arg(short = 't', long = "time")]
        time: Option<u64>,
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Force-kill one or more running VMs/containers.
    Kill {
        #[arg(short = 's', long = "signal")]
        signal: Option<String>,
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Pause all vCPUs inside one or more VMs/containers.
    Pause {
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Unpause vCPUs inside one or more VMs/containers.
    Unpause {
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Remove one or more VMs/containers.
    Rm {
        #[arg(short = 'f', long = "force")]
        force: bool,
        #[arg(short = 'v', long = "volumes")]
        volumes: bool,
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Block until one or more VMs/containers stop, then print their exit codes.
    Wait {
        #[arg(required = true)]
        containers: Vec<String>,
    },
    /// Rename a VM/container.
    Rename {
        container: String,
        new_name: String,
    },
    /// Display a live stream of VM/container resource usage statistics.
    Stats(StatsArgs),
    /// Return low-level JSON information on OSKit/Docker objects.
    Inspect {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Copy files/folders between a VM/container and the local filesystem.
    Cp {
        src: String,
        dest: String,
    },

    // -----------------------------------------------------------------------
    // Docker-compatible image & build commands
    // -----------------------------------------------------------------------
    /// List local images.
    Images(ImagesArgs),
    /// Download an image from a registry.
    Pull {
        #[arg(long)]
        platform: Option<String>,
        /// On non-Reflink filesystems, materialize derived images into a standalone flat `base.raw`.
        #[arg(long)]
        flatten: bool,
        image: String,
    },
    /// Upload an image to a registry.
    Push {
        image: String,
    },
    /// Create a tag TARGET_IMAGE that refers to SOURCE_IMAGE.
    Tag {
        source: String,
        target: String,
    },
    /// Remove one or more images.
    Rmi {
        #[arg(short = 'f', long = "force")]
        force: bool,
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Build an OSKit VM image from an OSKitfile / Dockerfile.
    Build(BuildArgs),
    /// Create a new image from a VM/container's disk changes.
    Commit(CommitArgs),
    /// Save one or more images to a tar archive (streamed to STDOUT by default).
    Save {
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Load an image from a tar archive or STDIN.
    Load {
        #[arg(short = 'i', long = "input")]
        input: Option<PathBuf>,
        #[arg(short = 'q', long = "quiet")]
        quiet: bool,
    },

    // -----------------------------------------------------------------------
    // Volumes, Networks, System & Compose
    // -----------------------------------------------------------------------
    /// Manage OSKit block volumes.
    #[command(subcommand)]
    Volume(VolumeCommand),
    /// Manage OSKit virtual networks.
    #[command(subcommand)]
    Network(NetworkCommand),
    /// Display system-wide information.
    Info {
        #[arg(long)]
        format: Option<String>,
    },
    /// Show the OSKit version information.
    Version {
        #[arg(long)]
        format: Option<String>,
    },
    /// Stream real-time events from the daemon.
    Events {
        #[arg(short = 'f', long = "filter")]
        filters: Vec<String>,
        #[arg(long)]
        format: Option<String>,
    },
    /// Manage OSKit system data usage and pruning.
    #[command(subcommand)]
    System(SystemCommand),
    /// Run `docker compose` seamlessly bound to `oskitd`.
    Compose {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    // -----------------------------------------------------------------------
    // OSKit Exclusive Extensions
    // -----------------------------------------------------------------------
    /// Register the non-intrusive `oskit` Docker CLI context.
    Setup {
        /// Switch `~/.docker/config.json` `currentContext` to `oskit`.
        #[arg(long = "use")]
        use_context: bool,
    },
    /// Manage the background `oskitd` daemon service.
    #[command(subcommand)]
    Engine(EngineCommand),
    /// Run the `oskitd` daemon in the foreground (or as a Windows SCM service).
    Daemon {
        /// Optional additional TCP listen address (e.g. `127.0.0.1:2375`).
        #[arg(long)]
        tcp: Option<SocketAddr>,
        /// Run under the Windows Service Control Manager (`StartServiceCtrlDispatcherW`).
        #[arg(long = "windows-service")]
        windows_service: bool,
        /// Limit concurrent VM boots/restores to throttle burst boot storms.
        #[arg(long = "max-concurrent-boots")]
        max_concurrent_boots: Option<usize>,
    },
    /// Fork a container/VM into 1..N independent clones (cold disk clone or `--live` RAM+disk fork).
    Fork(ForkArgs),
    /// Manage pre-warmed paused standby VM pools for millisecond activation.
    #[command(subcommand)]
    Standby(StandbyCommand),
    /// Print the active VNC connection URI (`vnc://...` or `unix://...`) for a running VM.
    Vnc {
        container: String,
    },
    /// Capture or refresh a `0444` `SharedRam` CoW fast-boot snapshot for an image.
    Warmup {
        image: String,
        #[arg(long)]
        cpus: Option<u32>,
        #[arg(long = "memory-mib")]
        memory_mib: Option<u64>,
        #[arg(long)]
        tier: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Manage cached `SharedRam` CoW fast-boot snapshots.
    #[command(subcommand)]
    Snapshot(SnapshotCommand),
    /// Manage OSKit VM images, base disk imports, and guest OS bootstrap workflows.
    #[command(subcommand)]
    Image(ImageCommand),
    /// Manage multi-architecture OCI image indexes (manifests).
    #[command(subcommand)]
    Manifest(ManifestCommand),
    /// Manage registry mirrors and insecure HTTP registries.
    #[command(subcommand)]
    Registry(RegistryCommand),
    /// Inspect storage pool usage and trigger sparse hole-punching reclamation.
    #[command(subcommand)]
    Storage(StorageCommand),
    /// Inspect discovered out-of-process external runtime provider plugins.
    #[command(subcommand)]
    Provider(ProviderCommand),
    /// Run host hypervisor, QEMU runtime, and filesystem capability diagnostics.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Generate shell completion scripts (`bash`, `zsh`, `fish`, `powershell`).
    Completions {
        #[arg(value_enum)]
        shell: CompletionShell,
    },
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(short = 'd', long = "detach")]
    pub detach: bool,
    #[arg(long = "rm")]
    pub rm: bool,
    #[arg(short = 'i', long = "interactive")]
    pub interactive: bool,
    #[arg(short = 't', long = "tty")]
    pub tty: bool,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub cpus: Option<f64>,
    #[arg(short = 'm', long = "memory")]
    pub memory: Option<String>,
    #[arg(short = 'p', long = "publish")]
    pub publish: Vec<String>,
    #[arg(short = 'v', long = "volume")]
    pub volume: Vec<String>,
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,
    #[arg(short = 'w', long = "workdir")]
    pub workdir: Option<String>,
    #[arg(long)]
    pub network: Option<String>,
    /// Override network backend driver (`bridge` userspace stack or Linux `tap-vhost`).
    #[arg(long = "network-driver")]
    pub network_driver: Option<String>,
    #[arg(long = "network-alias")]
    pub network_alias: Vec<String>,
    #[arg(long)]
    pub entrypoint: Option<String>,
    #[arg(long)]
    pub hostname: Option<String>,
    #[arg(long)]
    pub platform: Option<String>,
    /// Execution tier policy (`auto`, `1`, `2`, or `3`).
    #[arg(long)]
    pub tier: Option<String>,
    #[arg(short = 'l', long = "label")]
    pub label: Vec<String>,
    #[arg(long = "storage-opt")]
    pub storage_opt: Vec<String>,
    /// Enable unsafe high-speed ephemeral disk cache (`cache.no-flush=on`).
    #[arg(long)]
    pub ephemeral: bool,
    /// Boot with `PreattachedSlots` topology so this VM can be live-forked with `oskit fork --live`.
    #[arg(long = "forkable")]
    pub forkable: bool,
    /// Enable Linux KSM guest memory deduplication (`mem-merge=on`).
    #[arg(long = "mem-merge")]
    pub mem_merge: bool,
    /// Expose an on-demand headless VNC display (`auto`, `127.0.0.1:5901`, `:1`, or `unix:/path`).
    #[arg(long)]
    pub vnc: Option<String>,

    pub image: String,

    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ExecArgs {
    #[arg(short = 'd', long = "detach")]
    pub detach: bool,
    #[arg(short = 'i', long = "interactive")]
    pub interactive: bool,
    #[arg(short = 't', long = "tty")]
    pub tty: bool,
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,
    #[arg(short = 'w', long = "workdir")]
    pub workdir: Option<String>,
    #[arg(short = 'u', long = "user")]
    pub user: Option<String>,

    pub container: String,

    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct PsArgs {
    #[arg(short = 'a', long = "all")]
    pub all: bool,
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,
    #[arg(long)]
    pub format: Option<String>,
    #[arg(short = 'f', long = "filter")]
    pub filters: Vec<String>,
}

#[derive(Debug, Args)]
pub struct LogsArgs {
    #[arg(short = 'f', long = "follow")]
    pub follow: bool,
    #[arg(long)]
    pub tail: Option<String>,
    #[arg(long)]
    pub since: Option<String>,
    #[arg(long)]
    pub until: Option<String>,
    #[arg(short = 't', long = "timestamps")]
    pub timestamps: bool,
    pub container: String,
}

#[derive(Debug, Args)]
pub struct StatsArgs {
    /// Disable streaming stats and only pull the first result.
    #[arg(long = "no-stream")]
    pub no_stream: bool,
    #[arg(long)]
    pub format: Option<String>,
    pub containers: Vec<String>,
}

#[derive(Debug, Args)]
pub struct AttachArgs {
    #[arg(long = "no-stdin")]
    pub no_stdin: bool,
    pub container: String,
}

#[derive(Debug, Args)]
pub struct ImagesArgs {
    #[arg(short = 'a', long = "all")]
    pub all: bool,
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,
    #[arg(long)]
    pub format: Option<String>,
}

#[derive(Debug, Args)]
pub struct BuildArgs {
    #[arg(short = 't', long = "tag")]
    pub tags: Vec<String>,
    #[arg(short = 'f', long = "file")]
    pub file: Option<String>,
    #[arg(long)]
    pub platform: Option<String>,
    #[arg(long = "build-arg")]
    pub build_args: Vec<String>,
    #[arg(long = "no-cache")]
    pub no_cache: bool,
    /// Flatten all delta layers into a fresh chunked `base.raw` image.
    #[arg(long)]
    pub squash: bool,
    /// On non-Reflink filesystems, materialize derived images into a standalone flat `base.raw`.
    #[arg(long)]
    pub flatten: bool,
    #[arg(default_value = ".")]
    pub context: PathBuf,
}

#[derive(Debug, Args)]
pub struct CommitArgs {
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    #[arg(short = 'c', long = "change")]
    pub changes: Vec<String>,
    /// Flatten all delta layers into a fresh chunked `base.raw` image.
    #[arg(long)]
    pub squash: bool,
    /// On non-Reflink filesystems, materialize derived images into a standalone flat `base.raw`.
    #[arg(long)]
    pub flatten: bool,
    pub container: String,
    pub repository: Option<String>,
}

#[derive(Debug, Args)]
pub struct ForkArgs {
    /// Source container ID or name.
    pub source: String,
    /// Name (or prefix when `--count > 1`) for the forked container(s).
    #[arg(long)]
    pub name: Option<String>,
    /// Number of forked containers to create (`1..=64`).
    #[arg(long, default_value_t = 1)]
    pub count: u32,
    /// Live fork from a running `--forkable`/warm-restored VM without interrupting the source.
    #[arg(long)]
    pub live: bool,
    /// Immediately start cold-forked container(s) (automatically enabled with `--live`).
    #[arg(long)]
    pub start: bool,
    /// Override or add environment variables (`KEY=VAL`).
    #[arg(short = 'e', long = "env")]
    pub env: Vec<String>,
    /// Enable Linux KSM memory page deduplication (`mem-merge=on`) on forked VM(s).
    #[arg(long = "mem-merge")]
    pub mem_merge: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
    /// Optional command override for forked container(s).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum StandbyCommand {
    /// Set target standby VM count for an image specification (`--count 0` removes the pool).
    Set {
        image: String,
        #[arg(long)]
        count: u32,
        #[arg(long)]
        cpus: Option<u32>,
        #[arg(long = "memory-mib")]
        memory_mib: Option<u64>,
        #[arg(long = "mem-merge")]
        mem_merge: bool,
        #[arg(long)]
        json: bool,
    },
    /// List configured standby VM pools and activation metrics.
    #[command(visible_alias = "list")]
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Remove a standby VM pool and terminate its paused standby VMs.
    #[command(visible_alias = "remove")]
    Rm {
        image: String,
        #[arg(long)]
        cpus: Option<u32>,
        #[arg(long = "memory-mib")]
        memory_mib: Option<u64>,
        #[arg(long = "mem-merge")]
        mem_merge: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum VolumeCommand {
    Create {
        #[arg(short = 'd', long = "driver")]
        driver: Option<String>,
        #[arg(short = 'o', long = "opt")]
        opts: Vec<String>,
        #[arg(long = "label")]
        labels: Vec<String>,
        name: Option<String>,
    },
    #[command(visible_alias = "list")]
    Ls {
        #[arg(short = 'q', long = "quiet")]
        quiet: bool,
        #[arg(long)]
        format: Option<String>,
    },
    Inspect {
        #[arg(required = true)]
        names: Vec<String>,
    },
    #[command(visible_alias = "remove")]
    Rm {
        #[arg(short = 'f', long = "force")]
        force: bool,
        #[arg(required = true)]
        names: Vec<String>,
    },
    Prune {
        #[arg(short = 'f', long = "force")]
        force: bool,
    },
    /// Reclaim zeroed sparse blocks on a named block volume (triggers online guest FITRIM when mounted).
    Reclaim {
        name: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    Create {
        #[arg(short = 'd', long = "driver")]
        driver: Option<String>,
        #[arg(long)]
        subnet: Option<String>,
        #[arg(long)]
        gateway: Option<String>,
        #[arg(long)]
        internal: bool,
        #[arg(long = "label")]
        labels: Vec<String>,
        name: String,
    },
    #[command(visible_alias = "list")]
    Ls {
        #[arg(short = 'q', long = "quiet")]
        quiet: bool,
        #[arg(long)]
        format: Option<String>,
    },
    Inspect {
        #[arg(required = true)]
        names: Vec<String>,
    },
    Connect {
        #[arg(long = "alias")]
        aliases: Vec<String>,
        network: String,
        container: String,
    },
    Disconnect {
        #[arg(short = 'f', long = "force")]
        force: bool,
        network: String,
        container: String,
    },
    #[command(visible_alias = "remove")]
    Rm {
        #[arg(required = true)]
        names: Vec<String>,
    },
    Prune {
        #[arg(short = 'f', long = "force")]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum SystemCommand {
    Df {
        #[arg(long)]
        format: Option<String>,
    },
    Prune {
        #[arg(short = 'a', long = "all")]
        all: bool,
        #[arg(short = 'f', long = "force")]
        force: bool,
        #[arg(long)]
        volumes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum EngineCommand {
    Start {
        #[arg(long)]
        tcp: Option<SocketAddr>,
    },
    Stop,
    Restart {
        #[arg(long)]
        tcp: Option<SocketAddr>,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Install `oskitd` as a native host background service (systemd / launchd / Windows SCM).
    InstallService {
        #[arg(long)]
        tcp: Option<SocketAddr>,
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long = "output-dir")]
        output_dir: Option<PathBuf>,
    },
    /// Uninstall the registered `oskitd` background service.
    UninstallService {
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long = "output-dir")]
        output_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SnapshotCommand {
    #[command(visible_alias = "list")]
    Ls {
        #[arg(long)]
        json: bool,
    },
    #[command(visible_alias = "remove")]
    Rm {
        #[arg(required = true)]
        ids: Vec<String>,
    },
    Prune,
}

#[derive(Debug, Subcommand)]
pub enum ImageCommand {
    #[command(visible_alias = "list")]
    Ls(ImagesArgs),
    /// Import a local sparse raw disk (`base.raw`) and optional Linux kernel (`vmlinuz`) into `images.db`.
    ImportBase {
        #[arg(long)]
        tag: String,
        #[arg(long)]
        disk: PathBuf,
        #[arg(long)]
        kernel: Option<PathBuf>,
        #[arg(long)]
        initrd: Option<PathBuf>,
        #[arg(long, default_value = "linux")]
        os: String,
        #[cfg_attr(target_arch = "aarch64", arg(long, default_value = "arm64"))]
        #[cfg_attr(not(target_arch = "aarch64"), arg(long, default_value = "amd64"))]
        arch: String,
        #[arg(long)]
        cmdline: Option<String>,
        #[arg(long)]
        cpus: Option<u32>,
        #[arg(long = "memory-mib")]
        memory_mib: Option<u64>,
        #[arg(long)]
        warmup: bool,
    },
    /// Bootstrap or prepare a guest OS base image (`linux`, `windows`, `macos`, `android`, `openharmony`).
    #[command(subcommand)]
    Bootstrap(BootstrapTarget),
    /// Push a multi-architecture OCI image index combining multiple local arch images.
    PushMultiarch {
        #[arg(long)]
        tag: String,
        #[arg(required = true)]
        images: Vec<String>,
        #[arg(long = "no-push-members")]
        no_push_members: bool,
    },
    /// Save one or more images to a tar archive.
    Save {
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Load an image from a tar archive or STDIN.
    Load {
        #[arg(short = 'i', long = "input")]
        input: Option<PathBuf>,
        #[arg(short = 'q', long = "quiet")]
        quiet: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ManifestCommand {
    /// Create or amend a locally staged multi-architecture OCI Image Index.
    Create {
        #[arg(short = 'a', long = "amend")]
        amend: bool,
        list_ref: String,
        #[arg(required = true)]
        images: Vec<String>,
    },
    /// Inspect a locally staged manifest list or remote OCI Image Index / Manifest JSON.
    Inspect {
        #[arg(long)]
        insecure: bool,
        #[arg(long)]
        remote: bool,
        reference: String,
    },
    /// Push a multi-architecture OCI image index to a registry.
    Push {
        target: String,
        images: Vec<String>,
        #[arg(long = "no-push-members")]
        no_push_members: bool,
        #[arg(short = 'p', long = "purge")]
        purge: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum RegistryCommand {
    #[command(subcommand)]
    Insecure(RegistryInsecureCommand),
    #[command(subcommand)]
    Mirror(RegistryMirrorCommand),
}

#[derive(Debug, Subcommand)]
pub enum RegistryInsecureCommand {
    Add { host_port: String },
    Rm { host_port: String },
    #[command(visible_alias = "list")]
    Ls,
}

#[derive(Debug, Subcommand)]
pub enum RegistryMirrorCommand {
    Add {
        upstream: String,
        mirror: String,
    },
    Rm {
        upstream: String,
        mirror: Option<String>,
    },
    #[command(visible_alias = "list")]
    Ls {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum StorageCommand {
    Status {
        #[arg(long)]
        json: bool,
    },
    Reclaim {
        #[arg(long)]
        volume: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProviderCommand {
    /// List discovered out-of-process external runtime provider plugins (`oskit-provider-*`).
    #[command(visible_alias = "list")]
    Ls {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum BootstrapTarget {
    /// Bootstrap or prepare a Linux guest OS base image.
    Linux(LegacyBootstrapArgs),
    /// Bootstrap or prepare a Windows guest OS base image.
    Windows(LegacyBootstrapArgs),
    /// Bootstrap or prepare a macOS guest OS base image.
    #[command(visible_alias = "darwin")]
    Macos(LegacyBootstrapArgs),
    /// Bootstrap an open-source Android guest image from a local rootfs directory or tar archive.
    Android(AndroidBootstrapArgs),
    /// Bootstrap an open-source OpenHarmony guest image from a local rootfs directory or tar archive.
    #[command(visible_alias = "ohos")]
    Openharmony(OpenHarmonyBootstrapArgs),
}

#[derive(Debug, Args)]
pub struct LegacyBootstrapArgs {
    #[arg(long)]
    pub tag: Option<String>,
    #[arg(long)]
    pub arch: Option<String>,
    #[arg(long)]
    pub disk: Option<PathBuf>,
    #[arg(long)]
    pub kernel: Option<PathBuf>,
    #[arg(long)]
    pub warmup: bool,
    /// Working directory for generated bootstrap artifacts (`base.raw`, seed disks, configs).
    #[arg(long = "work-dir")]
    pub work_dir: Option<PathBuf>,
    /// Windows/Linux installation ISO path.
    #[arg(long)]
    pub iso: Option<PathBuf>,
    /// Local `virtio-win.iso` driver ISO path.
    #[arg(long = "virtio-iso")]
    pub virtio_iso: Option<PathBuf>,
    /// Download Fedora stable `virtio-win.iso` into the bootstrap workspace.
    #[arg(long = "download-virtio")]
    pub download_virtio: bool,
    /// Local macOS `BaseSystem.dmg` recovery image path (`macos/amd64`).
    #[arg(long = "recovery-dmg")]
    pub recovery_dmg: Option<PathBuf>,
    /// Fetch `BaseSystem.dmg` + `.chunklist` from `osrecovery.apple.com` (`macos/amd64`).
    #[arg(long = "fetch-recovery")]
    pub fetch_recovery: bool,
    /// Target macOS release preset (`sequoia`, `sonoma`, or `ventura`).
    #[arg(long = "macos-version")]
    pub macos_version: Option<String>,
    /// Optional OpenCore overlay directory merged into `opencore-esp.raw` (`macos/amd64`).
    #[arg(long = "opencore-dir")]
    pub opencore_dir: Option<PathBuf>,
    /// Local Apple Silicon macOS `.ipsw` restore image (`macos/arm64`).
    #[arg(long)]
    pub ipsw: Option<PathBuf>,
    /// Query Apple's catalog and download the latest supported `.ipsw` (`macos/arm64`).
    #[arg(long = "fetch-ipsw")]
    pub fetch_ipsw: bool,
    /// Sparse base disk size (e.g. `64G`, `80G`).
    #[arg(long = "disk-size")]
    pub disk_size: Option<String>,
    /// Optional VNC display spec during unattended installation (`auto`, `:1`, `127.0.0.1:5901`, `unix:/path`).
    #[arg(long)]
    pub vnc: Option<String>,
    /// Prepare workspace disks and seed images only without launching QEMU/AppleVz or importing.
    #[arg(long = "prepare-only")]
    pub prepare_only: bool,
    /// Emit structured JSON output for the prepared workspace or import result.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct AndroidBootstrapArgs {
    /// Target guest architecture (`amd64` or `arm64`).
    #[cfg_attr(target_arch = "aarch64", arg(long, default_value = "arm64"))]
    #[cfg_attr(not(target_arch = "aarch64"), arg(long, default_value = "amd64"))]
    pub arch: String,
    /// Target local OSKit image tag (e.g. `oskit/android:15-amd64`).
    #[arg(long)]
    pub tag: String,
    /// Local unpacked open-source Android rootfs directory (AOSP / Redroid / LineageOS).
    #[arg(long = "rootfs-dir")]
    pub rootfs_dir: Option<PathBuf>,
    /// Local open-source Android rootfs tar archive (`.tar`, `.tar.gz`, `.tar.zst`).
    #[arg(long = "rootfs-tar")]
    pub rootfs_tar: Option<PathBuf>,
    /// Optional external NativeBridge overlay directory copied into `/oskit/android-overlay/nativebridge`.
    #[arg(long = "native-bridge-dir")]
    pub native_bridge_dir: Option<PathBuf>,
    /// Virtual sparse ext4 root disk size in GiB (defaults to 16 GiB).
    #[arg(long = "disk-gb")]
    pub disk_gb: Option<u64>,
    /// Capture a `SharedRam` fast-boot warmup snapshot after importing the image.
    #[arg(long)]
    pub warmup: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OpenHarmonyBootstrapArgs {
    /// Target guest architecture (`arm64` or `amd64`).
    #[arg(long, default_value = "arm64")]
    pub arch: String,
    /// Target local OSKit image tag (e.g. `oskit/openharmony:5.0-arm64`).
    #[arg(long)]
    pub tag: String,
    /// Local unpacked OpenHarmony standard-system rootfs directory.
    #[arg(long = "rootfs-dir")]
    pub rootfs_dir: Option<PathBuf>,
    /// Local OpenHarmony rootfs tar archive (`.tar`, `.tar.gz`, `.tar.zst`).
    #[arg(long = "rootfs-tar")]
    pub rootfs_tar: Option<PathBuf>,
    /// Virtual sparse ext4 root disk size in GiB (defaults to 16 GiB).
    #[arg(long = "disk-gb")]
    pub disk_gb: Option<u64>,
    /// Capture a `SharedRam` fast-boot warmup snapshot after importing the image.
    #[arg(long)]
    pub warmup: bool,
    /// Emit structured JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Executes the parsed CLI command and returns the desired process exit code (`0` on normal success).
pub async fn dispatch(cli: Cli) -> Result<i32> {
    let paths = OskitPaths::resolve_with_override(cli.home.as_deref());
    let host_override = cli.host.as_deref();

    match cli.command {
        Commands::Run(args) => handlers::cmd_run(&paths, host_override, args).await,
        Commands::Create(args) => handlers::cmd_create(&paths, host_override, args).await,
        Commands::Exec(args) => handlers::cmd_exec(&paths, host_override, args).await,
        Commands::Ps(args) => handlers::cmd_ps(&paths, host_override, args).await,
        Commands::Logs(args) => handlers::cmd_logs(&paths, host_override, args).await,
        Commands::Attach(args) => handlers::cmd_attach(&paths, host_override, args).await,
        Commands::Start { containers } => {
            handlers::cmd_containers_simple(&paths, host_override, &containers, "start", None).await
        }
        Commands::Stop { time, containers } => {
            handlers::cmd_containers_simple(&paths, host_override, &containers, "stop", time).await
        }
        Commands::Restart { time, containers } => {
            handlers::cmd_containers_simple(&paths, host_override, &containers, "restart", time)
                .await
        }
        Commands::Kill { signal, containers } => {
            handlers::cmd_kill(&paths, host_override, &containers, signal.as_deref()).await
        }
        Commands::Pause { containers } => {
            handlers::cmd_containers_simple(&paths, host_override, &containers, "pause", None).await
        }
        Commands::Unpause { containers } => {
            handlers::cmd_containers_simple(&paths, host_override, &containers, "unpause", None)
                .await
        }
        Commands::Rm {
            force,
            volumes,
            containers,
        } => handlers::cmd_rm(&paths, host_override, &containers, force, volumes).await,
        Commands::Wait { containers } => {
            handlers::cmd_wait(&paths, host_override, &containers).await
        }
        Commands::Rename {
            container,
            new_name,
        } => handlers::cmd_rename(&paths, host_override, &container, &new_name).await,
        Commands::Stats(args) => handlers::cmd_stats(&paths, host_override, args).await,
        Commands::Inspect { names } => {
            handlers::cmd_inspect(&paths, host_override, &names).await
        }
        Commands::Cp { src, dest } => {
            handlers::cmd_cp(&paths, host_override, &src, &dest).await
        }
        Commands::Images(args) => handlers::cmd_images(&paths, host_override, args).await,
        Commands::Pull {
            platform,
            flatten,
            image,
        } => {
            handlers::cmd_pull(&paths, host_override, &image, platform.as_deref(), flatten).await
        }
        Commands::Push { image } => handlers::cmd_push(&paths, host_override, &image).await,
        Commands::Tag { source, target } => {
            handlers::cmd_tag(&paths, host_override, &source, &target).await
        }
        Commands::Rmi { force, images } => {
            handlers::cmd_rmi(&paths, host_override, &images, force).await
        }
        Commands::Build(args) => handlers::cmd_build(&paths, host_override, args).await,
        Commands::Commit(args) => handlers::cmd_commit(&paths, host_override, args).await,
        Commands::Save { output, images } => {
            handlers::cmd_save(&paths, host_override, &images, output.as_deref()).await
        }
        Commands::Load { input, quiet } => {
            handlers::cmd_load(&paths, host_override, input.as_deref(), quiet).await
        }
        Commands::Volume(sub) => ext_handlers::cmd_volume(&paths, host_override, sub).await,
        Commands::Network(sub) => ext_handlers::cmd_network(&paths, host_override, sub).await,
        Commands::Info { format } => {
            ext_handlers::cmd_info(&paths, host_override, format.as_deref()).await
        }
        Commands::Version { format } => {
            ext_handlers::cmd_version(&paths, host_override, format.as_deref()).await
        }
        Commands::Events { filters, format } => {
            ext_handlers::cmd_events(&paths, host_override, &filters, format.as_deref()).await
        }
        Commands::System(sub) => ext_handlers::cmd_system(&paths, host_override, sub).await,
        Commands::Compose { args } => ext_handlers::cmd_compose(&paths, host_override, &args).await,
        Commands::Setup { use_context } => ext_handlers::cmd_setup(&paths, use_context),
        Commands::Engine(sub) => ext_handlers::cmd_engine(&paths, sub).await,
        Commands::Daemon {
            tcp,
            windows_service,
            max_concurrent_boots,
        } => ext_handlers::cmd_daemon(paths, tcp, windows_service, max_concurrent_boots).await,
        Commands::Fork(args) => ext_handlers::cmd_fork(&paths, host_override, args).await,
        Commands::Standby(sub) => ext_handlers::cmd_standby(&paths, host_override, sub).await,
        Commands::Vnc { container } => ext_handlers::cmd_vnc(&paths, host_override, &container).await,
        Commands::Warmup {
            image,
            cpus,
            memory_mib,
            tier,
            force,
        } => {
            ext_handlers::cmd_warmup(
                &paths,
                host_override,
                &image,
                cpus,
                memory_mib,
                tier.as_deref(),
                force,
            )
            .await
        }
        Commands::Snapshot(sub) => ext_handlers::cmd_snapshot(&paths, host_override, sub).await,
        Commands::Image(sub) => ext_handlers::cmd_image(&paths, host_override, sub).await,
        Commands::Manifest(sub) => ext_handlers::cmd_manifest(&paths, host_override, sub).await,
        Commands::Registry(sub) => ext_handlers::cmd_registry(&paths, host_override, sub).await,
        Commands::Storage(sub) => ext_handlers::cmd_storage(&paths, host_override, sub).await,
        Commands::Provider(sub) => ext_handlers::cmd_provider(&paths, host_override, sub).await,
        Commands::Doctor { json } => ext_handlers::cmd_doctor(&paths, host_override, json).await,
        Commands::Completions { shell } => {
            let script = completions::generate_completions(shell, &Cli::command());
            print!("{script}");
            Ok(0)
        }
    }
}
