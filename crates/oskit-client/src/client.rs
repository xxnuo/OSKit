//! High-level typed client for Docker Engine API v1.48 and OSKit VM extensions (`/oskit/v1/*`).

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::AsyncRead;

use crate::archive::{TarInput, pack_dir_contents, pack_path_for_copy, unpack_tar_to_dir};
use crate::error::{ClientError, Result};
use crate::transport::{
    ByteStream, Endpoint, HijackedStream, HttpResponse, LogStream, NdjsonStream, Transport,
    build_url, percent_encode,
};
use crate::types::*;

/// Event stream returned by [`OskitClient::events`].
pub type EventStream = NdjsonStream<EventMessage>;

/// Default Docker Engine API version targeted by [`OskitClient`].
pub const DEFAULT_API_VERSION: &str = "v1.48";

/// Lightweight async client for `oskitd` (or any Docker Engine API v1.48 daemon).
#[derive(Debug, Clone)]
pub struct OskitClient {
    transport: Transport,
}

impl OskitClient {
    /// Construct a client targeting an explicit [`Endpoint`].
    pub fn new(endpoint: Endpoint) -> Self {
        Self {
            transport: Transport::new(endpoint, DEFAULT_API_VERSION),
        }
    }

    /// Construct a client by parsing a `DOCKER_HOST` / OSKit endpoint URI.
    pub fn from_endpoint_str(endpoint: &str) -> Result<Self> {
        Ok(Self::new(Endpoint::parse(endpoint)?))
    }

    /// Construct a client from `OSKIT_HOST`, `DOCKER_HOST`, or the platform default socket/pipe.
    pub fn from_env() -> Result<Self> {
        Ok(Self::new(Endpoint::from_env()?))
    }

    /// Construct a client targeting the default OSKit socket/pipe.
    pub fn default_oskit() -> Self {
        Self::new(Endpoint::default_oskit())
    }

    /// Override the Docker Engine API version prefix (pass `""` for unversioned paths).
    pub fn with_api_version(mut self, version: impl Into<String>) -> Self {
        self.transport.set_api_version(version);
        self
    }

    /// Returns the configured daemon [`Endpoint`].
    pub fn endpoint(&self) -> &Endpoint {
        self.transport.endpoint()
    }

    /// Returns the configured Docker Engine API version prefix.
    pub fn api_version(&self) -> &str {
        self.transport.api_version()
    }

    // -----------------------------------------------------------------------
    // Internal request helpers
    // -----------------------------------------------------------------------

    async fn send_expect_ok(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let resp = self
            .transport
            .request(method, path_and_query, headers, body)
            .await?;
        if resp.is_success() {
            Ok(resp)
        } else {
            Err(resp.into_api_error().await)
        }
    }

    async fn send_stream_expect_ok(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let resp = self
            .transport
            .request_close(method, path_and_query, headers, body)
            .await?;
        if resp.is_success() {
            Ok(resp)
        } else {
            Err(resp.into_api_error().await)
        }
    }

    async fn get_json<T: DeserializeOwned>(&self, path_and_query: &str) -> Result<T> {
        let resp = self
            .send_expect_ok("GET", path_and_query, &[], None)
            .await?;
        let bytes = resp.read_all_bytes().await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        body: &B,
    ) -> Result<T> {
        let payload = serde_json::to_vec(body)?;
        let resp = self
            .send_expect_ok(
                "POST",
                path_and_query,
                &[("Content-Type", "application/json")],
                Some(&payload),
            )
            .await?;
        let bytes = resp.read_all_bytes().await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn post_empty_json<T: DeserializeOwned>(&self, path_and_query: &str) -> Result<T> {
        let resp = self
            .send_expect_ok("POST", path_and_query, &[], None)
            .await?;
        let bytes = resp.read_all_bytes().await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn post_empty(&self, path_and_query: &str) -> Result<()> {
        let resp = self
            .send_expect_ok("POST", path_and_query, &[], None)
            .await?;
        let _ = resp.read_all_bytes().await?;
        Ok(())
    }

    async fn delete_empty(&self, path_and_query: &str) -> Result<()> {
        let resp = self
            .send_expect_ok("DELETE", path_and_query, &[], None)
            .await?;
        let _ = resp.read_all_bytes().await?;
        Ok(())
    }

    async fn delete_json<T: DeserializeOwned>(&self, path_and_query: &str) -> Result<T> {
        let resp = self
            .send_expect_ok("DELETE", path_and_query, &[], None)
            .await?;
        let bytes = resp.read_all_bytes().await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn vpath(&self, path: &str) -> String {
        self.transport.versioned_path(path)
    }

    // -----------------------------------------------------------------------
    // System
    // -----------------------------------------------------------------------

    /// `GET /_ping` — lightweight daemon liveness check (usually returns `"OK"`).
    pub async fn ping(&self) -> Result<String> {
        let resp = self.send_expect_ok("GET", "/_ping", &[], None).await?;
        let bytes = resp.read_all_bytes().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// `GET /version` — daemon version and API compatibility info.
    pub async fn version(&self) -> Result<VersionResponse> {
        self.get_json(&self.vpath("/version")).await
    }

    /// `GET /info` — daemon runtime capabilities, host CPU/RAM, and object counts.
    pub async fn info(&self) -> Result<SystemInfo> {
        self.get_json(&self.vpath("/info")).await
    }

    /// `GET /events` — live NDJSON stream of VM/image/volume/network lifecycle events.
    pub async fn events(&self, filters: Option<&EventFilters>) -> Result<EventStream> {
        let mut params = Vec::new();
        if let Some(f) = filters
            && !f.is_empty()
        {
            params.push(("filters", serde_json::to_string(&f.0)?));
        }
        let url = build_url(&self.vpath("/events"), &params);
        let resp = self.send_stream_expect_ok("GET", &url, &[], None).await?;
        Ok(NdjsonStream::new(resp.body))
    }

    /// `GET /system/df` — disk usage breakdown across images, containers, volumes, and cache.
    pub async fn df(&self) -> Result<SystemDataUsage> {
        self.get_json(&self.vpath("/system/df")).await
    }

    // -----------------------------------------------------------------------
    // Containers / VMs
    // -----------------------------------------------------------------------

    /// `POST /containers/create` — create a new container/VM instance.
    pub async fn create_container(
        &self,
        name: Option<&str>,
        platform: Option<&str>,
        req: &ContainerCreateRequest,
    ) -> Result<ContainerCreateResponse> {
        let mut params = Vec::new();
        if let Some(n) = name {
            params.push(("name", n.to_string()));
        }
        if let Some(p) = platform {
            params.push(("platform", p.to_string()));
        }
        let url = build_url(&self.vpath("/containers/create"), &params);
        self.post_json(&url, req).await
    }

    /// `POST /containers/{id}/start` — start a created or stopped container/VM.
    pub async fn start_container(&self, id: &str) -> Result<()> {
        let path = self.vpath(&format!("/containers/{}/start", percent_encode(id)));
        self.post_empty(&path).await
    }

    /// `POST /containers/{id}/stop` — gracefully stop a running container/VM.
    pub async fn stop_container(&self, id: &str, timeout_secs: Option<u64>) -> Result<()> {
        let mut params = Vec::new();
        if let Some(t) = timeout_secs {
            params.push(("t", t.to_string()));
        }
        let url = build_url(
            &self.vpath(&format!("/containers/{}/stop", percent_encode(id))),
            &params,
        );
        self.post_empty(&url).await
    }

    /// `POST /containers/{id}/kill` — force-stop or signal a running container/VM.
    pub async fn kill_container(&self, id: &str, signal: Option<&str>) -> Result<()> {
        let mut params = Vec::new();
        if let Some(sig) = signal {
            params.push(("signal", sig.to_string()));
        }
        let url = build_url(
            &self.vpath(&format!("/containers/{}/kill", percent_encode(id))),
            &params,
        );
        self.post_empty(&url).await
    }

    /// `POST /containers/{id}/restart` — restart a container/VM.
    pub async fn restart_container(&self, id: &str, timeout_secs: Option<u64>) -> Result<()> {
        let mut params = Vec::new();
        if let Some(t) = timeout_secs {
            params.push(("t", t.to_string()));
        }
        let url = build_url(
            &self.vpath(&format!("/containers/{}/restart", percent_encode(id))),
            &params,
        );
        self.post_empty(&url).await
    }

    /// `POST /containers/{id}/pause` — pause a running container/VM (QMP `stop`).
    pub async fn pause_container(&self, id: &str) -> Result<()> {
        let path = self.vpath(&format!("/containers/{}/pause", percent_encode(id)));
        self.post_empty(&path).await
    }

    /// `POST /containers/{id}/unpause` — resume a paused container/VM (QMP `cont`).
    pub async fn unpause_container(&self, id: &str) -> Result<()> {
        let path = self.vpath(&format!("/containers/{}/unpause", percent_encode(id)));
        self.post_empty(&path).await
    }

    /// `POST /containers/{id}/rename` — rename a container/VM.
    pub async fn rename_container(&self, id: &str, new_name: &str) -> Result<()> {
        let url = build_url(
            &self.vpath(&format!("/containers/{}/rename", percent_encode(id))),
            &[("name", new_name.to_string())],
        );
        self.post_empty(&url).await
    }

    /// `GET /containers/{id}/stats?stream=false&one-shot=true` — fetch a single stats snapshot.
    pub async fn container_stats(&self, id: &str) -> Result<ContainerStats> {
        let url = build_url(
            &self.vpath(&format!("/containers/{}/stats", percent_encode(id))),
            &[
                ("stream", "false".to_string()),
                ("one-shot", "true".to_string()),
            ],
        );
        self.get_json(&url).await
    }

    /// `GET /containers/{id}/stats?stream=true` — stream live NDJSON resource stats.
    pub async fn container_stats_stream(&self, id: &str) -> Result<NdjsonStream<ContainerStats>> {
        let url = build_url(
            &self.vpath(&format!("/containers/{}/stats", percent_encode(id))),
            &[("stream", "true".to_string())],
        );
        let resp = self.send_stream_expect_ok("GET", &url, &[], None).await?;
        Ok(NdjsonStream::new(resp.body))
    }

    /// `POST /containers/{id}/wait` — block until container/VM exits and return exit code.
    pub async fn wait_container(&self, id: &str) -> Result<ContainerWaitResponse> {
        let path = self.vpath(&format!("/containers/{}/wait", percent_encode(id)));
        self.post_empty_json(&path).await
    }

    /// `DELETE /containers/{id}` — remove a container/VM.
    pub async fn remove_container(
        &self,
        id: &str,
        force: bool,
        remove_volumes: bool,
    ) -> Result<()> {
        let params = [
            ("force", force.to_string()),
            ("v", remove_volumes.to_string()),
        ];
        let url = build_url(
            &self.vpath(&format!("/containers/{}", percent_encode(id))),
            &params,
        );
        self.delete_empty(&url).await
    }

    /// `GET /containers/json` — list containers/VMs.
    pub async fn list_containers(
        &self,
        all: bool,
        filters: Option<&HashMap<String, Vec<String>>>,
    ) -> Result<Vec<ContainerSummary>> {
        let mut params = vec![("all", all.to_string())];
        if let Some(f) = filters
            && !f.is_empty()
        {
            params.push(("filters", serde_json::to_string(f)?));
        }
        let url = build_url(&self.vpath("/containers/json"), &params);
        self.get_json(&url).await
    }

    /// `GET /containers/{id}/json` — inspect detailed container/VM state and config.
    pub async fn inspect_container(&self, id: &str) -> Result<ContainerInspect> {
        let path = self.vpath(&format!("/containers/{}/json", percent_encode(id)));
        self.get_json(&path).await
    }

    /// `GET /containers/{id}/logs` — stream decoded stdout/stderr [`LogFrame`]s.
    pub async fn container_logs(
        &self,
        id: &str,
        follow: bool,
        stdout: bool,
        stderr: bool,
        tail: Option<&str>,
    ) -> Result<LogStream> {
        self.container_logs_with_opts(id, follow, stdout, stderr, tail, None, None, false)
            .await
    }

    /// `GET /containers/{id}/logs` with `since`, `until`, and `timestamps` query options.
    #[allow(clippy::too_many_arguments)]
    pub async fn container_logs_with_opts(
        &self,
        id: &str,
        follow: bool,
        stdout: bool,
        stderr: bool,
        tail: Option<&str>,
        since: Option<&str>,
        until: Option<&str>,
        timestamps: bool,
    ) -> Result<LogStream> {
        let mut params = vec![
            ("follow", follow.to_string()),
            ("stdout", stdout.to_string()),
            ("stderr", stderr.to_string()),
        ];
        if let Some(t) = tail {
            params.push(("tail", t.to_string()));
        }
        if let Some(s) = since {
            params.push(("since", s.to_string()));
        }
        if let Some(u) = until {
            params.push(("until", u.to_string()));
        }
        if timestamps {
            params.push(("timestamps", "true".to_string()));
        }
        let url = build_url(
            &self.vpath(&format!("/containers/{}/logs", percent_encode(id))),
            &params,
        );
        let resp = self.send_stream_expect_ok("GET", &url, &[], None).await?;
        let is_raw = resp
            .content_type()
            .is_some_and(|v| v.to_ascii_lowercase().contains("raw-stream"));
        if is_raw {
            Ok(LogStream::raw(resp.body))
        } else {
            Ok(LogStream::muxed(resp.body))
        }
    }

    /// `POST /containers/{id}/attach` — upgrade to a bidirectional [`HijackedStream`].
    pub async fn attach_container(&self, id: &str, tty: bool) -> Result<HijackedStream> {
        let params = [
            ("stream", "1".to_string()),
            ("stdin", "1".to_string()),
            ("stdout", "1".to_string()),
            ("stderr", "1".to_string()),
        ];
        let url = build_url(
            &self.vpath(&format!("/containers/{}/attach", percent_encode(id))),
            &params,
        );
        self.transport
            .request_upgrade("POST", &url, &[], None, tty, true)
            .await
    }

    /// `POST /containers/{id}/resize` — resize container/VM TTY window.
    pub async fn resize_container_tty(&self, id: &str, cols: u16, rows: u16) -> Result<()> {
        let params = [("w", cols.to_string()), ("h", rows.to_string())];
        let url = build_url(
            &self.vpath(&format!("/containers/{}/resize", percent_encode(id))),
            &params,
        );
        self.post_empty(&url).await
    }

    /// `HEAD /containers/{id}/archive` — check whether `guest_path` exists and whether it is a directory.
    ///
    /// Returns `Ok(Some(true))` for an existing directory, `Ok(Some(false))` for an existing file,
    /// and `Ok(None)` when `guest_path` does not exist (`404`).
    pub async fn stat_archive_is_dir(&self, id: &str, guest_path: &str) -> Result<Option<bool>> {
        use base64::Engine as _;
        let params = [("path", guest_path.to_string())];
        let url = build_url(
            &self.vpath(&format!("/containers/{}/archive", percent_encode(id))),
            &params,
        );
        let resp = self.transport.request("HEAD", &url, &[], None).await?;
        let status = resp.status;
        if status == 404 {
            let _ = resp.read_all_bytes().await;
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(resp.into_api_error().await);
        }
        let stat_hdr = resp
            .headers
            .get("x-docker-container-path-stat")
            .map(str::to_string);
        let _ = resp.read_all_bytes().await;
        if let Some(b64) = stat_hdr
            && let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
            && let Some(mode) = val.get("mode").and_then(|v| v.as_u64())
        {
            // Go `os.ModeDir = 1 << 31` (`2147483648`) or POSIX `S_IFDIR = 0o040000`.
            let is_dir = (mode & (1u64 << 31)) != 0 || ((mode & 0o170_000) == 0o040_000);
            return Ok(Some(is_dir));
        }
        Ok(Some(false))
    }

    /// `PUT /containers/{id}/archive` — upload tar bytes or a host file/directory path into `dst_path`.
    pub async fn put_archive(
        &self,
        id: &str,
        dst_path: &str,
        tar_bytes_or_dir: impl Into<TarInput>,
    ) -> Result<()> {
        let tar_bytes = match tar_bytes_or_dir.into() {
            TarInput::Bytes(b) => b,
            TarInput::Path(p) => pack_path_for_copy(&p).await?,
        };
        let params = [("path", dst_path.to_string())];
        let url = build_url(
            &self.vpath(&format!("/containers/{}/archive", percent_encode(id))),
            &params,
        );
        let resp = self
            .send_expect_ok(
                "PUT",
                &url,
                &[("Content-Type", "application/x-tar")],
                Some(&tar_bytes),
            )
            .await?;
        let _ = resp.read_all_bytes().await?;
        Ok(())
    }

    /// `PUT /containers/{id}/archive` — stream a tar archive from an [`AsyncRead`] using chunked encoding.
    pub async fn put_archive_reader<R: AsyncRead + Unpin + Send>(
        &self,
        id: &str,
        dst_path: &str,
        reader: R,
    ) -> Result<()> {
        let params = [("path", dst_path.to_string())];
        let url = build_url(
            &self.vpath(&format!("/containers/{}/archive", percent_encode(id))),
            &params,
        );
        let resp = self
            .transport
            .request_stream(
                "PUT",
                &url,
                &[("Content-Type", "application/x-tar")],
                reader,
            )
            .await?;
        if resp.is_success() {
            let _ = resp.read_all_bytes().await?;
            Ok(())
        } else {
            Err(resp.into_api_error().await)
        }
    }

    /// `GET /containers/{id}/archive` — download a tar archive stream from `src_path`.
    pub async fn get_archive_stream(&self, id: &str, src_path: &str) -> Result<ByteStream> {
        let params = [("path", src_path.to_string())];
        let url = build_url(
            &self.vpath(&format!("/containers/{}/archive", percent_encode(id))),
            &params,
        );
        let resp = self.send_stream_expect_ok("GET", &url, &[], None).await?;
        Ok(ByteStream::new(resp.body))
    }

    /// `GET /containers/{id}/archive` — download a tar archive from `src_path` into memory.
    pub async fn get_archive(&self, id: &str, src_path: &str) -> Result<Bytes> {
        self.get_archive_stream(id, src_path)
            .await?
            .collect_bytes()
            .await
    }

    /// Pack a host file or directory as tar and copy it into `vm_dst_dir` inside the VM.
    pub async fn copy_to_vm(
        &self,
        id: &str,
        host_path: impl AsRef<Path>,
        vm_dst_dir: &str,
    ) -> Result<()> {
        let tar_bytes = pack_path_for_copy(host_path.as_ref()).await?;
        self.put_archive(id, vm_dst_dir, tar_bytes).await
    }

    /// Download a tar archive from `vm_src_path` inside the VM and unpack it safely to `host_dst_dir`.
    pub async fn copy_from_vm(
        &self,
        id: &str,
        vm_src_path: &str,
        host_dst_dir: impl AsRef<Path>,
    ) -> Result<()> {
        let tar_bytes = self.get_archive(id, vm_src_path).await?;
        unpack_tar_to_dir(tar_bytes, host_dst_dir.as_ref()).await
    }

    // -----------------------------------------------------------------------
    // Exec
    // -----------------------------------------------------------------------

    /// `POST /containers/{id}/exec` — create an exec instance inside a running container/VM.
    pub async fn create_exec(
        &self,
        container_id: &str,
        req: &ExecCreateRequest,
    ) -> Result<ExecCreateResponse> {
        let path = self.vpath(&format!("/containers/{}/exec", percent_encode(container_id)));
        self.post_json(&path, req).await
    }

    /// `POST /exec/{id}/start` — start an exec instance and upgrade to a [`HijackedStream`].
    pub async fn start_exec(
        &self,
        exec_id: &str,
        detach: bool,
        tty: bool,
    ) -> Result<HijackedStream> {
        let path = self.vpath(&format!("/exec/{}/start", percent_encode(exec_id)));
        let req = ExecStartRequest {
            detach,
            tty,
            console_size: None,
        };
        let payload = serde_json::to_vec(&req)?;
        self.transport
            .request_upgrade(
                "POST",
                &path,
                &[("Content-Type", "application/json")],
                Some(&payload),
                tty,
                !detach,
            )
            .await
    }

    /// Convenience helper for `RunnerKit v2`: run a command inside a VM, collect
    /// demultiplexed stdout/stderr, and inspect the final exit code.
    pub async fn exec_collect(
        &self,
        container_id: &str,
        cmd: &[&str],
        env: Option<&[&str]>,
        workdir: Option<&str>,
    ) -> Result<ExecOutput> {
        let create_req = ExecCreateRequest {
            attach_stdin: Some(false),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            tty: Some(false),
            env: env.map(|slice| slice.iter().map(|s| (*s).to_string()).collect()),
            cmd: cmd.iter().map(|s| (*s).to_string()).collect(),
            working_dir: workdir.map(str::to_string),
            ..Default::default()
        };
        let created = self.create_exec(container_id, &create_req).await?;
        let stream = self.start_exec(&created.id, false, false).await?;
        let (stdout, stderr) = stream.read_to_output().await?;

        let mut inspect = self.inspect_exec(&created.id).await?;
        let mut attempts = 0usize;
        while inspect.running && attempts < 203 {
            let backoff_ms = match attempts {
                0 => 1,
                1 => 2,
                2 => 5,
                _ => 10,
            };
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            inspect = self.inspect_exec(&created.id).await?;
            attempts += 1;
        }
        let exit_code = inspect.exit_code.ok_or_else(|| {
            ClientError::Protocol(format!("exec `{}` finished without exit code", created.id))
        })?;

        Ok(ExecOutput {
            exit_code,
            stdout,
            stderr,
        })
    }

    /// `POST /exec/{id}/resize` — resize an exec session's PTY window.
    pub async fn resize_exec(&self, exec_id: &str, cols: u16, rows: u16) -> Result<()> {
        let params = [("w", cols.to_string()), ("h", rows.to_string())];
        let url = build_url(
            &self.vpath(&format!("/exec/{}/resize", percent_encode(exec_id))),
            &params,
        );
        self.post_empty(&url).await
    }

    /// `GET /exec/{id}/json` — inspect exec process status and exit code.
    pub async fn inspect_exec(&self, exec_id: &str) -> Result<ExecInspect> {
        let path = self.vpath(&format!("/exec/{}/json", percent_encode(exec_id)));
        self.get_json(&path).await
    }

    // -----------------------------------------------------------------------
    // Images & Build
    // -----------------------------------------------------------------------

    /// `POST /images/create` — pull an image and stream NDJSON progress updates.
    pub async fn pull_image(
        &self,
        from_image: &str,
        tag: Option<&str>,
        platform: Option<&str>,
        registry_auth: Option<&RegistryAuth>,
    ) -> Result<NdjsonStream<PullProgress>> {
        self.pull_image_with_opts(from_image, tag, platform, registry_auth, false)
            .await
    }

    /// `POST /images/create` — pull an image with optional `--flatten` materialization on non-Reflink filesystems.
    pub async fn pull_image_with_opts(
        &self,
        from_image: &str,
        tag: Option<&str>,
        platform: Option<&str>,
        registry_auth: Option<&RegistryAuth>,
        flatten: bool,
    ) -> Result<NdjsonStream<PullProgress>> {
        let mut params = vec![("fromImage", from_image.to_string())];
        if let Some(t) = tag {
            params.push(("tag", t.to_string()));
        }
        if let Some(p) = platform {
            params.push(("platform", p.to_string()));
        }
        if flatten {
            params.push(("flatten", "1".to_string()));
        }
        let url = build_url(&self.vpath("/images/create"), &params);

        let auth_header = registry_auth
            .map(RegistryAuth::to_header_value)
            .transpose()?;
        let mut headers = Vec::new();
        if let Some(val) = auth_header.as_deref() {
            headers.push(("X-Registry-Auth", val));
        }

        let resp = self
            .send_stream_expect_ok("POST", &url, &headers, None)
            .await?;
        Ok(NdjsonStream::new(resp.body))
    }

    /// `POST /images/{name}/push` — push an image and stream NDJSON progress updates.
    pub async fn push_image(
        &self,
        name: &str,
        tag: Option<&str>,
        registry_auth: Option<&RegistryAuth>,
    ) -> Result<NdjsonStream<PushProgress>> {
        let mut params = Vec::new();
        if let Some(t) = tag {
            params.push(("tag", t.to_string()));
        }
        let url = build_url(
            &self.vpath(&format!("/images/{}/push", percent_encode(name))),
            &params,
        );

        let auth_header = registry_auth
            .map(RegistryAuth::to_header_value)
            .transpose()?;
        let mut headers = Vec::new();
        if let Some(val) = auth_header.as_deref() {
            headers.push(("X-Registry-Auth", val));
        }

        let resp = self
            .send_stream_expect_ok("POST", &url, &headers, None)
            .await?;
        Ok(NdjsonStream::new(resp.body))
    }

    /// `GET /images/json` — list cached local images.
    pub async fn list_images(&self, all: bool) -> Result<Vec<ImageSummary>> {
        self.list_images_filtered(all, None).await
    }

    /// `GET /images/json` — list cached local images with optional Docker JSON `filters`.
    pub async fn list_images_filtered(
        &self,
        all: bool,
        filters: Option<&HashMap<String, Vec<String>>>,
    ) -> Result<Vec<ImageSummary>> {
        let mut params = vec![("all", all.to_string())];
        if let Some(f) = filters
            && !f.is_empty()
        {
            params.push(("filters", serde_json::to_string(f)?));
        }
        let url = build_url(&self.vpath("/images/json"), &params);
        self.get_json(&url).await
    }

    /// `GET /images/{name}/json` — inspect image metadata and rootfs layers.
    pub async fn inspect_image(&self, name: &str) -> Result<ImageInspect> {
        let path = self.vpath(&format!("/images/{}/json", percent_encode(name)));
        self.get_json(&path).await
    }

    /// `POST /images/{src}/tag` — tag an existing image under `repo[:tag]`.
    pub async fn tag_image(&self, src: &str, repo: &str, tag: Option<&str>) -> Result<()> {
        let mut params = vec![("repo", repo.to_string())];
        if let Some(t) = tag {
            params.push(("tag", t.to_string()));
        }
        let url = build_url(
            &self.vpath(&format!("/images/{}/tag", percent_encode(src))),
            &params,
        );
        self.post_empty(&url).await
    }

    /// `DELETE /images/{name}` — remove an image.
    pub async fn remove_image(&self, name: &str, force: bool) -> Result<Vec<Value>> {
        let url = build_url(
            &self.vpath(&format!("/images/{}", percent_encode(name))),
            &[("force", force.to_string())],
        );
        self.delete_json(&url).await
    }

    /// `POST /commit` — commit a container/VM state into a new image.
    pub async fn commit_container(
        &self,
        container_id: &str,
        repo: Option<&str>,
        tag: Option<&str>,
        comment: Option<&str>,
        changes: Option<&[&str]>,
    ) -> Result<CommitResponse> {
        self.commit_container_with_opts(container_id, repo, tag, comment, changes, false)
            .await
    }

    /// `POST /commit` — commit a container/VM state into a new image with optional `--squash`.
    pub async fn commit_container_with_opts(
        &self,
        container_id: &str,
        repo: Option<&str>,
        tag: Option<&str>,
        comment: Option<&str>,
        changes: Option<&[&str]>,
        squash: bool,
    ) -> Result<CommitResponse> {
        self.commit_container_with_flatten(container_id, repo, tag, comment, changes, squash, false)
            .await
    }

    /// `POST /commit` — commit a container/VM state into a new image with `--squash` and `--flatten` options.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_container_with_flatten(
        &self,
        container_id: &str,
        repo: Option<&str>,
        tag: Option<&str>,
        comment: Option<&str>,
        changes: Option<&[&str]>,
        squash: bool,
        flatten: bool,
    ) -> Result<CommitResponse> {
        let mut params = vec![("container", container_id.to_string())];
        if let Some(r) = repo {
            params.push(("repo", r.to_string()));
        }
        if let Some(t) = tag {
            params.push(("tag", t.to_string()));
        }
        if let Some(c) = comment {
            params.push(("comment", c.to_string()));
        }
        if squash {
            params.push(("squash", "1".to_string()));
        }
        if flatten {
            params.push(("flatten", "1".to_string()));
        }
        if let Some(ch) = changes {
            for item in ch {
                params.push(("changes", (*item).to_string()));
            }
        }
        let url = build_url(&self.vpath("/commit"), &params);
        self.post_empty_json(&url).await
    }

    /// `POST /build` — build an image from a tar archive or context directory and stream build logs.
    pub async fn build_image(
        &self,
        context_dir_or_tar: impl Into<TarInput>,
        dockerfile: Option<&str>,
        tag: Option<&str>,
        platform: Option<&str>,
        build_args: Option<&HashMap<String, String>>,
        no_cache: bool,
    ) -> Result<NdjsonStream<BuildProgress>> {
        self.build_image_with_opts(
            context_dir_or_tar,
            dockerfile,
            tag,
            platform,
            build_args,
            no_cache,
            false,
        )
        .await
    }

    /// `POST /build` — build an image with optional `--squash` flattening.
    #[allow(clippy::too_many_arguments)]
    pub async fn build_image_with_opts(
        &self,
        context_dir_or_tar: impl Into<TarInput>,
        dockerfile: Option<&str>,
        tag: Option<&str>,
        platform: Option<&str>,
        build_args: Option<&HashMap<String, String>>,
        no_cache: bool,
        squash: bool,
    ) -> Result<NdjsonStream<BuildProgress>> {
        self.build_image_with_flatten(
            context_dir_or_tar,
            dockerfile,
            tag,
            platform,
            build_args,
            no_cache,
            squash,
            false,
        )
        .await
    }

    /// `POST /build` — build an image with `--squash` and `--flatten` options.
    #[allow(clippy::too_many_arguments)]
    pub async fn build_image_with_flatten(
        &self,
        context_dir_or_tar: impl Into<TarInput>,
        dockerfile: Option<&str>,
        tag: Option<&str>,
        platform: Option<&str>,
        build_args: Option<&HashMap<String, String>>,
        no_cache: bool,
        squash: bool,
        flatten: bool,
    ) -> Result<NdjsonStream<BuildProgress>> {
        let tar_bytes = match context_dir_or_tar.into() {
            TarInput::Bytes(b) => b,
            TarInput::Path(p) => pack_dir_contents(&p).await?,
        };
        let mut params = vec![("nocache", no_cache.to_string())];
        if squash {
            params.push(("squash", "1".to_string()));
        }
        if flatten {
            params.push(("flatten", "1".to_string()));
        }
        if let Some(df) = dockerfile {
            params.push(("dockerfile", df.to_string()));
        }
        if let Some(t) = tag {
            params.push(("t", t.to_string()));
        }
        if let Some(p) = platform {
            params.push(("platform", p.to_string()));
        }
        if let Some(args) = build_args
            && !args.is_empty()
        {
            params.push(("buildargs", serde_json::to_string(args)?));
        }
        let url = build_url(&self.vpath("/build"), &params);
        let resp = self
            .send_stream_expect_ok(
                "POST",
                &url,
                &[("Content-Type", "application/x-tar")],
                Some(&tar_bytes),
            )
            .await?;
        Ok(NdjsonStream::new(resp.body))
    }

    /// `GET /images/get` — stream a Docker + OCI dual-compatible tar archive of one or more images (`docker save`).
    pub async fn save_images_stream(&self, names: &[String]) -> Result<ByteStream> {
        let params: Vec<(&str, String)> = names.iter().map(|n| ("names", n.clone())).collect();
        let url = build_url(&self.vpath("/images/get"), &params);
        let resp = self.send_stream_expect_ok("GET", &url, &[], None).await?;
        Ok(ByteStream::new(resp.body))
    }

    /// `POST /images/load` — stream a tar archive into `oskitd` (`docker load`) and return NDJSON progress.
    pub async fn load_images_stream<R: AsyncRead + Unpin + Send>(
        &self,
        reader: R,
        quiet: bool,
    ) -> Result<NdjsonStream<ImageProgress>> {
        let params = [("quiet", if quiet { "1" } else { "0" }.to_string())];
        let url = build_url(&self.vpath("/images/load"), &params);
        let resp = self
            .transport
            .request_stream("POST", &url, &[("Content-Type", "application/x-tar")], reader)
            .await?;
        if resp.is_success() {
            Ok(NdjsonStream::new(resp.body))
        } else {
            Err(resp.into_api_error().await)
        }
    }

    // -----------------------------------------------------------------------
    // Volumes
    // -----------------------------------------------------------------------

    /// `POST /volumes/create` — create a named volume (use [`VolumeCreateRequest::oskit_block`] for block volumes).
    pub async fn create_volume(&self, req: &VolumeCreateRequest) -> Result<Volume> {
        self.post_json(&self.vpath("/volumes/create"), req).await
    }

    /// `GET /volumes` — list volumes.
    pub async fn list_volumes(&self) -> Result<VolumeListResponse> {
        self.list_volumes_filtered(None).await
    }

    /// `GET /volumes` — list volumes matching optional Docker JSON `filters`.
    pub async fn list_volumes_filtered(
        &self,
        filters: Option<&HashMap<String, Vec<String>>>,
    ) -> Result<VolumeListResponse> {
        let mut params = Vec::new();
        if let Some(f) = filters
            && !f.is_empty()
        {
            params.push(("filters", serde_json::to_string(f)?));
        }
        let url = build_url(&self.vpath("/volumes"), &params);
        self.get_json(&url).await
    }

    /// `GET /volumes/{name}` — inspect a volume.
    pub async fn inspect_volume(&self, name: &str) -> Result<Volume> {
        let path = self.vpath(&format!("/volumes/{}", percent_encode(name)));
        self.get_json(&path).await
    }

    /// `DELETE /volumes/{name}` — remove a volume.
    pub async fn remove_volume(&self, name: &str, force: bool) -> Result<()> {
        let url = build_url(
            &self.vpath(&format!("/volumes/{}", percent_encode(name))),
            &[("force", force.to_string())],
        );
        self.delete_empty(&url).await
    }

    /// `POST /volumes/prune` — remove unused volumes.
    pub async fn prune_volumes(&self) -> Result<VolumePruneResponse> {
        self.prune_volumes_filtered(None).await
    }

    /// `POST /volumes/prune` — remove unused volumes matching optional Docker JSON `filters`.
    pub async fn prune_volumes_filtered(
        &self,
        filters: Option<&HashMap<String, Vec<String>>>,
    ) -> Result<VolumePruneResponse> {
        let mut params = Vec::new();
        if let Some(f) = filters
            && !f.is_empty()
        {
            params.push(("filters", serde_json::to_string(f)?));
        }
        let url = build_url(&self.vpath("/volumes/prune"), &params);
        self.post_empty_json(&url).await
    }

    // -----------------------------------------------------------------------
    // Networks
    // -----------------------------------------------------------------------

    /// `POST /networks/create` — create a virtual network.
    pub async fn create_network(&self, req: &NetworkCreateRequest) -> Result<NetworkCreateResponse> {
        self.post_json(&self.vpath("/networks/create"), req).await
    }

    /// `GET /networks` — list virtual networks.
    pub async fn list_networks(&self) -> Result<Vec<NetworkInspect>> {
        self.get_json(&self.vpath("/networks")).await
    }

    /// `GET /networks/{id}` — inspect a virtual network.
    pub async fn inspect_network(&self, id: &str) -> Result<NetworkInspect> {
        let path = self.vpath(&format!("/networks/{}", percent_encode(id)));
        self.get_json(&path).await
    }

    /// `POST /networks/{id}/connect` — connect a container/VM to a network.
    pub async fn connect_network(
        &self,
        net_id: &str,
        container_id: &str,
        aliases: Option<&[&str]>,
    ) -> Result<()> {
        let req = NetworkConnectRequest {
            container: container_id.to_string(),
            endpoint_config: aliases.map(|a| EndpointSettings {
                aliases: Some(a.iter().map(|s| (*s).to_string()).collect()),
                ..Default::default()
            }),
        };
        let path = self.vpath(&format!("/networks/{}/connect", percent_encode(net_id)));
        let payload = serde_json::to_vec(&req)?;
        let resp = self
            .send_expect_ok(
                "POST",
                &path,
                &[("Content-Type", "application/json")],
                Some(&payload),
            )
            .await?;
        let _ = resp.read_all_bytes().await?;
        Ok(())
    }

    /// `POST /networks/{id}/disconnect` — disconnect a container/VM from a network.
    pub async fn disconnect_network(
        &self,
        net_id: &str,
        container_id: &str,
        force: bool,
    ) -> Result<()> {
        let req = NetworkDisconnectRequest {
            container: container_id.to_string(),
            force: Some(force),
        };
        let path = self.vpath(&format!("/networks/{}/disconnect", percent_encode(net_id)));
        let payload = serde_json::to_vec(&req)?;
        let resp = self
            .send_expect_ok(
                "POST",
                &path,
                &[("Content-Type", "application/json")],
                Some(&payload),
            )
            .await?;
        let _ = resp.read_all_bytes().await?;
        Ok(())
    }

    /// `DELETE /networks/{id}` — remove a virtual network.
    pub async fn remove_network(&self, id: &str) -> Result<()> {
        let path = self.vpath(&format!("/networks/{}", percent_encode(id)));
        self.delete_empty(&path).await
    }

    // -----------------------------------------------------------------------
    // OSKit VM extensions (`/oskit/v1/*`, always unversioned)
    // -----------------------------------------------------------------------

    /// `POST /oskit/v1/snapshots/warmup` — pre-warm a `SharedRam` fast-boot snapshot.
    pub async fn warmup_snapshot(&self, req: &WarmupRequest) -> Result<WarmupResponse> {
        self.warmup_snapshot_with_tier(req, None).await
    }

    /// `POST /oskit/v1/snapshots/warmup` — pre-warm a snapshot with optional explicit `--tier`.
    pub async fn warmup_snapshot_with_tier(
        &self,
        req: &WarmupRequest,
        tier: Option<&str>,
    ) -> Result<WarmupResponse> {
        let url = match tier.map(str::trim).filter(|s| !s.is_empty()) {
            Some(t) => build_url("/oskit/v1/snapshots/warmup", &[("tier", t.to_string())]),
            None => "/oskit/v1/snapshots/warmup".to_string(),
        };
        self.post_json(&url, req).await
    }

    /// `GET /oskit/v1/snapshots` — list cached fast-boot snapshots.
    pub async fn list_snapshots(&self) -> Result<Vec<SnapshotSummary>> {
        self.get_json("/oskit/v1/snapshots").await
    }

    /// `DELETE /oskit/v1/snapshots/{id}` — remove a single snapshot.
    pub async fn remove_snapshot(&self, id: &str) -> Result<()> {
        let path = format!("/oskit/v1/snapshots/{}", percent_encode(id));
        self.delete_empty(&path).await
    }

    /// `POST /oskit/v1/snapshots/prune` — remove unused or stale snapshots.
    pub async fn prune_snapshots(&self) -> Result<SnapshotPruneResponse> {
        self.post_empty_json("/oskit/v1/snapshots/prune").await
    }

    /// `GET /oskit/v1/storage/status` — inspect OSKit storage pool usage and reflink support.
    pub async fn storage_status(&self) -> Result<StorageStatus> {
        self.get_json("/oskit/v1/storage/status").await
    }

    /// `POST /oskit/v1/storage/reclaim` — trigger sparse hole punching / space reclamation.
    pub async fn storage_reclaim(&self, volume: Option<&str>) -> Result<ReclaimResponse> {
        let req = ReclaimRequest {
            volume: volume.map(str::to_string),
        };
        self.post_json("/oskit/v1/storage/reclaim", &req).await
    }

    /// `GET /oskit/v1/registry/config` — retrieve insecure registries and mirrors.
    pub async fn registry_config_get(&self) -> Result<RegistryConfig> {
        self.get_json("/oskit/v1/registry/config").await
    }

    /// `POST /oskit/v1/registry/insecure` — add an insecure (plain HTTP) registry entry.
    pub async fn registry_insecure_add(&self, host_port: &str) -> Result<RegistryConfig> {
        let req = RegistryInsecureRequest {
            host_port: host_port.to_string(),
        };
        self.post_json("/oskit/v1/registry/insecure", &req).await
    }

    /// `DELETE /oskit/v1/registry/insecure?host_port=...` — remove an insecure registry entry.
    pub async fn registry_insecure_remove(&self, host_port: &str) -> Result<RegistryConfig> {
        let url = build_url(
            "/oskit/v1/registry/insecure",
            &[("host_port", host_port.to_string())],
        );
        self.delete_json(&url).await
    }

    /// `POST /oskit/v1/registry/mirrors` — register a pull mirror endpoint for an upstream registry.
    pub async fn registry_mirror_add(&self, upstream: &str, mirror: &str) -> Result<RegistryConfig> {
        let req = RegistryMirrorAddRequest {
            upstream: upstream.to_string(),
            mirror: mirror.to_string(),
        };
        self.post_json("/oskit/v1/registry/mirrors", &req).await
    }

    /// `DELETE /oskit/v1/registry/mirrors` — remove one mirror or all mirrors for an upstream registry.
    pub async fn registry_mirror_remove(
        &self,
        upstream: &str,
        mirror: Option<&str>,
    ) -> Result<RegistryConfig> {
        let mut params = vec![("upstream", upstream.to_string())];
        if let Some(m) = mirror {
            params.push(("mirror", m.to_string()));
        }
        let url = build_url("/oskit/v1/registry/mirrors", &params);
        self.delete_json(&url).await
    }

    /// `POST /oskit/v1/images/manifest-create` — create or amend a locally staged manifest list.
    pub async fn manifest_create(
        &self,
        req: &ManifestCreateRequest,
    ) -> Result<ManifestCreateResponse> {
        self.post_json("/oskit/v1/images/manifest-create", req).await
    }

    /// `GET /oskit/v1/images/manifest-inspect` — inspect a local staged manifest list or remote OCI Image Index.
    pub async fn manifest_inspect(
        &self,
        reference: &str,
        insecure: bool,
        remote: bool,
    ) -> Result<Value> {
        let mut params = vec![("ref", reference.to_string())];
        if insecure {
            params.push(("insecure", "1".to_string()));
        }
        if remote {
            params.push(("remote", "1".to_string()));
        }
        let url = build_url("/oskit/v1/images/manifest-inspect", &params);
        self.get_json(&url).await
    }

    /// `POST /oskit/v1/images/manifest-push` — push a multi-arch OCI Image Index combining local member images.
    pub async fn push_multiarch_manifest(
        &self,
        req: &ManifestPushRequest,
    ) -> Result<ManifestPushResponse> {
        self.push_multiarch_manifest_with_opts(req, false).await
    }

    /// `POST /oskit/v1/images/manifest-push` — push a staged or ad-hoc multi-arch OCI Image Index.
    pub async fn push_multiarch_manifest_with_opts(
        &self,
        req: &ManifestPushRequest,
        purge: bool,
    ) -> Result<ManifestPushResponse> {
        let url = if purge {
            build_url("/oskit/v1/images/manifest-push", &[("purge", "1".to_string())])
        } else {
            "/oskit/v1/images/manifest-push".to_string()
        };
        self.post_json(&url, req).await
    }

    /// `GET /oskit/v1/containers/{id}/vnc` — query the active VNC endpoint for a running VM.
    pub async fn container_vnc(&self, id: &str) -> Result<ContainerVncResponse> {
        let path = format!("/oskit/v1/containers/{}/vnc", percent_encode(id));
        self.get_json(&path).await
    }

    /// `POST /oskit/v1/containers/{id}/fork` — cold or live fork a container/VM into 1..N independent clones.
    pub async fn fork_container(
        &self,
        id: &str,
        req: &ContainerForkRequest,
    ) -> Result<ContainerForkResponse> {
        let path = format!("/oskit/v1/containers/{}/fork", percent_encode(id));
        self.post_json(&path, req).await
    }

    /// `POST /oskit/v1/standby` — configure or remove a pre-warmed paused standby VM pool.
    pub async fn set_standby_pool(&self, req: &StandbyPoolSpec) -> Result<StandbyPoolStatus> {
        self.post_json("/oskit/v1/standby", req).await
    }

    /// `GET /oskit/v1/standby` — list configured standby VM pools and hit statistics.
    pub async fn list_standby_pools(&self) -> Result<Vec<StandbyPoolStatus>> {
        self.get_json("/oskit/v1/standby").await
    }

    /// `GET /oskit/v1/doctor` — run daemon-side virtualization and dependency diagnostics.
    pub async fn doctor(&self) -> Result<DoctorReport> {
        self.get_json("/oskit/v1/doctor").await
    }

    /// `GET /oskit/v1/providers` — list discovered out-of-process external runtime provider plugins.
    pub async fn list_providers(&self) -> Result<Vec<ExternalProviderInfo>> {
        self.get_json("/oskit/v1/providers").await
    }
}
