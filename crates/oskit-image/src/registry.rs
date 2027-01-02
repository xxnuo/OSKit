//! OCI Distribution Specification v2 HTTP/HTTPS registry client.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use futures_util::StreamExt;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Client, Method, Response, StatusCode};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::chunker::{
    DEFAULT_PULL_CONCURRENCY, SparseWriter, apply_qcow2_delta_in_place_opts,
    clone_raw_cow_or_sparse, decompress_zstd_chunk_to_sparse, make_file_writable,
    seal_file_readonly, sparse_allocated_bytes, unpack_boot_tar_zstd,
};
use crate::error::{ImageError, Result};
use crate::imagedb::{
    ImageDb, ImageRecord, RegistryConfig, compute_raw_fingerprint, now_rfc3339,
};
use crate::qcow2_delta::materialize_delta_disk_from_parent;
use crate::reference::{ImageRef, Platform, strip_port};
use crate::spec::{
    ContainerImageConfig, DeltaLayerMeta, MEDIA_TYPE_DOCKER_MANIFEST_LIST,
    MEDIA_TYPE_DOCKER_MANIFEST_V2, MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_MANIFEST,
    ManifestDocument, OciImageIndex, VmImageConfig, apply_container_layer_to_dir, sha256_digest,
};

const ACCEPT_MANIFEST_HEADER: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

/// Default streaming chunk size (16 MiB) for OCI blob uploads.
pub const DEFAULT_PUSH_CHUNK_SIZE: usize = 16 * 1024 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_TRANSIENT_RETRIES: usize = 3;
const INITIAL_RETRY_BACKOFF_MS: u64 = 200;
const BLOB_DOWNLOAD_BUF_BYTES: usize = 512 * 1024;
const MAX_DELTA_PREFETCH_CONCURRENCY: usize = 4;

struct TempFileCleanup(Option<PathBuf>);

impl TempFileCleanup {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

/// Options controlling [`RegistryClient::pull`].
#[derive(Debug, Clone)]
pub struct PullOptions {
    /// Target platform to pick from multi-arch image index (defaults to host platform).
    pub platform: Option<Platform>,
    /// Maximum concurrent chunk downloads/decompressions (default `8`).
    pub concurrency: usize,
    /// Seal resulting `base.raw` / `base.qcow2` as `0444` read-only.
    pub seal_readonly: bool,
    /// Extract standard OCI/Docker container rootfs layers when pulling a container image.
    pub extract_container_rootfs: bool,
    /// On non-Reflink filesystems (ext4/NTFS), flatten derived images into a standalone `base.raw`
    /// instead of keeping a space-saving read-only `base.qcow2` backed by a local parent `base.raw`.
    pub flatten: bool,
}

impl Default for PullOptions {
    fn default() -> Self {
        Self {
            platform: None,
            concurrency: DEFAULT_PULL_CONCURRENCY,
            seal_readonly: true,
            extract_container_rootfs: true,
            flatten: false,
        }
    }
}

/// Summary returned by [`RegistryClient::push`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushResult {
    pub reference: String,
    pub manifest_digest: String,
    pub uploaded_blobs: usize,
    pub skipped_blobs: usize,
    pub uploaded_bytes: u64,
}

/// Parsed `WWW-Authenticate` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthChallenge {
    Bearer {
        realm: String,
        service: Option<String>,
        scope: Option<String>,
    },
    Basic {
        realm: Option<String>,
    },
}

#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
    expires_in: Option<u64>,
}

/// OCI Distribution Spec v2 client supporting plaintext loopback/insecure registries,
/// Bearer token exchange, `~/.docker/config.json` Basic auth, chunked streaming pull,
/// and deduplicated push.
#[derive(Clone)]
pub struct RegistryClient {
    http: Client,
    basic_auths: Arc<Mutex<HashMap<String, String>>>,
    tokens: Arc<Mutex<HashMap<String, CachedToken>>>,
    /// Most recent `(cache_key, token)` used per registry host so streaming `PATCH`/`PUT`
    /// requests send `Authorization: Bearer ...` on the first attempt without double-uploading.
    host_tokens: Arc<Mutex<HashMap<String, (String, String)>>>,
    registry_config: RegistryConfig,
    /// Chunk size for streaming `PATCH` + `PUT` blob uploads (defaults to 16 MiB).
    push_chunk_size: usize,
}

#[derive(Debug, Clone)]
struct PullEndpoint {
    base_url: String,
    auth_host: String,
    is_mirror: bool,
}

impl RegistryClient {
    /// Creates a new client loading credentials from `~/.docker/config.json` when present.
    pub fn new(registry_config: RegistryConfig) -> Result<Self> {
        let http = Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .read_timeout(DEFAULT_READ_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()?;
        let basic_auths = load_docker_config_auths();
        Ok(Self {
            http,
            basic_auths: Arc::new(Mutex::new(basic_auths)),
            tokens: Arc::new(Mutex::new(HashMap::new())),
            host_tokens: Arc::new(Mutex::new(HashMap::new())),
            registry_config,
            push_chunk_size: DEFAULT_PUSH_CHUNK_SIZE,
        })
    }

    /// Creates a client using `db`'s persisted registry configuration.
    pub fn from_db(db: &ImageDb) -> Result<Self> {
        Self::new(db.registry_config()?)
    }

    /// Rebuilds the underlying HTTP client with custom connection and total request timeouts.
    pub fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self> {
        let read_timeout = request_timeout.min(DEFAULT_READ_TIMEOUT);
        self.http = Client::builder()
            .connect_timeout(connect_timeout)
            .read_timeout(read_timeout)
            .timeout(request_timeout)
            .build()?;
        Ok(self)
    }

    /// Configures chunk size for streaming `PATCH` + `PUT` blob uploads.
    pub fn with_push_chunk_size(mut self, chunk_size: usize) -> Self {
        self.push_chunk_size = chunk_size.max(64 * 1024);
        self
    }

    /// Registers Basic authentication credentials for a registry host.
    pub fn set_credentials(&self, host: &str, username: &str, password: &str) {
        let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
        let mut guard = self.basic_auths.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(host.trim().to_ascii_lowercase(), encoded);
    }

    fn base_url(&self, registry: &str) -> String {
        let scheme = if self.registry_config.is_insecure(registry) {
            "http"
        } else {
            "https"
        };
        let host = if registry.eq_ignore_ascii_case("docker.io") {
            "registry-1.docker.io"
        } else {
            registry
        };
        format!("{scheme}://{host}")
    }

    /// Builds ordered pull endpoints (`[mirror_1, mirror_2, ..., upstream]`) for `image_ref`.
    fn pull_endpoints(&self, image_ref: &ImageRef) -> Vec<PullEndpoint> {
        let mut endpoints = Vec::new();
        for raw_mirror in self.registry_config.mirrors_for(&image_ref.registry) {
            let trimmed = raw_mirror.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let (scheme, rest) = if let Some(after) = trimmed.strip_prefix("http://") {
                ("http", after.trim_end_matches('/'))
            } else if let Some(after) = trimmed.strip_prefix("https://") {
                ("https", after.trim_end_matches('/'))
            } else {
                let host_only = trimmed.split('/').next().unwrap_or(trimmed);
                let sc = if self.registry_config.is_insecure(host_only) {
                    "http"
                } else {
                    "https"
                };
                (sc, trimmed)
            };
            if rest.is_empty() {
                continue;
            }
            let auth_host = rest.split('/').next().unwrap_or(rest).to_string();
            endpoints.push(PullEndpoint {
                base_url: format!("{scheme}://{rest}"),
                auth_host,
                is_mirror: true,
            });
        }
        endpoints.push(PullEndpoint {
            base_url: self.base_url(&image_ref.registry),
            auth_host: image_ref.registry.clone(),
            is_mirror: false,
        });
        endpoints
    }

    fn lookup_basic_auth(&self, registry: &str) -> Option<String> {
        let guard = self.basic_auths.lock().unwrap_or_else(|e| e.into_inner());
        let lower = registry.trim().to_ascii_lowercase();
        if let Some(v) = guard.get(&lower) {
            return Some(v.clone());
        }
        let bare = strip_port(&lower);
        if let Some(v) = guard.get(bare) {
            return Some(v.clone());
        }
        if lower == "docker.io" || lower == "registry-1.docker.io" {
            for alias in [
                "https://index.docker.io/v1/",
                "index.docker.io",
                "docker.io",
                "registry-1.docker.io",
            ] {
                if let Some(v) = guard.get(alias) {
                    return Some(v.clone());
                }
            }
        }
        None
    }

    fn lookup_cached_host_bearer(&self, registry: &str) -> Option<(String, String)> {
        let lower = registry.trim().to_ascii_lowercase();
        let entry = {
            let guard = self.host_tokens.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&lower).cloned()
        }?;
        let valid = {
            let guard = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .get(&entry.0)
                .is_some_and(|cached| cached.expires_at > Instant::now())
        };
        if valid { Some(entry) } else { None }
    }

    fn invalidate_bearer_cache(&self, registry: &str, cache_key: Option<&str>) {
        let lower = registry.trim().to_ascii_lowercase();
        let mut evicted_key = cache_key.map(str::to_string);
        {
            let mut ht = self.host_tokens.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((prev_key, _)) = ht.remove(&lower)
                && evicted_key.is_none()
            {
                evicted_key = Some(prev_key);
            }
        }
        if let Some(key) = evicted_key {
            let mut toks = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
            toks.remove(&key);
        }
    }

    async fn exchange_bearer_token(
        &self,
        registry: &str,
        realm: &str,
        service: Option<&str>,
        scope: Option<&str>,
        force_refresh: bool,
    ) -> Result<String> {
        let cache_key = format!(
            "{}|{}|{}",
            realm,
            service.unwrap_or(""),
            scope.unwrap_or("")
        );
        if force_refresh {
            self.invalidate_bearer_cache(registry, Some(&cache_key));
        } else {
            let guard = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&cache_key)
                && cached.expires_at > Instant::now()
            {
                let token = cached.token.clone();
                drop(guard);
                let mut ht = self.host_tokens.lock().unwrap_or_else(|e| e.into_inner());
                ht.insert(
                    registry.trim().to_ascii_lowercase(),
                    (cache_key, token.clone()),
                );
                return Ok(token);
            }
        }

        let mut query = Vec::new();
        if let Some(svc) = service {
            query.push(("service", svc));
        }
        if let Some(sc) = scope {
            query.push(("scope", sc));
        }

        let basic = self.lookup_basic_auth(registry);
        let resp = self
            .send_with_transient_retry(|| {
                let mut req = self.http.get(realm).query(&query);
                if let Some(ref b) = basic {
                    req = req.header(AUTHORIZATION, format!("Basic {b}"));
                }
                req
            })
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ImageError::RegistryAuth {
                url: realm.to_string(),
                reason: format!("token endpoint returned {status}: {body}"),
            });
        }
        let parsed: TokenResponse = resp.json().await?;
        let token = parsed
            .token
            .or(parsed.access_token)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| ImageError::RegistryAuth {
                url: realm.to_string(),
                reason: "token response missing token/access_token".to_string(),
            })?;
        let ttl = parsed.expires_in.unwrap_or(300).saturating_sub(15).max(10);
        {
            let mut guard = self.tokens.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(
                cache_key.clone(),
                CachedToken {
                    token: token.clone(),
                    expires_at: Instant::now() + Duration::from_secs(ttl),
                },
            );
        }
        {
            let mut ht = self.host_tokens.lock().unwrap_or_else(|e| e.into_inner());
            ht.insert(
                registry.trim().to_ascii_lowercase(),
                (cache_key, token.clone()),
            );
        }
        Ok(token)
    }

    async fn send_with_transient_retry<F>(&self, make_req: F) -> Result<Response>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        let mut last_err: Option<ImageError> = None;
        for attempt in 0..MAX_TRANSIENT_RETRIES {
            match make_req().send().await {
                Ok(resp) => {
                    let st = resp.status();
                    if is_transient_status(st) && attempt + 1 < MAX_TRANSIENT_RETRIES {
                        let delay = Duration::from_millis(
                            INITIAL_RETRY_BACKOFF_MS.saturating_mul(1u64 << attempt),
                        );
                        tracing::warn!(
                            status = st.as_u16(),
                            attempt = attempt + 1,
                            delay_ms = delay.as_millis() as u64,
                            "transient registry HTTP error; retrying"
                        );
                        drop(resp);
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    let retryable = is_transient_reqwest_error(&err);
                    if retryable && attempt + 1 < MAX_TRANSIENT_RETRIES {
                        let delay = Duration::from_millis(
                            INITIAL_RETRY_BACKOFF_MS.saturating_mul(1u64 << attempt),
                        );
                        tracing::warn!(
                            error = %err,
                            attempt = attempt + 1,
                            delay_ms = delay.as_millis() as u64,
                            "transient registry network error; retrying"
                        );
                        last_err = Some(err.into());
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    return Err(err.into());
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            ImageError::Io(io::Error::other("registry request failed after retries"))
        }))
    }

    async fn send_authed<F>(&self, registry: &str, url: &str, make_req: F) -> Result<Response>
    where
        F: Fn(&Client) -> reqwest::RequestBuilder,
    {
        // Proactively attach a cached Bearer token for this registry host so streaming
        // `PATCH`/`PUT` requests do not transmit bodies twice on 401 challenges.
        let proactive = self.lookup_cached_host_bearer(registry);
        let proactive_header = proactive
            .as_ref()
            .and_then(|(_, tok)| HeaderValue::from_str(&format!("Bearer {tok}")).ok());

        let first = self
            .send_with_transient_retry(|| {
                let mut rb = make_req(&self.http);
                if let Some(ref val) = proactive_header {
                    rb = rb.header(AUTHORIZATION, val.clone());
                }
                rb
            })
            .await?;

        if first.status() != StatusCode::UNAUTHORIZED {
            return Ok(first);
        }

        // Evict any cached token that just failed with 401 so we force a clean refresh.
        if let Some((ref used_key, _)) = proactive {
            self.invalidate_bearer_cache(registry, Some(used_key));
        }

        let mut challenge_opt = None;
        let mut raw_challenges = Vec::new();
        for hv in first.headers().get_all(WWW_AUTHENTICATE) {
            if let Ok(s) = hv.to_str() {
                raw_challenges.push(s.to_string());
                if challenge_opt.is_none()
                    && let Some(parsed) = parse_www_authenticate(s)
                {
                    challenge_opt = Some(parsed);
                }
            }
        }

        let auth_header = match challenge_opt {
            Some(AuthChallenge::Bearer {
                realm,
                service,
                scope,
            }) => {
                // Always force_refresh on 401 in case an earlier cached token was revoked before expires_at.
                let token = self
                    .exchange_bearer_token(
                        registry,
                        &realm,
                        service.as_deref(),
                        scope.as_deref(),
                        true,
                    )
                    .await?;
                format!("Bearer {token}")
            }
            Some(AuthChallenge::Basic { .. }) => {
                let basic = self
                    .lookup_basic_auth(registry)
                    .ok_or_else(|| ImageError::RegistryAuth {
                        url: url.to_string(),
                        reason: "registry requires Basic auth but no credentials configured"
                            .to_string(),
                    })?;
                format!("Basic {basic}")
            }
            None => {
                return Err(ImageError::RegistryAuth {
                    url: url.to_string(),
                    reason: format!(
                        "unsupported WWW-Authenticate challenge: '{}'",
                        raw_challenges.join(", ")
                    ),
                });
            }
        };

        let val = HeaderValue::from_str(&auth_header).map_err(|e| ImageError::RegistryAuth {
            url: url.to_string(),
            reason: e.to_string(),
        })?;
        self.send_with_transient_retry(|| make_req(&self.http).header(AUTHORIZATION, val.clone()))
            .await
    }

    /// Checks whether a blob digest already exists in the target repository.
    pub async fn blob_exists(&self, image_ref: &ImageRef, digest: &str) -> Result<bool> {
        let url = format!(
            "{}/v2/{}/blobs/{}",
            self.base_url(&image_ref.registry),
            image_ref.repository,
            digest
        );
        let resp = self
            .send_authed(&image_ref.registry, &url, |c| c.head(&url))
            .await?;
        match resp.status() {
            StatusCode::OK => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            status => {
                let body = resp.text().await.unwrap_or_default();
                Err(ImageError::RegistryHttp {
                    status: status.as_u16(),
                    url,
                    body,
                })
            }
        }
    }

    /// Fetches a manifest or multi-arch image index from the registry, trying configured
    /// mirrors in order and seamlessly falling back on connection failure, timeout, 404, or 5xx.
    pub async fn fetch_manifest(
        &self,
        image_ref: &ImageRef,
    ) -> Result<(ManifestDocument, String)> {
        let (doc, digest, _) = self.fetch_manifest_from_idx(image_ref, 0).await?;
        Ok((doc, digest))
    }

    async fn fetch_manifest_from_idx(
        &self,
        image_ref: &ImageRef,
        start_idx: usize,
    ) -> Result<(ManifestDocument, String, usize)> {
        let endpoints = self.pull_endpoints(image_ref);
        let mut last_err: Option<ImageError> = None;
        for (idx, ep) in endpoints.iter().enumerate().skip(start_idx) {
            match self.fetch_manifest_at_endpoint(ep, image_ref).await {
                Ok((doc, digest)) => return Ok((doc, digest, idx)),
                Err(err) => {
                    if ep.is_mirror {
                        tracing::warn!(
                            "mirror {} failed fetching manifest for {}: {err}; falling back",
                            ep.base_url,
                            image_ref
                        );
                    }
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ImageError::ImageNotFound(image_ref.canonical())))
    }

    async fn fetch_manifest_at_endpoint(
        &self,
        ep: &PullEndpoint,
        image_ref: &ImageRef,
    ) -> Result<(ManifestDocument, String)> {
        let url = format!(
            "{}/v2/{}/manifests/{}",
            ep.base_url,
            image_ref.repository,
            image_ref.reference()
        );
        let resp = self
            .send_authed(&ep.auth_host, &url, |c| {
                c.get(&url).header("Accept", ACCEPT_MANIFEST_HEADER)
            })
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ImageError::RegistryHttp {
                status: status.as_u16(),
                url,
                body,
            });
        }
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let header_digest = resp
            .headers()
            .get("Docker-Content-Digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = resp.bytes().await?;
        let digest = header_digest.unwrap_or_else(|| sha256_digest(&bytes));
        let doc = ManifestDocument::parse(&bytes, content_type.as_deref())?;
        Ok((doc, digest))
    }

    /// Uploads a single local blob file using `HEAD` skip -> `POST` upload session -> `PUT`/`PATCH`.
    async fn upload_blob_file(
        &self,
        image_ref: &ImageRef,
        digest: &str,
        path: &Path,
    ) -> Result<(bool, u64)> {
        if self.blob_exists(image_ref, digest).await? {
            return Ok((false, 0));
        }

        let base = self.base_url(&image_ref.registry);
        let start_url = format!("{base}/v2/{}/blobs/uploads/", image_ref.repository);
        let start_resp = self
            .send_authed(&image_ref.registry, &start_url, |c| c.post(&start_url))
            .await?;
        if start_resp.status() != StatusCode::ACCEPTED
            && start_resp.status() != StatusCode::CREATED
        {
            let status = start_resp.status().as_u16();
            let body = start_resp.text().await.unwrap_or_default();
            return Err(ImageError::RegistryHttp {
                status,
                url: start_url,
                body,
            });
        }

        let location = start_resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ImageError::RegistryHttp {
                status: start_resp.status().as_u16(),
                url: start_url.clone(),
                body: "missing Location header on blob upload initiation".to_string(),
            })?;
        let mut upload_url = resolve_location(&base, location);
        let size = tokio::fs::metadata(path).await?.len();

        // Always stream in bounded chunks (`push_chunk_size`, default 16 MiB) so multi-GB
        // blobs never get loaded wholesale into RAM via `fs::read`.
        if size > 0 {
            let chunk_size = self.push_chunk_size.max(64 * 1024);
            let buf_cap = (size as usize).min(chunk_size);
            let mut file = tokio::fs::File::open(path).await?;
            let mut buf = vec![0u8; buf_cap];
            let mut offset = 0u64;
            loop {
                let mut filled = 0usize;
                while filled < buf.len() {
                    let n = file.read(&mut buf[filled..]).await?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if filled == 0 {
                    break;
                }
                let range = format!("{}-{}", offset, offset + filled as u64 - 1);
                let payload = Bytes::copy_from_slice(&buf[..filled]);
                let patch_url = upload_url.clone();
                let resp = self
                    .send_authed(&image_ref.registry, &patch_url, |c| {
                        c.request(Method::PATCH, &patch_url)
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .header("Content-Range", &range)
                            .body(payload.clone())
                    })
                    .await?;
                if !resp.status().is_success() {
                    let status = resp.status().as_u16();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(ImageError::RegistryHttp {
                        status,
                        url: patch_url,
                        body,
                    });
                }
                if let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) {
                    upload_url = resolve_location(&base, loc);
                }
                offset += filled as u64;
            }
        }

        let put_url = append_digest_param(&upload_url, digest);
        let resp = self
            .send_authed(&image_ref.registry, &put_url, |c| {
                c.put(&put_url).body(Bytes::new())
            })
            .await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(ImageError::RegistryHttp {
                status,
                url: put_url,
                body,
            });
        }

        Ok((true, size))
    }

    /// Pushes a local image (config, boot layer, chunks/deltas, and manifest) to an OCI Registry.
    pub async fn push(
        &self,
        db: &ImageDb,
        local_ref: &ImageRef,
        remote_ref: Option<&ImageRef>,
    ) -> Result<PushResult> {
        let record = db.inspect(&local_ref.canonical())?;
        let target = remote_ref.unwrap_or(local_ref);

        let mut uploaded_blobs = 0usize;
        let mut skipped_blobs = 0usize;
        let mut uploaded_bytes = 0u64;

        let mut blob_list = Vec::new();
        blob_list.push(record.config_digest.clone());
        for layer in &record.manifest.layers {
            if !blob_list.contains(&layer.digest) {
                blob_list.push(layer.digest.clone());
            }
        }

        for digest in blob_list {
            let path = db.blob_path(&digest)?;
            let (uploaded, size) = self.upload_blob_file(target, &digest, &path).await?;
            if uploaded {
                uploaded_blobs += 1;
                uploaded_bytes += size;
            } else {
                skipped_blobs += 1;
            }
        }

        let manifest_bytes = serde_json::to_vec(&record.manifest)?;
        let media_type = record
            .manifest
            .media_type
            .as_deref()
            .unwrap_or(MEDIA_TYPE_OCI_MANIFEST)
            .to_string();
        let manifest_digest = self
            .put_manifest(target, &media_type, manifest_bytes)
            .await?;

        Ok(PushResult {
            reference: target.canonical(),
            manifest_digest,
            uploaded_blobs,
            skipped_blobs,
            uploaded_bytes,
        })
    }

    /// Uploads a multi-architecture [`OciImageIndex`] manifest to the registry.
    pub async fn push_index(&self, target: &ImageRef, index: &OciImageIndex) -> Result<String> {
        let bytes = serde_json::to_vec(index)?;
        let media_type = index
            .media_type
            .as_deref()
            .unwrap_or(MEDIA_TYPE_OCI_INDEX)
            .to_string();
        self.put_manifest(target, &media_type, bytes).await
    }

    async fn put_manifest(
        &self,
        target: &ImageRef,
        media_type: &str,
        bytes: Vec<u8>,
    ) -> Result<String> {
        let computed = sha256_digest(&bytes);
        let url = format!(
            "{}/v2/{}/manifests/{}",
            self.base_url(&target.registry),
            target.repository,
            target.reference()
        );
        let payload = Bytes::from(bytes);
        let ct = media_type.to_string();
        let resp = self
            .send_authed(&target.registry, &url, |c| {
                c.put(&url)
                    .header(CONTENT_TYPE, &ct)
                    .body(payload.clone())
            })
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ImageError::RegistryHttp {
                status: status.as_u16(),
                url,
                body,
            });
        }
        let digest = resp
            .headers()
            .get("Docker-Content-Digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .unwrap_or(computed);
        Ok(digest)
    }

    /// Pulls an OSKit VM image (or compatible OCI/Docker container image) from the registry.
    ///
    /// Configured mirrors for the target registry host are tried first in priority order,
    /// seamlessly falling back to subsequent mirrors and finally the upstream registry on
    /// connection failures, timeouts, 404s, or 5xx responses for both Manifests and Blobs.
    pub async fn pull(
        &self,
        db: &ImageDb,
        image_ref: &ImageRef,
        opts: PullOptions,
    ) -> Result<ImageRecord> {
        self.pull_with_reflink_control(db, image_ref, opts, true)
            .await
    }

    /// Compatibility alias for [`RegistryClient::pull`].
    pub async fn pull_image(
        &self,
        db: &ImageDb,
        image_ref: &ImageRef,
        opts: PullOptions,
    ) -> Result<ImageRecord> {
        self.pull(db, image_ref, opts).await
    }

    /// Pulls an image with an explicit `flatten` flag overriding `opts.flatten`.
    pub async fn pull_image_with_opts(
        &self,
        db: &ImageDb,
        image_ref: &ImageRef,
        mut opts: PullOptions,
        flatten: bool,
    ) -> Result<ImageRecord> {
        opts.flatten = flatten;
        self.pull(db, image_ref, opts).await
    }

    pub(crate) async fn pull_with_reflink_control(
        &self,
        db: &ImageDb,
        image_ref: &ImageRef,
        opts: PullOptions,
        allow_reflink: bool,
    ) -> Result<ImageRecord> {
        let endpoints = self.pull_endpoints(image_ref);
        let mut start_idx = 0usize;
        let mut last_err: Option<ImageError> = None;

        while start_idx < endpoints.len() {
            match self
                .pull_with_endpoint_fallback(db, image_ref, &opts, start_idx, allow_reflink)
                .await
            {
                Ok(record) => return Ok(record),
                Err((failed_at, err)) => {
                    tracing::warn!(
                        "pull {} failed starting from endpoint #{failed_at}: {err}",
                        image_ref
                    );
                    last_err = Some(err);
                    start_idx = failed_at + 1;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ImageError::ImageNotFound(image_ref.canonical())))
    }

    async fn pull_with_endpoint_fallback(
        &self,
        db: &ImageDb,
        image_ref: &ImageRef,
        opts: &PullOptions,
        initial_idx: usize,
        allow_reflink: bool,
    ) -> std::result::Result<ImageRecord, (usize, ImageError)> {
        let (doc, mut image_id, matched_idx) = self
            .fetch_manifest_from_idx(image_ref, initial_idx)
            .await
            .map_err(|e| (initial_idx, e))?;
        let target_platform = opts.platform.clone().unwrap_or_else(Platform::host);

        let (manifest, active_idx) = match doc {
            ManifestDocument::Manifest(m) => (m, matched_idx),
            ManifestDocument::Index(idx) => {
                let selected = idx.select_platform(&target_platform).ok_or_else(|| {
                    (
                        matched_idx,
                        ImageError::PlatformNotFound {
                            platform: target_platform.to_string(),
                            reference: image_ref.canonical(),
                        },
                    )
                })?;
                let by_digest = ImageRef {
                    registry: image_ref.registry.clone(),
                    repository: image_ref.repository.clone(),
                    tag: None,
                    digest: Some(selected.digest.clone()),
                };
                let (resolved_doc, resolved_digest, next_idx) = self
                    .fetch_manifest_from_idx(&by_digest, matched_idx)
                    .await
                    .map_err(|e| (matched_idx, e))?;
                image_id = resolved_digest;
                match resolved_doc {
                    ManifestDocument::Manifest(m) => (m, next_idx),
                    ManifestDocument::Index(_) => {
                        return Err((
                            next_idx,
                            ImageError::InvalidManifest(
                                "nested image index is not supported".to_string(),
                            ),
                        ));
                    }
                }
            }
        };

        self.materialize_pulled_manifest(
            db,
            image_ref,
            opts,
            active_idx,
            image_id,
            manifest,
            allow_reflink,
        )
        .await
        .map_err(|e| (active_idx, e))
    }

    #[allow(clippy::too_many_arguments)]
    async fn materialize_pulled_manifest(
        &self,
        db: &ImageDb,
        tag_ref: &ImageRef,
        opts: &PullOptions,
        preferred_idx: usize,
        mut image_id: String,
        manifest: crate::spec::OciImageManifest,
        allow_reflink: bool,
    ) -> Result<ImageRecord> {
        let source_ref = tag_ref;
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let (stored_manifest_digest, _, _) = db.write_blob_bytes(&manifest_bytes)?;
        // Keep registry digest as image_id if valid sha256; otherwise use computed manifest digest.
        if !image_id.starts_with("sha256:") {
            image_id = stored_manifest_digest.clone();
        }

        let config_bytes = self
            .get_blob_bytes_from_idx(source_ref, &manifest.config.digest, preferred_idx)
            .await?;
        let actual_cfg_digest = sha256_digest(&config_bytes);
        if actual_cfg_digest != manifest.config.digest {
            return Err(ImageError::DigestMismatch {
                expected: manifest.config.digest.clone(),
                actual: actual_cfg_digest,
            });
        }
        let (config_digest, _, _) = db.write_blob_bytes(&config_bytes)?;

        let img_dir = db.image_dir(&image_id)?;
        fs::create_dir_all(&img_dir)?;
        fs::write(img_dir.join("manifest.json"), &manifest_bytes)?;
        fs::write(img_dir.join("config.json"), &config_bytes)?;

        let mut blob_digests = vec![stored_manifest_digest, config_digest.clone()];

        if manifest.is_oskit_vm() {
            let vm_config: VmImageConfig = serde_json::from_slice(&config_bytes)?;
            let chunks = manifest.disk_chunks()?;
            let deltas = manifest.delta_layers();
            let disk_virtual_size = manifest
                .disk_virtual_size()
                .or_else(|| chunks.first().map(|c| c.disk_virtual_size))
                .unwrap_or_else(|| vm_config.defaults.disk_gb.saturating_mul(1024 * 1024 * 1024));

            let chunk_digests: Vec<String> = chunks.iter().map(|c| c.digest.clone()).collect();
            let delta_digests: Vec<String> = deltas.iter().map(|d| d.digest.clone()).collect();

            // Zero-redownload optimization for derived images: if a local parent image already has
            // identical base-disk chunks and a read-only `base.raw`, skip all base-chunk HTTP
            // downloads and only pull the remaining compact `qcow2+zstd` delta layer(s).
            let local_parent = if !chunks.is_empty() {
                db.find_matching_base_parent(&chunk_digests, &delta_digests)?
            } else {
                None
            };

            let boot_dir = if let Some(boot_layer) = manifest.boot_layer() {
                let target_boot = img_dir.join("boot");
                let reused_parent_boot = local_parent
                    .as_ref()
                    .and_then(|(parent_rec, _)| {
                        let same_digest = parent_rec
                            .manifest
                            .boot_layer()
                            .is_some_and(|pb| pb.digest == boot_layer.digest);
                        if same_digest {
                            parent_rec.boot_dir.as_ref().filter(|d| d.is_dir())
                        } else {
                            None
                        }
                    });
                if let Some(parent_boot_src) = reused_parent_boot {
                    if parent_boot_src != &target_boot {
                        copy_dir_recursive_local(parent_boot_src, &target_boot)?;
                    }
                } else {
                    self.stream_boot_layer(
                        source_ref,
                        boot_layer.digest.as_str(),
                        &target_boot,
                        preferred_idx,
                    )
                    .await?;
                }
                Some(target_boot)
            } else {
                None
            };

            let mut final_disk_path: Option<PathBuf> = None;
            let mut base_disk_format: Option<String> = None;
            let mut parent_base_image_id: Option<String> = None;

            if let Some((parent_rec, matched_delta_count)) = local_parent {
                let parent_base_raw = db.resolved_base_disk_path(&parent_rec)?;
                let remaining_deltas = &deltas[matched_delta_count..];

                if remaining_deltas.len() <= 1 {
                    let downloaded_delta = if let Some(delta) = remaining_deltas.first() {
                        let tmp_delta = db.staging_dir().join(format!(
                            ".delta-{}-{}.qcow2.zst",
                            std::process::id(),
                            uuid::Uuid::new_v4()
                        ));
                        self.download_blob_to_file(
                            source_ref,
                            &delta.digest,
                            &tmp_delta,
                            preferred_idx,
                        )
                        .await?;
                        Some(tmp_delta)
                    } else {
                        None
                    };

                    let p_raw = parent_base_raw.clone();
                    let d_path = downloaded_delta.clone();
                    let idir = img_dir.clone();
                    let seal = opts.seal_readonly;
                    let flatten = opts.flatten;
                    let mat_res = tokio::task::spawn_blocking(move || {
                        materialize_delta_disk_from_parent(
                            &p_raw,
                            d_path.as_deref(),
                            &idir,
                            disk_virtual_size,
                            seal,
                            flatten,
                            allow_reflink,
                        )
                    })
                    .await
                    .map_err(|e| ImageError::Io(io::Error::other(e.to_string())))?;

                    if let Some(ref tmp_d) = downloaded_delta {
                        let _ = fs::remove_file(tmp_d);
                    }
                    let mat = mat_res?;
                    if mat.backed_by_parent {
                        parent_base_image_id = Some(parent_rec.id.clone());
                    }
                    base_disk_format = Some(mat.format.to_string());
                    final_disk_path = Some(mat.path);
                } else {
                    // Multiple unapplied delta layers on top of the local parent: clone parent
                    // `base.raw` once and apply all remaining deltas in place to keep depth <= 2.
                    let final_raw = img_dir.join("base.raw");
                    let stale_qcow2 = img_dir.join("base.qcow2");
                    let tmp_raw = img_dir.join(format!(
                        ".pull-parent-{}-{}.raw.tmp",
                        std::process::id(),
                        uuid::Uuid::new_v4()
                    ));
                    let p_raw = parent_base_raw.clone();
                    let dst_clone = tmp_raw.clone();
                    tokio::task::spawn_blocking(move || clone_raw_cow_or_sparse(&p_raw, &dst_clone))
                        .await
                        .map_err(|e| ImageError::Io(io::Error::other(e.to_string())))??;

                    if let Err(err) = self
                        .download_and_apply_deltas_in_place(
                            db,
                            source_ref,
                            remaining_deltas,
                            &tmp_raw,
                            preferred_idx,
                            opts.concurrency,
                        )
                        .await
                    {
                        let _ = fs::remove_file(&tmp_raw);
                        return Err(err);
                    }

                    if opts.seal_readonly {
                        seal_file_readonly(&tmp_raw)?;
                    }
                    if final_raw.exists() {
                        let _ = make_file_writable(&final_raw);
                    }
                    fs::rename(&tmp_raw, &final_raw)?;
                    if stale_qcow2.exists() {
                        let _ = make_file_writable(&stale_qcow2);
                        let _ = fs::remove_file(&stale_qcow2);
                    }
                    base_disk_format = Some("raw".to_string());
                    final_disk_path = Some(final_raw);
                }
            } else if !chunks.is_empty() || !deltas.is_empty() {
                let final_raw = img_dir.join("base.raw");
                let stale_qcow2 = img_dir.join("base.qcow2");
                let tmp_raw = img_dir.join(format!(
                    ".pull-{}-{}.raw.tmp",
                    std::process::id(),
                    uuid::Uuid::new_v4()
                ));
                let writer = SparseWriter::create(&tmp_raw, disk_virtual_size)?;

                let concurrency = opts.concurrency.clamp(1, 16);
                let sem = Arc::new(Semaphore::new(concurrency));
                let mut tasks = JoinSet::new();

                for chunk in chunks {
                    let client = self.clone();
                    let sref = source_ref.clone();
                    let w = writer.clone();
                    let permit = sem.clone();
                    tasks.spawn(async move {
                        let _guard = permit.acquire_owned().await.map_err(|e| {
                            ImageError::Io(io::Error::other(e.to_string()))
                        })?;
                        client
                            .stream_chunk_to_sparse(
                                &sref,
                                &chunk.digest,
                                &w,
                                chunk.offset,
                                chunk.raw_sha256.as_deref(),
                                preferred_idx,
                            )
                            .await
                    });
                }

                while let Some(joined) = tasks.join_next().await {
                    match joined {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            let _ = fs::remove_file(&tmp_raw);
                            return Err(err);
                        }
                        Err(join_err) => {
                            let _ = fs::remove_file(&tmp_raw);
                            return Err(ImageError::Io(io::Error::other(join_err.to_string())));
                        }
                    }
                }

                if deltas.is_empty() {
                    writer.sync_all()?;
                }
                drop(writer);

                if !deltas.is_empty()
                    && let Err(err) = self
                        .download_and_apply_deltas_in_place(
                            db,
                            source_ref,
                            &deltas,
                            &tmp_raw,
                            preferred_idx,
                            opts.concurrency,
                        )
                        .await
                {
                    let _ = fs::remove_file(&tmp_raw);
                    return Err(err);
                }

                if opts.seal_readonly {
                    seal_file_readonly(&tmp_raw)?;
                }
                if final_raw.exists() {
                    let _ = make_file_writable(&final_raw);
                }
                fs::rename(&tmp_raw, &final_raw)?;
                if stale_qcow2.exists() {
                    let _ = make_file_writable(&stale_qcow2);
                    let _ = fs::remove_file(&stale_qcow2);
                }
                base_disk_format = Some("raw".to_string());
                final_disk_path = Some(final_raw);
            }

            let (base_raw_path, allocated_size, raw_fingerprint) =
                if let Some(ref p) = final_disk_path
                    && p.exists()
                {
                    (
                        Some(p.clone()),
                        sparse_allocated_bytes(p),
                        Some(compute_raw_fingerprint(p)?),
                    )
                } else {
                    (None, 0, None)
                };

            let base_chunk_digests = chunk_digests.clone();
            let record = ImageRecord {
                id: image_id,
                config_digest,
                config: vm_config,
                manifest,
                tags: vec![tag_ref.canonical()],
                base_raw_path,
                boot_dir,
                rootfs_dir: None,
                disk_virtual_size,
                allocated_size,
                chunk_digests,
                blob_digests,
                raw_fingerprint,
                parent_base_image_id,
                base_disk_format,
                base_chunk_digests,
                created_at: now_rfc3339(),
            };
            db.put_image(record.clone(), Some(tag_ref))?;
            Ok(record)
        } else if manifest.is_container_image() {
            let container_cfg: ContainerImageConfig = serde_json::from_slice(&config_bytes)?;
            let vm_config = container_cfg.into_vm_config();
            let rootfs_dir = if opts.extract_container_rootfs {
                let target = img_dir.join("rootfs");
                fs::create_dir_all(&target)?;
                for layer in manifest.container_layers() {
                    let layer_path = db.blob_path(&layer.digest)?;
                    if !layer_path.exists() {
                        self.download_blob_to_file(
                            source_ref,
                            &layer.digest,
                            &layer_path,
                            preferred_idx,
                        )
                        .await?;
                    }
                    blob_digests.push(layer.digest.clone());
                    let lp = layer_path.clone();
                    let mt = layer.media_type.clone();
                    let dest = target.clone();
                    tokio::task::spawn_blocking(move || apply_container_layer_to_dir(&lp, &mt, &dest))
                        .await
                        .map_err(|e| ImageError::Io(io::Error::other(e.to_string())))??;
                }
                Some(target)
            } else {
                None
            };

            let record = ImageRecord {
                id: image_id,
                config_digest,
                config: vm_config,
                manifest,
                tags: vec![tag_ref.canonical()],
                base_raw_path: None,
                boot_dir: None,
                rootfs_dir,
                disk_virtual_size: 0,
                allocated_size: 0,
                chunk_digests: Vec::new(),
                blob_digests,
                raw_fingerprint: None,
                parent_base_image_id: None,
                base_disk_format: None,
                base_chunk_digests: Vec::new(),
                created_at: now_rfc3339(),
            };
            db.put_image(record.clone(), Some(tag_ref))?;
            Ok(record)
        } else {
            Err(ImageError::UnsupportedMediaType(
                manifest.config.media_type.clone(),
            ))
        }
    }

    async fn get_blob_response_from_idx(
        &self,
        image_ref: &ImageRef,
        digest: &str,
        start_idx: usize,
    ) -> Result<Response> {
        let endpoints = self.pull_endpoints(image_ref);
        let mut last_err: Option<ImageError> = None;
        for ep in endpoints.iter().skip(start_idx) {
            let url = format!("{}/v2/{}/blobs/{digest}", ep.base_url, image_ref.repository);
            match self.send_authed(&ep.auth_host, &url, |c| c.get(&url)).await {
                Ok(resp) if resp.status().is_success() => return Ok(resp),
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    let err = ImageError::RegistryHttp {
                        status: status.as_u16(),
                        url,
                        body,
                    };
                    if ep.is_mirror {
                        tracing::warn!(
                            "mirror {} returned {} for blob {digest}; falling back",
                            ep.base_url,
                            status
                        );
                    }
                    last_err = Some(err);
                }
                Err(err) => {
                    if ep.is_mirror {
                        tracing::warn!(
                            "mirror {} failed fetching blob {digest}: {err}; falling back",
                            ep.base_url
                        );
                    }
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ImageError::ImageNotFound(digest.to_string())))
    }

    async fn get_blob_bytes_from_idx(
        &self,
        image_ref: &ImageRef,
        digest: &str,
        start_idx: usize,
    ) -> Result<Vec<u8>> {
        let resp = self
            .get_blob_response_from_idx(image_ref, digest, start_idx)
            .await?;
        Ok(resp.bytes().await?.to_vec())
    }

    async fn download_and_apply_deltas_in_place(
        &self,
        db: &ImageDb,
        source_ref: &ImageRef,
        deltas: &[DeltaLayerMeta],
        tmp_raw: &Path,
        preferred_idx: usize,
        concurrency: usize,
    ) -> Result<()> {
        if deltas.is_empty() {
            return Ok(());
        }

        let staging_dir = db.staging_dir();
        let pid = std::process::id();
        let mut planned: Vec<(String, PathBuf)> = Vec::with_capacity(deltas.len());
        let mut cleanups: Vec<TempFileCleanup> = Vec::with_capacity(deltas.len());
        for delta in deltas {
            let tmp_delta = staging_dir.join(format!(
                ".delta-{pid}-{}.qcow2.zst",
                uuid::Uuid::new_v4()
            ));
            cleanups.push(TempFileCleanup::new(tmp_delta.clone()));
            planned.push((delta.digest.clone(), tmp_delta));
        }

        let delta_concurrency = concurrency
            .clamp(1, MAX_DELTA_PREFETCH_CONCURRENCY)
            .min(planned.len());
        let mut downloads = futures_util::stream::FuturesUnordered::new();
        let mut next_idx = 0usize;
        while next_idx < delta_concurrency {
            let (digest, path) = &planned[next_idx];
            downloads.push(self.download_blob_to_file(
                source_ref,
                digest.as_str(),
                path.as_path(),
                preferred_idx,
            ));
            next_idx += 1;
        }
        while let Some(res) = downloads.next().await {
            res?;
            if next_idx < planned.len() {
                let (digest, path) = &planned[next_idx];
                downloads.push(self.download_blob_to_file(
                    source_ref,
                    digest.as_str(),
                    path.as_path(),
                    preferred_idx,
                ));
                next_idx += 1;
            }
        }
        drop(downloads);

        // Apply all downloaded delta layers strictly in sequence order, issuing a single
        // `sync_all()` only after the final layer completes.
        let ordered_paths: Vec<PathBuf> = planned.into_iter().map(|(_, p)| p).collect();
        let target_raw = tmp_raw.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let total = ordered_paths.len();
            for (idx, delta_path) in ordered_paths.iter().enumerate() {
                let is_last = idx + 1 == total;
                apply_qcow2_delta_in_place_opts(&target_raw, delta_path, is_last)?;
                let _ = fs::remove_file(delta_path);
            }
            Ok(())
        })
        .await
        .map_err(|e| ImageError::Io(io::Error::other(e.to_string())))??;

        for c in &mut cleanups {
            c.disarm();
        }
        Ok(())
    }

    async fn download_blob_to_file(
        &self,
        image_ref: &ImageRef,
        digest: &str,
        dest: &Path,
        start_idx: usize,
    ) -> Result<()> {
        let parent = dest.parent().unwrap_or_else(|| Path::new("."));
        tokio::fs::create_dir_all(parent).await?;
        let resp = self
            .get_blob_response_from_idx(image_ref, digest, start_idx)
            .await?;
        let fname = dest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("blob");
        let tmp = parent.join(format!(
            ".{fname}.{}.{}.dl.tmp",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let mut cleanup = TempFileCleanup::new(tmp.clone());
        let file = tokio::fs::File::create(&tmp).await?;
        let mut out = tokio::io::BufWriter::with_capacity(BLOB_DOWNLOAD_BUF_BYTES, file);
        let mut stream = resp.bytes_stream();
        use sha2::{Digest, Sha256};
        let mut sha = Sha256::new();
        while let Some(item) = stream.next().await {
            let chunk = item?;
            sha.update(&chunk);
            out.write_all(&chunk).await?;
        }
        out.flush().await?;
        let file = out.into_inner();
        file.sync_all().await?;
        drop(file);
        let actual = format!("sha256:{}", hex::encode(sha.finalize()));
        if actual != digest {
            return Err(ImageError::DigestMismatch {
                expected: digest.to_string(),
                actual,
            });
        }
        tokio::fs::rename(&tmp, dest).await?;
        cleanup.disarm();
        Ok(())
    }

    async fn stream_chunk_to_sparse(
        &self,
        image_ref: &ImageRef,
        digest: &str,
        writer: &SparseWriter,
        offset: u64,
        raw_sha256: Option<&str>,
        start_idx: usize,
    ) -> Result<()> {
        let resp = self
            .get_blob_response_from_idx(image_ref, digest, start_idx)
            .await?;
        let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, String>>(16);
        let mut stream = resp.bytes_stream();

        let producer = tokio::spawn(async move {
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => {
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err.to_string())).await;
                        break;
                    }
                }
            }
        });

        let w = writer.clone();
        let expected_digest = digest.to_string();
        let expected_raw = raw_sha256.map(str::to_string);
        let consumer_res = tokio::task::spawn_blocking(move || {
            let reader = ChannelReader::new(rx);
            decompress_zstd_chunk_to_sparse(
                reader,
                &w,
                offset,
                Some(&expected_digest),
                expected_raw.as_deref(),
            )
            .map(|_| ())
        })
        .await
        .map_err(|e| ImageError::Io(io::Error::other(e.to_string())))?;

        let _ = producer.await;
        consumer_res
    }

    async fn stream_boot_layer(
        &self,
        image_ref: &ImageRef,
        digest: &str,
        dest_dir: &Path,
        start_idx: usize,
    ) -> Result<()> {
        let resp = self
            .get_blob_response_from_idx(image_ref, digest, start_idx)
            .await?;
        let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, String>>(16);
        let mut stream = resp.bytes_stream();
        let producer = tokio::spawn(async move {
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => {
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err.to_string())).await;
                        break;
                    }
                }
            }
        });

        let expected = digest.to_string();
        let dest = dest_dir.to_path_buf();
        let consumer_res = tokio::task::spawn_blocking(move || {
            let reader = ChannelReader::new(rx);
            unpack_boot_tar_zstd(reader, &dest, Some(&expected)).map(|_| ())
        })
        .await
        .map_err(|e| ImageError::Io(io::Error::other(e.to_string())))?;

        let _ = producer.await;
        consumer_res
    }
}

/// Bridges an async `mpsc::Receiver<Bytes>` into a blocking `std::io::Read`.
struct ChannelReader {
    rx: mpsc::Receiver<std::result::Result<Bytes, String>>,
    cur: Bytes,
    eof: bool,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<std::result::Result<Bytes, String>>) -> Self {
        Self {
            rx,
            cur: Bytes::new(),
            eof: false,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if !self.cur.is_empty() {
                let take = buf.len().min(self.cur.len());
                buf[..take].copy_from_slice(&self.cur[..take]);
                let _ = self.cur.split_to(take);
                return Ok(take);
            }
            if self.eof {
                return Ok(0);
            }
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    if !chunk.is_empty() {
                        self.cur = chunk;
                    }
                }
                Some(Err(err)) => return Err(io::Error::other(err)),
                None => {
                    self.eof = true;
                    return Ok(0);
                }
            }
        }
    }
}

/// Parses an HTTP `WWW-Authenticate` header (`Bearer` or `Basic`).
pub fn parse_www_authenticate(header: &str) -> Option<AuthChallenge> {
    let trimmed = header.trim();
    let (scheme, rest) = trimmed
        .split_once(char::is_whitespace)
        .unwrap_or((trimmed, ""));
    let params = parse_auth_params(rest);
    if scheme.eq_ignore_ascii_case("bearer") {
        let realm = params.get("realm")?.clone();
        Some(AuthChallenge::Bearer {
            realm,
            service: params.get("service").cloned(),
            scope: params.get("scope").cloned(),
        })
    } else if scheme.eq_ignore_ascii_case("basic") {
        Some(AuthChallenge::Basic {
            realm: params.get("realm").cloned(),
        })
    } else {
        None
    }
}

fn parse_auth_params(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == ',') {
            i += 1;
        }
        let key_start = i;
        while i < chars.len() && chars[i] != '=' && chars[i] != ',' {
            i += 1;
        }
        if i >= chars.len() || chars[i] != '=' {
            break;
        }
        let key = chars[key_start..i]
            .iter()
            .collect::<String>()
            .trim()
            .to_ascii_lowercase();
        i += 1;
        let val = if i < chars.len() && chars[i] == '"' {
            i += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                s.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            s
        } else {
            let val_start = i;
            while i < chars.len() && chars[i] != ',' {
                i += 1;
            }
            chars[val_start..i].iter().collect::<String>().trim().to_string()
        };
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

fn resolve_location(base: &str, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        location.to_string()
    } else if location.starts_with('/') {
        format!("{base}{location}")
    } else {
        format!("{base}/{location}")
    }
}

fn append_digest_param(url: &str, digest: &str) -> String {
    let encoded = percent_encode_component(digest);
    if url.contains('?') {
        format!("{url}&digest={encoded}")
    } else {
        format!("{url}?digest={encoded}")
    }
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

/// Loads `auths.<registry>.auth` base64 entries from `~/.docker/config.json` (or `$DOCKER_CONFIG`).
pub fn load_docker_config_auths() -> HashMap<String, String> {
    let mut out = HashMap::new();
    let cfg_path = if let Ok(dir) = std::env::var("DOCKER_CONFIG") {
        Path::new(&dir).join("config.json")
    } else if let Ok(home) = std::env::var("HOME") {
        Path::new(&home).join(".docker").join("config.json")
    } else if let Ok(profile) = std::env::var("USERPROFILE") {
        Path::new(&profile).join(".docker").join("config.json")
    } else {
        return out;
    };

    let Ok(bytes) = fs::read(cfg_path) else {
        return out;
    };
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return out;
    };
    let Some(auths) = json.get("auths").and_then(|v| v.as_object()) else {
        return out;
    };
    for (host, entry) in auths {
        if let Some(auth) = entry.get("auth").and_then(|v| v.as_str())
            && !auth.is_empty() {
                out.insert(host.trim().to_ascii_lowercase(), auth.to_string());
            }
    }
    out
}

/// Suppresses unused constant warnings when manifest constants are inspected externally.
pub fn supported_manifest_media_types() -> &'static [&'static str] {
    &[
        MEDIA_TYPE_OCI_INDEX,
        MEDIA_TYPE_DOCKER_MANIFEST_LIST,
        MEDIA_TYPE_OCI_MANIFEST,
        MEDIA_TYPE_DOCKER_MANIFEST_V2,
    ]
}

/// Helper to build a [`HeaderMap`] carrying `Accept` for OCI manifests.
pub fn manifest_accept_headers() -> HeaderMap {
    let mut map = HeaderMap::new();
    map.insert(
        "Accept",
        HeaderValue::from_static(ACCEPT_MANIFEST_HEADER),
    );
    map
}

fn copy_dir_recursive_local(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.is_dir() {
            copy_dir_recursive_local(&src_path, &dst_path)?;
        } else {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn is_transient_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn is_transient_reqwest_error(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_connect() || err.is_request()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn read_req(stream: &mut tokio::net::TcpStream) -> io::Result<(String, String, HashMap<String, String>, Vec<u8>)> {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end;
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                head_end = pos + 4;
                break;
            }
        }
        let head_str = String::from_utf8_lossy(&raw[..head_end]).to_string();
        let mut lines = head_str.split("\r\n");
        let first = lines.next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let cl: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = raw[head_end..].to_vec();
        while body.len() < cl {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(cl);
        Ok((method, target, headers, body))
    }

    async fn write_resp(
        stream: &mut tokio::net::TcpStream,
        status: u16,
        reason: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> io::Result<()> {
        let mut out = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
        for (k, v) in headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        stream.write_all(out.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await
    }

    #[tokio::test]
    async fn bearer_401_forces_cache_refresh_and_streams_without_double_patch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = format!("127.0.0.1:{}", addr.port());
        let token_epoch = Arc::new(AtomicUsize::new(0));
        let patch_calls = Arc::new(AtomicUsize::new(0));
        let unauthed_patch_calls = Arc::new(AtomicUsize::new(0));
        let uploads: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let blobs: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));

        let te = token_epoch.clone();
        let pc = patch_calls.clone();
        let upc = unauthed_patch_calls.clone();
        let upl = uploads.clone();
        let bl = blobs.clone();
        let host_srv = host.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let te = te.clone();
                let pc = pc.clone();
                let upc = upc.clone();
                let upl = upl.clone();
                let bl = bl.clone();
                let h = host_srv.clone();
                tokio::spawn(async move {
                    let Ok((method, target, headers, body)) = read_req(&mut stream).await else {
                        return;
                    };
                    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                    if path == "/token" {
                        let n = te.fetch_add(1, Ordering::SeqCst) + 1;
                        let resp = format!(r#"{{"token":"tok-{n}","expires_in":300}}"#);
                        let _ = write_resp(&mut stream, 200, "OK", &[("Content-Type", "application/json")], resp.as_bytes()).await;
                        return;
                    }
                    // Simulate token rotation: once epoch >= 1 and a PUT happens, or when
                    // blob_exists is called a second time, require the latest token.
                    let cur_epoch = te.load(Ordering::SeqCst).max(1);
                    let expected_tok = format!("Bearer tok-{cur_epoch}");
                    let auth = headers.get("authorization").map(String::as_str);
                    if method == "PATCH" && auth.is_none() {
                        upc.fetch_add(1, Ordering::SeqCst);
                    }
                    if auth != Some(expected_tok.as_str()) {
                        let ch = format!(r#"Bearer realm="http://{h}/token",service="test",scope="repo:push""#);
                        let _ = write_resp(&mut stream, 401, "Unauthorized", &[("WWW-Authenticate", &ch)], b"unauth").await;
                        return;
                    }
                    if method == "HEAD" && path.contains("/blobs/sha256:") {
                        let dig = path.rsplit('/').next().unwrap_or("");
                        let exists = bl.lock().unwrap().contains_key(dig);
                        if exists {
                            let _ = write_resp(&mut stream, 200, "OK", &[], b"").await;
                        } else {
                            let _ = write_resp(&mut stream, 404, "Not Found", &[], b"").await;
                        }
                    } else if method == "POST" && path.ends_with("/blobs/uploads/") {
                        let id = "u1".to_string();
                        upl.lock().unwrap().insert(id.clone(), Vec::new());
                        let loc = format!("/v2/org/app/blobs/uploads/{id}");
                        let _ = write_resp(&mut stream, 202, "Accepted", &[("Location", &loc)], b"").await;
                    } else if method == "PATCH" {
                        pc.fetch_add(1, Ordering::SeqCst);
                        upl.lock().unwrap().entry("u1".to_string()).or_default().extend_from_slice(&body);
                        let _ = write_resp(&mut stream, 202, "Accepted", &[("Location", "/v2/org/app/blobs/uploads/u1")], b"").await;
                    } else if method == "PUT" && path.contains("/blobs/uploads/") {
                        let mut data = upl.lock().unwrap().remove("u1").unwrap_or_default();
                        data.extend_from_slice(&body);
                        let dig = query
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("digest="))
                            .unwrap_or("")
                            .replace("%3A", ":");
                        bl.lock().unwrap().insert(dig, data);
                        let _ = write_resp(&mut stream, 201, "Created", &[], b"").await;
                    } else {
                        let _ = write_resp(&mut stream, 404, "Not Found", &[], b"").await;
                    }
                });
            }
        });

        let tmp_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("reg-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let blob_file = tmp_dir.join("payload.bin");
        let payload = vec![0xABu8; 200 * 1024]; // 200 KiB
        fs::write(&blob_file, &payload).unwrap();
        let digest = sha256_digest(&payload);

        let client = RegistryClient::new(RegistryConfig::default())
            .unwrap()
            .with_push_chunk_size(64 * 1024);
        let img_ref = ImageRef::parse(&format!("{host}/org/app:v1")).unwrap();
        let (uploaded, sz) = client.upload_blob_file(&img_ref, &digest, &blob_file).await.unwrap();
        assert!(uploaded);
        assert_eq!(sz, payload.len() as u64);
        assert_eq!(unauthed_patch_calls.load(Ordering::SeqCst), 0, "PATCH must carry cached Bearer token on first try");
        assert!(patch_calls.load(Ordering::SeqCst) >= 3, "200 KiB / 64 KiB should stream in >= 3 PATCH chunks");
        assert_eq!(blobs.lock().unwrap().get(&digest).unwrap(), &payload);

        // Now simulate server-side early revocation by advancing token_epoch while client still
        // thinks tok-1 is valid in its cache; blob_exists must get 401, invalidate cache, fetch tok-2, and succeed!
        token_epoch.store(2, Ordering::SeqCst);
        let exists = client.blob_exists(&img_ref, &digest).await.unwrap();
        assert!(exists, "401 must force invalidate cached token and succeed with refreshed token");
        assert!(token_epoch.load(Ordering::SeqCst) >= 3);

        srv.abort();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn transient_503_retries_with_backoff_and_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = format!("127.0.0.1:{}", addr.port());
        let attempts = Arc::new(AtomicUsize::new(0));
        let att_srv = attempts.clone();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let att = att_srv.clone();
                tokio::spawn(async move {
                    let Ok(_) = read_req(&mut stream).await else {
                        return;
                    };
                    let n = att.fetch_add(1, Ordering::SeqCst);
                    if n < 2 {
                        let _ = write_resp(&mut stream, 503, "Service Unavailable", &[], b"busy").await;
                    } else {
                        let _ = write_resp(&mut stream, 200, "OK", &[], b"").await;
                    }
                });
            }
        });

        let client = RegistryClient::new(RegistryConfig::default()).unwrap();
        let img_ref = ImageRef::parse(&format!("{host}/org/app:v1")).unwrap();
        let exists = client
            .blob_exists(&img_ref, "sha256:0000000000000000000000000000000000000000000000000000000000000000")
            .await
            .unwrap();
        assert!(exists);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        srv.abort();
    }

    #[tokio::test]
    async fn download_blob_to_file_uses_unique_tmp_and_cleans_up_on_mismatch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = format!("127.0.0.1:{}", addr.port());
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let Ok(_) = read_req(&mut stream).await else {
                        return;
                    };
                    let _ = write_resp(&mut stream, 200, "OK", &[], b"corrupted-payload").await;
                });
            }
        });

        let tmp_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp")
            .join("scratch")
            .join(format!("dl-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let dest = tmp_dir.join("target-blob");
        let client = RegistryClient::new(RegistryConfig::default()).unwrap();
        let img_ref = ImageRef::parse(&format!("{host}/org/app:v1")).unwrap();
        let err = client
            .download_blob_to_file(
                &img_ref,
                "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                &dest,
                0,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ImageError::DigestMismatch { .. }));
        assert!(!dest.exists());
        let leftovers: Vec<_> = fs::read_dir(&tmp_dir).unwrap().collect();
        assert!(leftovers.is_empty(), "failed download must leave zero .dl.tmp files");

        srv.abort();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn pull_derived_image_reuses_local_parent_with_zero_base_chunk_http_requests() {
        use std::io::{Seek, SeekFrom};
        use crate::chunker::{DELTA_QCOW2_CLUSTER_SIZE, PackOptions, sha256_file};
        use crate::imagedb::{DeltaImportRequest, LocalImportRequest};

        let tmp_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/scratch")
            .join(format!("reg-zero-redl-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp_dir).unwrap();

        let db_build = ImageDb::open(tmp_dir.join("db-build")).unwrap();
        let csz = DELTA_QCOW2_CLUSTER_SIZE;
        let base_raw = tmp_dir.join("base.raw");
        {
            let mut f = File::create(&base_raw).unwrap();
            let mut pat = vec![0u8; csz as usize];
            for idx in 0..16u64 {
                for (i, b) in pat.iter_mut().enumerate() {
                    *b = ((idx as usize * 19 + i * 7 + 3) & 0xFF) as u8;
                }
                f.write_all(&pat).unwrap();
            }
            f.sync_all().unwrap();
        }
        let mod_raw = tmp_dir.join("mod.raw");
        fs::copy(&base_raw, &mod_raw).unwrap();
        {
            let mut f = fs::OpenOptions::new().write(true).open(&mod_raw).unwrap();
            f.seek(SeekFrom::Start(3 * csz)).unwrap();
            f.write_all(&vec![0xBEu8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }
        let boot_dir = tmp_dir.join("boot");
        fs::create_dir_all(&boot_dir).unwrap();
        fs::write(boot_dir.join("vmlinuz"), b"kernel-test-v1").unwrap();

        // Start a counting in-memory OCI mock registry.
        type ManifestStore = Arc<Mutex<HashMap<String, (String, Vec<u8>)>>>;
        let blobs: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let manifests: ManifestStore = Arc::new(Mutex::new(HashMap::new()));
        let blob_get_counts: Arc<Mutex<HashMap<String, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = format!("127.0.0.1:{}", addr.port());

        let blobs_srv = blobs.clone();
        let manifests_srv = manifests.clone();
        let counts_srv = blob_get_counts.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let blobs = blobs_srv.clone();
                let manifests = manifests_srv.clone();
                let counts = counts_srv.clone();
                tokio::spawn(async move {
                    let Ok((method, target, _headers, _body)) = read_req(&mut stream).await else {
                        return;
                    };
                    if let Some((_, rest)) = target.split_once("/manifests/") {
                        let entry = manifests.lock().unwrap().get(rest).cloned();
                        if let Some((ct, bytes)) = entry {
                            let dg = sha256_digest(&bytes);
                            let _ = write_resp(
                                &mut stream,
                                200,
                                "OK",
                                &[("Content-Type", &ct), ("Docker-Content-Digest", &dg)],
                                &bytes,
                            )
                            .await;
                        } else {
                            let _ = write_resp(&mut stream, 404, "Not Found", &[], b"").await;
                        }
                    } else if let Some((_, digest)) = target.split_once("/blobs/") {
                        if method == "GET" {
                            let mut map = counts.lock().unwrap();
                            *map.entry(digest.to_string()).or_insert(0) += 1;
                        }
                        let payload = blobs.lock().unwrap().get(digest).cloned();
                        if let Some(bytes) = payload {
                            let _ = write_resp(&mut stream, 200, "OK", &[], &bytes).await;
                        } else {
                            let _ = write_resp(&mut stream, 404, "Not Found", &[], b"").await;
                        }
                    } else {
                        let _ = write_resp(&mut stream, 404, "Not Found", &[], b"").await;
                    }
                });
            }
        });

        let pack_opts = PackOptions {
            chunk_size: 2 * 1024 * 1024, // produces 2 chunks for 4 MiB disk
            zstd_level: 1,
            threads: 2,
            skip_zero_chunks: true,
        };
        let ref_v0 = ImageRef::parse(&format!("{host}/oskit/app:v0")).unwrap();
        let rec_v0 = db_build
            .import_local_raw_image(LocalImportRequest {
                tag: ref_v0.clone(),
                config: VmImageConfig::default_for("linux", "amd64"),
                raw_path: base_raw.clone(),
                boot_dir: Some(boot_dir),
                pack_options: pack_opts.clone(),
                seal_readonly: true,
            })
            .unwrap();
        assert_eq!(rec_v0.chunk_digests.len(), 2);

        let ref_v1 = ImageRef::parse(&format!("{host}/oskit/app:v1")).unwrap();
        let mut cfg_v1 = rec_v0.config.clone();
        cfg_v1.runtime.env.push("DERIVED=1".to_string());
        let rec_v1 = db_build
            .import_delta_image(DeltaImportRequest {
                parent_ref_or_id: rec_v0.id.clone(),
                tag: Some(ref_v1.clone()),
                config: cfg_v1,
                modified_disk_path: Some(mod_raw.clone()),
                boot_dir: None,
                pack_options: pack_opts,
                seal_readonly: true,
            })
            .unwrap();
        assert_eq!(rec_v1.manifest.delta_layers().len(), 1);
        let delta_digest = rec_v1.manifest.delta_layers()[0].digest.clone();

        // Populate mock registry with all blobs and manifests of v0 and v1.
        for rec in [&rec_v0, &rec_v1] {
            for d in &rec.blob_digests {
                if let Ok(bytes) = db_build.read_blob(d) {
                    blobs.lock().unwrap().insert(d.clone(), bytes);
                }
            }
        }
        manifests.lock().unwrap().insert(
            "v0".to_string(),
            (
                MEDIA_TYPE_OCI_MANIFEST.to_string(),
                serde_json::to_vec(&rec_v0.manifest).unwrap(),
            ),
        );
        manifests.lock().unwrap().insert(
            "v1".to_string(),
            (
                MEDIA_TYPE_OCI_MANIFEST.to_string(),
                serde_json::to_vec(&rec_v1.manifest).unwrap(),
            ),
        );

        let client = RegistryClient::new(RegistryConfig::default()).unwrap();

        // 1. Pull v0 into clean db_pull -> downloads base chunks.
        let db_pull = ImageDb::open(tmp_dir.join("db-pull")).unwrap();
        let pulled_v0 = client
            .pull_image(&db_pull, &ref_v0, PullOptions::default())
            .await
            .unwrap();
        assert_eq!(pulled_v0.base_chunk_digests, rec_v0.chunk_digests);
        for chunk_d in &rec_v0.chunk_digests {
            assert_eq!(
                blob_get_counts.lock().unwrap().get(chunk_d).copied().unwrap_or(0),
                1,
                "initial pull of v0 must download base chunk {chunk_d} once"
            );
        }

        // Clear HTTP GET counters before pulling derived v1!
        blob_get_counts.lock().unwrap().clear();

        // 2. Pull derived v1 (default Reflink path): MUST issue ZERO HTTP GETs for base chunks!
        let pulled_v1 = client
            .pull_image_with_opts(&db_pull, &ref_v1, PullOptions::default(), false)
            .await
            .unwrap();
        for chunk_d in &rec_v0.chunk_digests {
            assert_eq!(
                blob_get_counts.lock().unwrap().get(chunk_d).copied().unwrap_or(0),
                0,
                "derived pull must NOT re-download base chunk {chunk_d}"
            );
        }
        assert_eq!(
            blob_get_counts
                .lock()
                .unwrap()
                .get(&delta_digest)
                .copied()
                .unwrap_or(0),
            1,
            "derived pull must download the compact delta layer once"
        );
        assert_eq!(
            sha256_file(pulled_v1.base_raw_path.as_ref().unwrap()).unwrap(),
            sha256_file(&mod_raw).unwrap()
        );

        // 3. Pull derived v1 on simulated non-Reflink host (flatten=false -> base.qcow2 backed by v0)!
        let db_pull_noreflink = ImageDb::open(tmp_dir.join("db-pull-noreflink")).unwrap();
        let parent_nr = client
            .pull(&db_pull_noreflink, &ref_v0, PullOptions::default())
            .await
            .unwrap();
        blob_get_counts.lock().unwrap().clear();

        let pulled_v1_qcow2 = client
            .pull_with_reflink_control(
                &db_pull_noreflink,
                &ref_v1,
                PullOptions {
                    flatten: false,
                    ..PullOptions::default()
                },
                false, // simulate ext4/NTFS
            )
            .await
            .unwrap();
        for chunk_d in &rec_v0.chunk_digests {
            assert_eq!(
                blob_get_counts.lock().unwrap().get(chunk_d).copied().unwrap_or(0),
                0,
                "no-reflink derived pull must NOT re-download base chunk {chunk_d}"
            );
        }
        assert_eq!(pulled_v1_qcow2.base_disk_format.as_deref(), Some("qcow2"));
        assert_eq!(
            pulled_v1_qcow2.parent_base_image_id.as_deref(),
            Some(parent_nr.id.as_str())
        );
        let qcow2_path = db_pull_noreflink
            .resolved_base_disk_path(&pulled_v1_qcow2)
            .unwrap();
        assert!(oskit_store::is_qcow2_file(&qcow2_path).unwrap());
        let flat_check = tmp_dir.join("pulled-qcow2-flat.raw");
        oskit_store::convert_qcow2_to_raw(&qcow2_path, &flat_check).unwrap();
        assert_eq!(sha256_file(&flat_check).unwrap(), sha256_file(&mod_raw).unwrap());

        srv.abort();
        // Unseal read-only files before cleanup.
        fn unseal_all(p: &Path) {
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    let ep = e.path();
                    if ep.is_dir() {
                        unseal_all(&ep);
                    } else {
                        let _ = make_file_writable(&ep);
                    }
                }
            }
        }
        unseal_all(&tmp_dir);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn pull_multilayer_deltas_prefetches_and_replays_in_strict_order() {
        use std::io::{Seek, SeekFrom};
        use crate::chunker::{DELTA_QCOW2_CLUSTER_SIZE, PackOptions, sha256_file};
        use crate::imagedb::{DeltaImportRequest, LocalImportRequest};

        let tmp_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/scratch")
            .join(format!("reg-multidelta-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp_dir).unwrap();

        let db_build = ImageDb::open(tmp_dir.join("db-build")).unwrap();
        let csz = DELTA_QCOW2_CLUSTER_SIZE;
        let base_raw = tmp_dir.join("base.raw");
        {
            let mut f = File::create(&base_raw).unwrap();
            for idx in 0..8u64 {
                f.write_all(&vec![(0x10 + idx) as u8; csz as usize]).unwrap();
            }
            f.sync_all().unwrap();
        }

        // Layer 1: cluster 1 = 0xA1, cluster 2 = 0xA2
        let mod1 = tmp_dir.join("mod1.raw");
        fs::copy(&base_raw, &mod1).unwrap();
        {
            let mut f = fs::OpenOptions::new().write(true).open(&mod1).unwrap();
            f.seek(SeekFrom::Start(csz)).unwrap();
            f.write_all(&vec![0xA1u8; csz as usize]).unwrap();
            f.write_all(&vec![0xA2u8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }
        // Layer 2: overwrite cluster 1 = 0xB1, zero cluster 3
        let mod2 = tmp_dir.join("mod2.raw");
        fs::copy(&mod1, &mod2).unwrap();
        {
            let mut f = fs::OpenOptions::new().write(true).open(&mod2).unwrap();
            f.seek(SeekFrom::Start(csz)).unwrap();
            f.write_all(&vec![0xB1u8; csz as usize]).unwrap();
            f.seek(SeekFrom::Start(3 * csz)).unwrap();
            f.write_all(&vec![0x00u8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }
        // Layer 3: overwrite cluster 1 = 0xC1, write cluster 5 = 0xC5
        let mod3 = tmp_dir.join("mod3.raw");
        fs::copy(&mod2, &mod3).unwrap();
        {
            let mut f = fs::OpenOptions::new().write(true).open(&mod3).unwrap();
            f.seek(SeekFrom::Start(csz)).unwrap();
            f.write_all(&vec![0xC1u8; csz as usize]).unwrap();
            f.seek(SeekFrom::Start(5 * csz)).unwrap();
            f.write_all(&vec![0xC5u8; csz as usize]).unwrap();
            f.sync_all().unwrap();
        }

        type ManifestStore = Arc<Mutex<HashMap<String, (String, Vec<u8>)>>>;
        let blobs: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let manifests: ManifestStore = Arc::new(Mutex::new(HashMap::new()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = format!("127.0.0.1:{}", addr.port());

        let blobs_srv = blobs.clone();
        let manifests_srv = manifests.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let blobs = blobs_srv.clone();
                let manifests = manifests_srv.clone();
                tokio::spawn(async move {
                    let Ok((_method, target, _headers, _body)) = read_req(&mut stream).await else {
                        return;
                    };
                    if let Some((_, rest)) = target.split_once("/manifests/") {
                        let entry = manifests.lock().unwrap().get(rest).cloned();
                        if let Some((ct, bytes)) = entry {
                            let dg = sha256_digest(&bytes);
                            let _ = write_resp(
                                &mut stream,
                                200,
                                "OK",
                                &[("Content-Type", &ct), ("Docker-Content-Digest", &dg)],
                                &bytes,
                            )
                            .await;
                        } else {
                            let _ = write_resp(&mut stream, 404, "Not Found", &[], b"").await;
                        }
                    } else if let Some((_, digest)) = target.split_once("/blobs/") {
                        let payload = blobs.lock().unwrap().get(digest).cloned();
                        if let Some(bytes) = payload {
                            let _ = write_resp(&mut stream, 200, "OK", &[], &bytes).await;
                        } else {
                            let _ = write_resp(&mut stream, 404, "Not Found", &[], b"").await;
                        }
                    } else {
                        let _ = write_resp(&mut stream, 404, "Not Found", &[], b"").await;
                    }
                });
            }
        });

        let pack_opts = PackOptions {
            chunk_size: 4 * csz,
            zstd_level: 1,
            threads: 2,
            skip_zero_chunks: true,
        };
        let ref_v0 = ImageRef::parse(&format!("{host}/oskit/multi:v0")).unwrap();
        let rec_v0 = db_build
            .import_local_raw_image(LocalImportRequest {
                tag: ref_v0.clone(),
                config: VmImageConfig::default_for("linux", "amd64"),
                raw_path: base_raw.clone(),
                boot_dir: None,
                pack_options: pack_opts.clone(),
                seal_readonly: true,
            })
            .unwrap();
        let rec_v1 = db_build
            .import_delta_image(DeltaImportRequest {
                parent_ref_or_id: rec_v0.id.clone(),
                tag: Some(ImageRef::parse(&format!("{host}/oskit/multi:v1")).unwrap()),
                config: rec_v0.config.clone(),
                modified_disk_path: Some(mod1),
                boot_dir: None,
                pack_options: pack_opts.clone(),
                seal_readonly: true,
            })
            .unwrap();
        let rec_v2 = db_build
            .import_delta_image(DeltaImportRequest {
                parent_ref_or_id: rec_v1.id.clone(),
                tag: Some(ImageRef::parse(&format!("{host}/oskit/multi:v2")).unwrap()),
                config: rec_v1.config.clone(),
                modified_disk_path: Some(mod2),
                boot_dir: None,
                pack_options: pack_opts.clone(),
                seal_readonly: true,
            })
            .unwrap();
        let ref_v3 = ImageRef::parse(&format!("{host}/oskit/multi:v3")).unwrap();
        let rec_v3 = db_build
            .import_delta_image(DeltaImportRequest {
                parent_ref_or_id: rec_v2.id.clone(),
                tag: Some(ref_v3.clone()),
                config: rec_v2.config.clone(),
                modified_disk_path: Some(mod3.clone()),
                boot_dir: None,
                pack_options: pack_opts,
                seal_readonly: true,
            })
            .unwrap();
        assert_eq!(rec_v3.manifest.delta_layers().len(), 3);

        for rec in [&rec_v0, &rec_v1, &rec_v2, &rec_v3] {
            for d in &rec.blob_digests {
                if let Ok(bytes) = db_build.read_blob(d) {
                    blobs.lock().unwrap().insert(d.clone(), bytes);
                }
            }
        }
        manifests.lock().unwrap().insert(
            "v0".to_string(),
            (
                MEDIA_TYPE_OCI_MANIFEST.to_string(),
                serde_json::to_vec(&rec_v0.manifest).unwrap(),
            ),
        );
        manifests.lock().unwrap().insert(
            "v3".to_string(),
            (
                MEDIA_TYPE_OCI_MANIFEST.to_string(),
                serde_json::to_vec(&rec_v3.manifest).unwrap(),
            ),
        );

        let client = RegistryClient::new(RegistryConfig::default()).unwrap();

        // Case 1: Fresh pull of v3 (base chunks + 3 stacked deltas).
        let db_fresh = ImageDb::open(tmp_dir.join("db-fresh")).unwrap();
        let pulled_fresh = client
            .pull(&db_fresh, &ref_v3, PullOptions::default())
            .await
            .unwrap();
        assert_eq!(
            sha256_file(pulled_fresh.base_raw_path.as_ref().unwrap()).unwrap(),
            sha256_file(&mod3).unwrap()
        );
        let staging_leftovers = fs::read_dir(db_fresh.staging_dir())
            .map(|rd| rd.count())
            .unwrap_or(0);
        assert_eq!(staging_leftovers, 0, "staging_dir must have zero leftover delta files");

        // Case 2: Local parent v0 exists, pull v3 (3 remaining deltas on top of parent).
        let db_inc = ImageDb::open(tmp_dir.join("db-inc")).unwrap();
        client
            .pull(&db_inc, &ref_v0, PullOptions::default())
            .await
            .unwrap();
        let pulled_inc = client
            .pull(&db_inc, &ref_v3, PullOptions::default())
            .await
            .unwrap();
        assert_eq!(
            sha256_file(pulled_inc.base_raw_path.as_ref().unwrap()).unwrap(),
            sha256_file(&mod3).unwrap()
        );
        let staging_leftovers_inc = fs::read_dir(db_inc.staging_dir())
            .map(|rd| rd.count())
            .unwrap_or(0);
        assert_eq!(staging_leftovers_inc, 0);

        srv.abort();
        fn unseal_all(p: &Path) {
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    let ep = e.path();
                    if ep.is_dir() {
                        unseal_all(&ep);
                    } else {
                        let _ = make_file_writable(&ep);
                    }
                }
            }
        }
        unseal_all(&tmp_dir);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
