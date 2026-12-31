//! OCI Distribution Specification v2 HTTP/HTTPS registry client.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use futures_util::StreamExt;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Body, Client, Method, Response, StatusCode};
use serde::Deserialize;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::chunker::{
    DEFAULT_PULL_CONCURRENCY, SparseWriter, apply_qcow2_delta_to_raw,
    decompress_zstd_chunk_to_sparse, seal_file_readonly, sparse_allocated_bytes,
    unpack_boot_tar_zstd,
};
use crate::error::{ImageError, Result};
use crate::imagedb::{ImageDb, ImageRecord, RegistryConfig, compute_raw_fingerprint, now_rfc3339};
use crate::reference::{ImageRef, Platform, strip_port};
use crate::spec::{
    ContainerImageConfig, MEDIA_TYPE_DOCKER_MANIFEST_LIST, MEDIA_TYPE_DOCKER_MANIFEST_V2,
    MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_MANIFEST, ManifestDocument, OciImageIndex,
    VmImageConfig, apply_container_layer_to_dir, sha256_digest,
};

const ACCEPT_MANIFEST_HEADER: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

/// Options controlling [`RegistryClient::pull`].
#[derive(Debug, Clone)]
pub struct PullOptions {
    /// Target platform to pick from multi-arch image index (defaults to host platform).
    pub platform: Option<Platform>,
    /// Maximum concurrent chunk downloads/decompressions (default `8`).
    pub concurrency: usize,
    /// Seal resulting `base.raw` as `0444` read-only.
    pub seal_readonly: bool,
    /// Extract standard OCI/Docker container rootfs layers when pulling a container image.
    pub extract_container_rootfs: bool,
}

impl Default for PullOptions {
    fn default() -> Self {
        Self {
            platform: None,
            concurrency: DEFAULT_PULL_CONCURRENCY,
            seal_readonly: true,
            extract_container_rootfs: true,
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
    registry_config: RegistryConfig,
    /// Optional fixed chunk size for `PATCH` uploads (None uses monolithic `PUT`).
    push_chunk_size: Option<usize>,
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
            .connect_timeout(Duration::from_secs(15))
            .build()?;
        let basic_auths = load_docker_config_auths();
        Ok(Self {
            http,
            basic_auths: Arc::new(Mutex::new(basic_auths)),
            tokens: Arc::new(Mutex::new(HashMap::new())),
            registry_config,
            push_chunk_size: None,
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
        self.http = Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .build()?;
        Ok(self)
    }

    /// Configures chunked `PATCH` + `PUT` blob uploads instead of monolithic `PUT`.
    pub fn with_push_chunk_size(mut self, chunk_size: usize) -> Self {
        self.push_chunk_size = Some(chunk_size.max(64 * 1024));
        self
    }

    /// Registers Basic authentication credentials for a registry host.
    pub fn set_credentials(&self, host: &str, username: &str, password: &str) {
        let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
        let mut guard = self.basic_auths.lock().expect("auth mutex poisoned");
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
        let guard = self.basic_auths.lock().expect("auth mutex poisoned");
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

    async fn exchange_bearer_token(
        &self,
        registry: &str,
        realm: &str,
        service: Option<&str>,
        scope: Option<&str>,
    ) -> Result<String> {
        let cache_key = format!(
            "{}|{}|{}",
            realm,
            service.unwrap_or(""),
            scope.unwrap_or("")
        );
        {
            let guard = self.tokens.lock().expect("token mutex poisoned");
            if let Some(cached) = guard.get(&cache_key) {
                if cached.expires_at > Instant::now() {
                    return Ok(cached.token.clone());
                }
            }
        }

        let mut query = Vec::new();
        if let Some(svc) = service {
            query.push(("service", svc));
        }
        if let Some(sc) = scope {
            query.push(("scope", sc));
        }

        let mut req = self.http.get(realm).query(&query);
        if let Some(basic) = self.lookup_basic_auth(registry) {
            req = req.header(AUTHORIZATION, format!("Basic {basic}"));
        }

        let resp = req.send().await?;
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
            let mut guard = self.tokens.lock().expect("token mutex poisoned");
            guard.insert(
                cache_key,
                CachedToken {
                    token: token.clone(),
                    expires_at: Instant::now() + Duration::from_secs(ttl),
                },
            );
        }
        Ok(token)
    }

    async fn send_authed<F>(&self, registry: &str, url: &str, make_req: F) -> Result<Response>
    where
        F: Fn(&Client) -> reqwest::RequestBuilder,
    {
        let first = make_req(&self.http).send().await?;
        if first.status() != StatusCode::UNAUTHORIZED {
            return Ok(first);
        }

        let challenge_raw = first
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let auth_header = match parse_www_authenticate(&challenge_raw) {
            Some(AuthChallenge::Bearer {
                realm,
                service,
                scope,
            }) => {
                let token = self
                    .exchange_bearer_token(
                        registry,
                        &realm,
                        service.as_deref(),
                        scope.as_deref(),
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
                    reason: format!("unsupported WWW-Authenticate challenge: '{challenge_raw}'"),
                });
            }
        };

        let val = HeaderValue::from_str(&auth_header).map_err(|e| ImageError::RegistryAuth {
            url: url.to_string(),
            reason: e.to_string(),
        })?;
        Ok(make_req(&self.http).header(AUTHORIZATION, val).send().await?)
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
        let size = fs::metadata(path)?.len();

        if let Some(chunk_size) = self.push_chunk_size {
            let mut file = File::open(path)?;
            let mut buf = vec![0u8; chunk_size];
            let mut offset = 0u64;
            loop {
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let range = format!("{}-{}", offset, offset + n as u64 - 1);
                let payload = Bytes::copy_from_slice(&buf[..n]);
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
                offset += n as u64;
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
        } else {
            let put_url = append_digest_param(&upload_url, digest);
            let bytes = fs::read(path)?;
            let payload = Bytes::from(bytes);
            let resp = self
                .send_authed(&image_ref.registry, &put_url, |c| {
                    c.put(&put_url)
                        .header(CONTENT_TYPE, "application/octet-stream")
                        .body(Body::from(payload.clone()))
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
        let endpoints = self.pull_endpoints(image_ref);
        let mut start_idx = 0usize;
        let mut last_err: Option<ImageError> = None;

        while start_idx < endpoints.len() {
            match self
                .pull_with_endpoint_fallback(db, image_ref, &opts, start_idx)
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

        self.materialize_pulled_manifest(db, image_ref, opts, active_idx, image_id, manifest)
            .await
            .map_err(|e| (active_idx, e))
    }

    async fn materialize_pulled_manifest(
        &self,
        db: &ImageDb,
        tag_ref: &ImageRef,
        opts: &PullOptions,
        preferred_idx: usize,
        mut image_id: String,
        manifest: crate::spec::OciImageManifest,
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

            let boot_dir = if let Some(boot_layer) = manifest.boot_layer() {
                let target_boot = img_dir.join("boot");
                self.stream_boot_layer(
                    source_ref,
                    boot_layer.digest.as_str(),
                    &target_boot,
                    preferred_idx,
                )
                .await?;
                Some(target_boot)
            } else {
                None
            };

            let final_raw = img_dir.join("base.raw");
            if !chunks.is_empty() || !deltas.is_empty() {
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

                writer.sync_all()?;
                drop(writer);

                let mut current_raw = tmp_raw;
                for delta in deltas {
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
                    let merged_tmp = img_dir.join(format!(
                        ".merged-{}-{}.raw.tmp",
                        std::process::id(),
                        uuid::Uuid::new_v4()
                    ));
                    let base_clone = current_raw.clone();
                    let delta_clone = tmp_delta.clone();
                    let out_clone = merged_tmp.clone();
                    let merge_res = tokio::task::spawn_blocking(move || {
                        apply_qcow2_delta_to_raw(&base_clone, &delta_clone, &out_clone, false)
                    })
                    .await
                    .map_err(|e| ImageError::Io(io::Error::other(e.to_string())))?;
                    let _ = fs::remove_file(&tmp_delta);
                    let _ = fs::remove_file(&current_raw);
                    merge_res?;
                    current_raw = merged_tmp;
                }

                if opts.seal_readonly {
                    seal_file_readonly(&current_raw)?;
                }
                fs::rename(&current_raw, &final_raw)?;
            }

            let (base_raw_path, allocated_size, raw_fingerprint) = if final_raw.exists() {
                (
                    Some(final_raw.clone()),
                    sparse_allocated_bytes(&final_raw),
                    Some(compute_raw_fingerprint(&final_raw)?),
                )
            } else {
                (None, 0, None)
            };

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

    async fn download_blob_to_file(
        &self,
        image_ref: &ImageRef,
        digest: &str,
        dest: &Path,
        start_idx: usize,
    ) -> Result<()> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let resp = self
            .get_blob_response_from_idx(image_ref, digest, start_idx)
            .await?;
        let tmp = dest.with_extension("dl.tmp");
        let mut out = File::create(&tmp)?;
        let mut stream = resp.bytes_stream();
        use sha2::{Digest, Sha256};
        let mut sha = Sha256::new();
        while let Some(item) = stream.next().await {
            let chunk = item?;
            sha.update(&chunk);
            out.write_all(&chunk)?;
        }
        out.sync_all()?;
        let actual = format!("sha256:{}", hex::encode(sha.finalize()));
        if actual != digest {
            let _ = fs::remove_file(&tmp);
            return Err(ImageError::DigestMismatch {
                expected: digest.to_string(),
                actual,
            });
        }
        fs::rename(&tmp, dest)?;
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
        if let Some(auth) = entry.get("auth").and_then(|v| v.as_str()) {
            if !auth.is_empty() {
                out.insert(host.trim().to_ascii_lowercase(), auth.to_string());
            }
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
