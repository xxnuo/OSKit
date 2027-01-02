//! Images, Build, Commit, Volumes, Networks, and `/oskit/v1/*` handlers for [`OskitEngine`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use oskit_client::{
    CommitResponse, ContainerConfig, ContainerForkRequest, ContainerVncResponse, DoctorCheck,
    DoctorReport, ErrorDetail, ExternalProviderInfo, ImageInspect, ImageProgress, ImageRootFS,
    ImageSummary, Ipam, IpamConfig, ManifestCreateRequest, ManifestCreateResponse,
    ManifestMemberInfo, ManifestPushRequest, ManifestPushResponse, NetworkConnectRequest,
    NetworkContainer, NetworkCreateRequest, NetworkCreateResponse, NetworkDisconnectRequest,
    NetworkInspect, ReclaimRequest, ReclaimResponse, RegistryAuth,
    RegistryConfig as ApiRegistryConfig, RegistryInsecureRequest, RegistryMirrorAddRequest,
    RegistryMirrorRemoveRequest, SnapshotPruneResponse, SnapshotSummary, StandbyPoolSpec,
    StorageStatus, Volume, VolumeCreateRequest, VolumeListResponse, VolumePruneResponse,
    VolumeUsageData, WarmupRequest, WarmupResponse,
};
use oskit_image::{
    AndroidBootstrapOpts, BootMode, DeltaImportRequest, ImageRef, LocalImportRequest,
    MEDIA_TYPE_OCI_MANIFEST, ManifestDocument, OciDescriptor, OciImageIndex, OciPlatform,
    OpenHarmonyBootstrapOpts, PackOptions, Platform, PullOptions, RegistryClient, VmImageConfig,
    apply_instruction_to_config, bootstrap_android_image, bootstrap_openharmony_image,
    normalize_arch, normalize_os, parse_oskitfile, sha256_digest,
};
use oskit_net::{
    Ipv4Subnet, NetworkConfig, VmEndpointConfig, detect_tap_vhost, ensure_tap_vhost_available,
    format_mac,
};
use oskit_store::{
    VolumeCreateOpts, VolumeFsType, VolumeMountMode, parse_size_bytes, probe_reflink_capability,
    punch_zero_holes, seal_readonly_base, unseal_writable,
};
use oskit_vmm::{Arch, TierPolicy, VmState, probe_host_capabilities};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api_types::{
    ImagePruneResponse, LocalImageImportRequest, LocalImageImportResponse, MobileBootstrapRequest,
    NetworkPruneResponse,
};

type RunningVmVolumeEntry = (
    String,
    Arc<crate::daemon::engine::ActiveContainerRuntime>,
    Vec<(String, VolumeMountMode)>,
);
use crate::daemon::builder::{
    BuildRequestParams, export_instance_disk_to_raw, run_build_pipeline,
};
use crate::daemon::engine::{OskitEngine, dir_size_bytes};
use crate::daemon::filters::{
    CompiledPattern, matches_image_reference, matches_label_filters, matches_negated_label_filters,
    parse_bool_filter, parse_docker_timestamp_secs, parse_rfc3339_to_unix_secs,
};
use crate::daemon::http::{HttpError, HttpReq, HttpResp, RequestHandler, StreamBodyReader};
use crate::daemon::statedb::{
    PersistedMountKind, PersistedNetwork, PersistedNetworkEndpoint, PersistedVolumeRecord,
};
use crate::paths::{format_unix_rfc3339, now_rfc3339, now_unix_secs};

/// Adapter allowing `Arc<OskitEngine>` to implement [`RequestHandler`].
pub struct EngineHttpHandler(pub Arc<OskitEngine>);

impl RequestHandler for EngineHttpHandler {
    fn handle(
        &self,
        req: HttpReq,
    ) -> Pin<Box<dyn Future<Output = Result<HttpResp, HttpError>> + Send>> {
        let engine = Arc::clone(&self.0);
        Box::pin(async move { engine.route(req).await })
    }
}

impl OskitEngine {
    pub(crate) async fn route_resources(
        self: Arc<Self>,
        req: HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let method = req.method.as_str();
        let path = req.path.as_str();

        // -------------------------------------------------------------------
        // Images, Commit & Build
        // -------------------------------------------------------------------
        if method == "GET" && path == "/images/json" {
            let all = req.query_bool("all");
            let filters = req.query_map_vec("filters").map_err(HttpError::bad_request)?;
            let list = self.build_image_summaries_filtered(all, &filters)?;
            return HttpResp::json(200, &list);
        }
        if method == "GET" && path == "/images/get" {
            return self.handle_images_get(&req).await;
        }
        if method == "POST" && path == "/images/load" {
            return self.handle_images_load(req).await;
        }
        if method == "POST" && path == "/images/create" {
            return self.handle_image_pull(&req).await;
        }
        if method == "POST" && path == "/images/prune" {
            let filters = req.query_map_vec("filters").map_err(HttpError::bad_request)?;
            return self.handle_images_prune(&filters);
        }
        if let Some(rest) = path.strip_prefix("/images/") {
            if let Some(name) = rest.strip_suffix("/get")
                && method == "GET"
            {
                return self.handle_image_get_single(name).await;
            }
            if let Some(name) = rest.strip_suffix("/json")
                && method == "GET"
            {
                return self.handle_image_inspect(name);
            }
            if let Some(name) = rest.strip_suffix("/tag")
                && method == "POST"
            {
                return self.handle_image_tag(name, &req);
            }
            if let Some(name) = rest.strip_suffix("/push")
                && method == "POST"
            {
                return self.handle_image_push(name, &req).await;
            }
            if method == "DELETE" && !rest.is_empty() {
                return self.handle_image_remove(rest, req.query_bool("force"));
            }
        }
        if method == "POST" && path == "/commit" {
            return self.handle_commit(&req).await;
        }
        if method == "POST" && path == "/build" {
            return self.handle_build(req).await;
        }

        // -------------------------------------------------------------------
        // Volumes
        // -------------------------------------------------------------------
        if method == "GET" && path == "/volumes" {
            let filters = req.query_map_vec("filters").map_err(HttpError::bad_request)?;
            let list = self.build_volume_list_filtered(&filters)?;
            return HttpResp::json(200, &list);
        }
        if method == "POST" && path == "/volumes/create" {
            return self.handle_volume_create(&req);
        }
        if method == "POST" && path == "/volumes/prune" {
            let filters = req.query_map_vec("filters").map_err(HttpError::bad_request)?;
            return self.handle_volumes_prune(&filters);
        }
        if let Some(name) = path.strip_prefix("/volumes/")
            && !name.is_empty()
            && !name.contains('/')
        {
            return match method {
                "GET" => self.handle_volume_inspect(name),
                "DELETE" => self.handle_volume_remove(name, req.query_bool("force")),
                _ => Err(HttpError::not_found("page not found")),
            };
        }

        // -------------------------------------------------------------------
        // Networks
        // -------------------------------------------------------------------
        if method == "GET" && path == "/networks" {
            let filters = req.query_map_vec("filters").map_err(HttpError::bad_request)?;
            let list = self.build_networks_list(&filters)?;
            return HttpResp::json(200, &list);
        }
        if method == "POST" && path == "/networks/create" {
            return self.handle_network_create(&req);
        }
        if method == "POST" && path == "/networks/prune" {
            let filters = req.query_map_vec("filters").map_err(HttpError::bad_request)?;
            return self.handle_networks_prune(&filters).await;
        }
        if let Some(rest) = path.strip_prefix("/networks/") {
            if let Some(id) = rest.strip_suffix("/connect")
                && method == "POST"
            {
                return self.handle_network_connect(id, &req);
            }
            if let Some(id) = rest.strip_suffix("/disconnect")
                && method == "POST"
            {
                return self.handle_network_disconnect(id, &req).await;
            }
            if !rest.contains('/') && !rest.is_empty() {
                return match method {
                    "GET" => self.handle_network_inspect(rest),
                    "DELETE" => self.handle_network_remove(rest).await,
                    _ => Err(HttpError::not_found("page not found")),
                };
            }
        }

        Err(HttpError::not_found(format!("page not found: {method} {path}")))
    }

    // -----------------------------------------------------------------------
    // Images, Pull, Push, Tag, Commit & Build
    // -----------------------------------------------------------------------

    pub(crate) fn build_image_summaries(&self, all: bool) -> Result<Vec<ImageSummary>, HttpError> {
        self.build_image_summaries_filtered(all, &HashMap::new())
    }

    pub(crate) fn build_image_summaries_filtered(
        &self,
        _all: bool,
        filters: &HashMap<String, Vec<String>>,
    ) -> Result<Vec<ImageSummary>, HttpError> {
        let records = self
            .image_db
            .list()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let containers = self
            .state_db
            .list_containers()
            .map_err(|e| HttpError::internal(e.to_string()))?;

        // `records` is sorted newest-first (`created_at DESC`).
        // Resolve `before` / `since` reference indices if requested.
        let find_idx = |needle: &str| -> Option<usize> {
            let resolved_id = self.image_db.inspect(needle).ok().map(|r| r.id);
            records.iter().position(|r| {
                resolved_id.as_deref() == Some(r.id.as_str())
                    || r.id == needle
                    || r.tags.iter().any(|t| t == needle)
            })
        };
        let before_idx: Option<usize> = filters
            .get("before")
            .and_then(|vals| vals.last())
            .and_then(|v| find_idx(v));
        let since_idx: Option<usize> = filters
            .get("since")
            .and_then(|vals| vals.last())
            .and_then(|v| find_idx(v));

        if filters.get("before").is_some_and(|v| !v.is_empty()) && before_idx.is_none() {
            return Err(HttpError::not_found(format!(
                "No such image: {}",
                filters["before"].last().map(String::as_str).unwrap_or("")
            )));
        }
        if filters.get("since").is_some_and(|v| !v.is_empty()) && since_idx.is_none() {
            return Err(HttpError::not_found(format!(
                "No such image: {}",
                filters["since"].last().map(String::as_str).unwrap_or("")
            )));
        }

        let dangling_filter = filters
            .get("dangling")
            .and_then(|v| parse_bool_filter(v));

        let mut out = Vec::with_capacity(records.len());
        for (idx, rec) in records.into_iter().enumerate() {
            // Since `records` is newest-first:
            // - created BEFORE target => `idx > before_idx` (older than target)
            // - created SINCE target  => `idx < since_idx` (newer than target)
            if let Some(b_idx) = before_idx
                && idx <= b_idx
            {
                continue;
            }
            if let Some(s_idx) = since_idx
                && idx >= s_idx
            {
                continue;
            }

            let is_dangling = rec.tags.is_empty();
            if let Some(want_dangling) = dangling_filter
                && is_dangling != want_dangling
            {
                continue;
            }

            let labels: HashMap<String, String> = rec
                .config
                .runtime
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();

            if let Some(label_exprs) = filters.get("label")
                && !label_exprs.is_empty()
                && !matches_label_filters(Some(&labels), label_exprs)
            {
                continue;
            }
            if let Some(neg_exprs) = filters.get("label!")
                && !neg_exprs.is_empty()
                && !matches_negated_label_filters(Some(&labels), neg_exprs)
            {
                continue;
            }
            if let Some(ref_pats) = filters.get("reference")
                && !ref_pats.is_empty()
                && !ref_pats
                    .iter()
                    .any(|pat| matches_image_reference(&rec.tags, &rec.id, pat))
            {
                continue;
            }

            let used_count = containers.iter().filter(|c| c.image_id == rec.id).count() as i64;
            let repo_tags = if rec.tags.is_empty() {
                vec!["<none>:<none>".to_string()]
            } else {
                rec.tags.clone()
            };
            let size = if rec.allocated_size > 0 {
                rec.allocated_size as i64
            } else {
                rec.disk_virtual_size as i64
            };
            let created = parse_rfc3339_to_unix_secs(&rec.created_at).unwrap_or_else(now_unix_secs);
            out.push(ImageSummary {
                id: rec.id.clone(),
                parent_id: String::new(),
                repo_tags: Some(repo_tags),
                repo_digests: Some(vec![rec.id]),
                created,
                size,
                shared_size: Some(0),
                virtual_size: Some(rec.disk_virtual_size as i64),
                labels: Some(labels),
                containers: Some(used_count),
            });
        }
        Ok(out)
    }

    fn handle_image_inspect(&self, name: &str) -> Result<HttpResp, HttpError> {
        let rec = self
            .image_db
            .inspect(name)
            .map_err(|_| HttpError::not_found(format!("No such image: {name}")))?;

        let mut exposed_ports = HashMap::new();
        for p in &rec.config.runtime.exposed_ports {
            let key = if p.contains('/') {
                p.clone()
            } else {
                format!("{p}/tcp")
            };
            exposed_ports.insert(key, json!({}));
        }
        let mut volumes = HashMap::new();
        for v in &rec.config.runtime.volumes {
            volumes.insert(v.clone(), json!({}));
        }
        let labels: HashMap<String, String> = rec
            .config
            .runtime
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let cfg = ContainerConfig {
            env: Some(rec.config.runtime.env.clone()),
            cmd: if rec.config.runtime.cmd.is_empty() {
                None
            } else {
                Some(rec.config.runtime.cmd.clone())
            },
            entrypoint: if rec.config.runtime.entrypoint.is_empty() {
                None
            } else {
                Some(rec.config.runtime.entrypoint.clone())
            },
            working_dir: rec.config.runtime.workdir.clone(),
            user: rec.config.runtime.user.clone(),
            exposed_ports: if exposed_ports.is_empty() {
                None
            } else {
                Some(exposed_ports)
            },
            volumes: if volumes.is_empty() {
                None
            } else {
                Some(volumes)
            },
            labels: Some(labels),
            ..Default::default()
        };

        let layers = if !rec.chunk_digests.is_empty() {
            rec.chunk_digests.clone()
        } else if !rec.config.rootfs_diff_ids.is_empty() {
            rec.config.rootfs_diff_ids.clone()
        } else {
            vec![rec.config_digest.clone()]
        };

        let size = if rec.allocated_size > 0 {
            rec.allocated_size as i64
        } else {
            rec.disk_virtual_size as i64
        };

        let inspect = ImageInspect {
            id: rec.id.clone(),
            repo_tags: rec.tags,
            repo_digests: vec![rec.id],
            parent: None,
            comment: Some("OSKit VM Image".to_string()),
            created: Some(rec.created_at),
            docker_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            author: None,
            config: Some(cfg),
            architecture: Some(rec.config.architecture),
            variant: None,
            os: Some(rec.config.os),
            os_version: None,
            size,
            virtual_size: Some(rec.disk_virtual_size as i64),
            root_fs: Some(ImageRootFS {
                r#type: "layers".to_string(),
                layers,
            }),
            metadata: Some(json!({
                "BootMode": rec.config.boot.mode,
                "DefaultCpus": rec.config.defaults.cpus,
                "DefaultMemoryMiB": rec.config.defaults.memory_mib,
            })),
        };
        HttpResp::json(200, &inspect)
    }

    async fn handle_image_pull(self: &Arc<Self>, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let from_image = req
            .query_param("fromImage")
            .or_else(|| req.query_param("fromSrc"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HttpError::bad_request("missing `fromImage` query parameter"))?;
        let tag_opt = req.query_param("tag").map(str::trim).filter(|s| !s.is_empty());

        let full_ref_str = match tag_opt {
            Some(t) if !from_image.contains('@') && !has_explicit_tag(from_image) => {
                format!("{from_image}:{t}")
            }
            _ => from_image.to_string(),
        };
        let target_ref = ImageRef::parse(&full_ref_str)
            .map_err(|e| HttpError::bad_request(format!("invalid image reference `{full_ref_str}`: {e}")))?;

        let platform = match req.query_param("platform").filter(|s| !s.is_empty()) {
            Some(p) => Some(
                Platform::parse(p)
                    .map_err(|e| HttpError::bad_request(format!("invalid platform `{p}`: {e}")))?,
            ),
            None => None,
        };
        let flatten = req.query_bool("flatten");

        let reg_client = build_registry_client_with_auth(&self.image_db, req, &target_ref.registry)?;
        let (tx, resp) = HttpResp::ndjson_stream();
        let engine = Arc::clone(self);

        tokio::spawn(async move {
            send_img_progress(
                &tx,
                ImageProgress {
                    status: Some(format!("Pulling from {}", target_ref.repository)),
                    id: Some(target_ref.reference().to_string()),
                    ..Default::default()
                },
            )
            .await;

            let opts = PullOptions {
                platform,
                flatten,
                ..PullOptions::default()
            };

            match reg_client.pull(&engine.image_db, &target_ref, opts).await {
                Ok(record) => {
                    send_img_progress(
                        &tx,
                        ImageProgress {
                            status: Some(format!("Digest: {}", record.id)),
                            ..Default::default()
                        },
                    )
                    .await;
                    send_img_progress(
                        &tx,
                        ImageProgress {
                            status: Some(format!(
                                "Status: Downloaded newer image for {}",
                                target_ref.canonical()
                            )),
                            ..Default::default()
                        },
                    )
                    .await;
                    engine.emit_event(
                        "image",
                        "pull",
                        &target_ref.canonical(),
                        HashMap::from([("name".to_string(), target_ref.canonical())]),
                    );
                }
                Err(err) => {
                    let msg = err.to_string();
                    send_img_progress(
                        &tx,
                        ImageProgress {
                            error: Some(msg.clone()),
                            error_detail: Some(ErrorDetail {
                                code: Some(1),
                                message: Some(msg),
                            }),
                            ..Default::default()
                        },
                    )
                    .await;
                }
            }
        });

        Ok(resp)
    }

    async fn handle_image_push(
        self: &Arc<Self>,
        name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let tag_opt = req.query_param("tag").map(str::trim).filter(|s| !s.is_empty());
        let full_ref_str = match tag_opt {
            Some(t) if !has_explicit_tag(name) => format!("{name}:{t}"),
            _ => name.to_string(),
        };
        let target_ref = ImageRef::parse(&full_ref_str)
            .map_err(|e| HttpError::bad_request(format!("invalid image `{full_ref_str}`: {e}")))?;

        // Verify local image exists before starting chunked response.
        let _ = self
            .image_db
            .inspect(&target_ref.canonical())
            .map_err(|_| HttpError::not_found(format!("No such image: {full_ref_str}")))?;

        let reg_client = build_registry_client_with_auth(&self.image_db, req, &target_ref.registry)?;
        let (tx, resp) = HttpResp::ndjson_stream();
        let engine = Arc::clone(self);

        tokio::spawn(async move {
            send_img_progress(
                &tx,
                ImageProgress {
                    status: Some(format!(
                        "The push refers to repository [{}/{}]",
                        target_ref.registry, target_ref.repository
                    )),
                    ..Default::default()
                },
            )
            .await;

            match reg_client.push(&engine.image_db, &target_ref, None).await {
                Ok(res) => {
                    send_img_progress(
                        &tx,
                        ImageProgress {
                            status: Some(format!(
                                "{}: digest: {} size: {}",
                                target_ref.reference(),
                                res.manifest_digest,
                                res.uploaded_bytes
                            )),
                            aux: Some(json!({
                                "Tag": target_ref.reference(),
                                "Digest": res.manifest_digest,
                                "Size": res.uploaded_bytes,
                            })),
                            ..Default::default()
                        },
                    )
                    .await;
                    engine.emit_event(
                        "image",
                        "push",
                        &target_ref.canonical(),
                        HashMap::from([("name".to_string(), target_ref.canonical())]),
                    );
                }
                Err(err) => {
                    let msg = err.to_string();
                    send_img_progress(
                        &tx,
                        ImageProgress {
                            error: Some(msg.clone()),
                            error_detail: Some(ErrorDetail {
                                code: Some(1),
                                message: Some(msg),
                            }),
                            ..Default::default()
                        },
                    )
                    .await;
                }
            }
        });

        Ok(resp)
    }

    fn handle_image_tag(&self, src_name: &str, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let repo = req
            .query_param("repo")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HttpError::bad_request("missing `repo` query parameter"))?;
        let tag = req.query_param("tag").map(str::trim).filter(|s| !s.is_empty());
        let target_str = match tag {
            Some(t) => format!("{repo}:{t}"),
            None => repo.to_string(),
        };
        let target_ref = ImageRef::parse(&target_str)
            .map_err(|e| HttpError::bad_request(format!("invalid tag `{target_str}`: {e}")))?;

        let rec = self
            .image_db
            .tag(src_name, &target_ref)
            .map_err(|e| match e {
                oskit_image::ImageError::ImageNotFound(_) => {
                    HttpError::not_found(format!("No such image: {src_name}"))
                }
                other => HttpError::bad_request(other.to_string()),
            })?;

        self.emit_event(
            "image",
            "tag",
            &rec.id,
            HashMap::from([("name".to_string(), target_ref.canonical())]),
        );
        Ok(HttpResp::empty(201))
    }

    fn handle_image_remove(&self, name: &str, force: bool) -> Result<HttpResp, HttpError> {
        let rep = self.image_db.remove(name, force).map_err(|e| match e {
            oskit_image::ImageError::ImageNotFound(_) => {
                HttpError::not_found(format!("No such image: {name}"))
            }
            oskit_image::ImageError::ImageInUse(msg) => HttpError::conflict(msg),
            other => HttpError::internal(other.to_string()),
        })?;

        let mut items: Vec<Value> = Vec::new();
        for u in &rep.untagged {
            items.push(json!({ "Untagged": u }));
        }
        if let Some(ref deleted_id) = rep.removed_image_id {
            items.push(json!({ "Deleted": deleted_id }));
            self.emit_event("image", "delete", deleted_id, HashMap::new());
        } else {
            self.emit_event("image", "untag", name, HashMap::new());
        }
        HttpResp::json(200, &items)
    }

    async fn handle_images_get(&self, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let names: Vec<String> = req
            .query_params("names")
            .chain(req.query_params("name"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        self.stream_export_images_tar(names)
    }

    async fn handle_image_get_single(&self, name: &str) -> Result<HttpResp, HttpError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(HttpError::bad_request("missing image name"));
        }
        self.stream_export_images_tar(vec![trimmed.to_string()])
    }

    fn stream_export_images_tar(&self, names: Vec<String>) -> Result<HttpResp, HttpError> {
        for n in &names {
            self.image_db
                .inspect(n)
                .map_err(|_| HttpError::not_found(format!("No such image: {n}")))?;
        }

        let (tx, resp) = HttpResp::chunked_stream("application/x-tar");
        let image_db = self.image_db.clone();
        tokio::task::spawn_blocking(move || {
            let mut writer = ChannelTarWriter::new(tx);
            if image_db.export_image_tar(&names, &mut writer).is_ok() {
                let _ = io::Write::flush(&mut writer);
            }
        });
        Ok(resp)
    }

    async fn handle_images_load(self: &Arc<Self>, mut req: HttpReq) -> Result<HttpResp, HttpError> {
        let body_rx = match req.body_stream.take() {
            Some(rx) => rx,
            None => {
                let (btx, brx) = tokio::sync::mpsc::channel(2);
                if !req.body.is_empty() {
                    let _ = btx.send(Ok(req.body.clone())).await;
                }
                brx
            }
        };

        let image_db = self.image_db.clone();
        let report = tokio::task::spawn_blocking(move || {
            let reader = ChannelTarReader::new(body_rx);
            image_db.import_image_tar(reader)
        })
        .await
        .map_err(|e| HttpError::internal(format!("image load worker failed: {e}")))?
        .map_err(|e| HttpError::bad_request(format!("failed loading image tar archive: {e}")))?;

        let mut body = Vec::new();
        for loaded in &report.loaded_images {
            let msg = if loaded.starts_with("sha256:") {
                format!("Loaded image ID: {loaded}\n")
            } else {
                format!("Loaded image: {loaded}\n")
            };
            let prog = ImageProgress {
                stream: Some(msg),
                ..Default::default()
            };
            if let Ok(mut line) = serde_json::to_vec(&prog) {
                line.push(b'\n');
                body.extend_from_slice(&line);
            }
            self.emit_event(
                "image",
                "load",
                loaded,
                HashMap::from([("name".to_string(), loaded.clone())]),
            );
        }

        Ok(HttpResp::Buffered {
            status: 200,
            content_type: Some("application/json".to_string()),
            extra_headers: Vec::new(),
            body: Bytes::from(body),
        })
    }

    fn handle_images_prune(
        &self,
        filters: &HashMap<String, Vec<String>>,
    ) -> Result<HttpResp, HttpError> {
        let now_secs = now_unix_secs();
        let dangling_only = filters
            .get("dangling")
            .and_then(|v| parse_bool_filter(v))
            .unwrap_or(true);
        let until_ts = match filters.get("until").and_then(|v| v.last()) {
            Some(raw) => Some(
                parse_docker_timestamp_secs(raw, now_secs)
                    .ok_or_else(|| HttpError::bad_request(format!("invalid `until` filter `{raw}`")))?,
            ),
            None => None,
        };

        let records = self
            .image_db
            .list()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let containers = self
            .state_db
            .list_containers()
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let mut deleted: Vec<HashMap<String, String>> = Vec::new();
        let mut reclaimed: u64 = 0;

        for rec in records {
            if dangling_only && !rec.tags.is_empty() {
                continue;
            }
            if containers.iter().any(|c| c.image_id == rec.id) {
                continue;
            }
            let labels: HashMap<String, String> = rec
                .config
                .runtime
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if let Some(exprs) = filters.get("label")
                && !exprs.is_empty()
                && !matches_label_filters(Some(&labels), exprs)
            {
                continue;
            }
            if let Some(neg_exprs) = filters.get("label!")
                && !neg_exprs.is_empty()
                && !matches_negated_label_filters(Some(&labels), neg_exprs)
            {
                continue;
            }
            if let Some(u) = until_ts {
                let created = parse_rfc3339_to_unix_secs(&rec.created_at).unwrap_or(now_secs);
                if created >= u {
                    continue;
                }
            }
            if let Ok(rem) = self.image_db.remove(&rec.id, true) {
                for tag in rem.untagged {
                    deleted.push(HashMap::from([("Untagged".to_string(), tag)]));
                }
                if let Some(id) = rem.removed_image_id {
                    deleted.push(HashMap::from([("Deleted".to_string(), id)]));
                }
                reclaimed = reclaimed.saturating_add(rem.freed_bytes);
            }
        }

        // Also sweep orphan blobs, leftover failed image dirs, expired tmp files, and dead build cache
        // when no restrictive label/until filter is limiting scope.
        if filters.is_empty()
            && let Ok(rep) = self.image_db.prune()
        {
            for id in rep.removed_images {
                deleted.push(HashMap::from([("Deleted".to_string(), id)]));
            }
            reclaimed = reclaimed.saturating_add(rep.freed_bytes);
        }

        HttpResp::json(
            200,
            &ImagePruneResponse {
                images_deleted: deleted,
                space_reclaimed: reclaimed as i64,
            },
        )
    }

    async fn handle_commit(&self, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let cid_or_name = req
            .query_param("container")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HttpError::bad_request("missing `container` query parameter"))?;

        let container = self
            .state_db
            .find_container(cid_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {cid_or_name}")))?;

        let base_rec = self
            .image_db
            .inspect(&container.image_id)
            .or_else(|_| self.image_db.inspect(&container.image))
            .map_err(|e| HttpError::not_found(format!("base image missing: {e}")))?;

        let stage_dir = self
            .paths
            .builds_dir()
            .join(format!("commit-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&stage_dir).map_err(|e| HttpError::internal(e.to_string()))?;
        let staged_raw = stage_dir.join("committed.raw");

        let inst_dir = self.vm_mgr.instances_dir().join(&container.id);

        // If container is running, quiesce guest FS (`trim_fs` + `sync_fs`) and briefly pause vCPUs.
        let active_rt = self
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&container.id)
            .cloned();

        let export_res = if let Some(rt) = active_rt {
            if let Some(ref agent) = rt.agent {
                let _ = agent.trim_fs(vec!["/".to_string()]).await;
                let _ = agent.sync_fs().await;
            }
            let mut vm = rt.vm.lock().await;
            let was_paused = container.status == "paused";
            if !was_paused {
                let _ = vm.pause().await;
            }
            let res = export_instance_disk_to_raw(&inst_dir, &staged_raw).await;
            if !was_paused {
                let _ = vm.unpause().await;
            }
            res
        } else if inst_dir.join("instance.raw").is_file()
            || inst_dir.join("instance.qcow2").is_file()
        {
            export_instance_disk_to_raw(&inst_dir, &staged_raw).await
        } else {
            // Container was created or ephemeral disk cleaned; clone from base image disk.
            let base_raw = self.resolve_image_base_raw(&base_rec)?;
            if oskit_store::is_qcow2_file(&base_raw).unwrap_or(false) {
                oskit_store::convert_qcow2_to_raw(&base_raw, &staged_raw)
                    .map_err(|e| e.to_string())
            } else {
                oskit_image::copy_sparse_raw(&base_raw, &staged_raw, false)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }
        };

        if let Err(err) = export_res {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(HttpError::internal(err));
        }

        let mut new_cfg = base_rec.config.clone();
        if let Some(ref env) = container.config.env {
            new_cfg.runtime.env = env.clone();
        }
        if let Some(ref wd) = container.config.working_dir {
            new_cfg.runtime.workdir = Some(wd.clone());
        }
        if let Some(ref ep) = container.config.entrypoint {
            new_cfg.runtime.entrypoint = ep.clone();
        }
        if let Some(ref cmd) = container.config.cmd {
            new_cfg.runtime.cmd = cmd.clone();
        }

        // Apply optional `changes` instructions (`ENV FOO=bar`, `CMD ...`, etc.).
        let change_lines: Vec<&str> = req.query_params("changes").collect();
        if !change_lines.is_empty() {
            let synthetic = format!("FROM base\n{}", change_lines.join("\n"));
            if let Ok(parsed) = parse_oskitfile(&synthetic)
                && let Some(st) = parsed.stages.first()
            {
                for inst in &st.instructions {
                    apply_instruction_to_config(&mut new_cfg, inst);
                }
            }
        }

        let squash = req.query_bool("squash");
        let flatten = req.query_bool("flatten");
        let repo = req.query_param("repo").map(str::trim).filter(|s| !s.is_empty());
        let tag = req.query_param("tag").map(str::trim).filter(|s| !s.is_empty());
        let temp_name = format!("oskit-commit-tmp:{}", Uuid::new_v4().simple());
        let target_tag_str = match (repo, tag) {
            (Some(r), Some(t)) => format!("{r}:{t}"),
            (Some(r), None) => format!("{r}:latest"),
            _ => temp_name.clone(),
        };
        let target_ref = ImageRef::parse(&target_tag_str)
            .map_err(|e| HttpError::bad_request(format!("invalid commit repo/tag: {e}")))?;

        let image_db = self.image_db.clone();
        let parent_id = base_rec.id.clone();
        let boot_dir = base_rec.boot_dir.clone();
        let target_for_import = target_ref.clone();
        let has_repo = repo.is_some();
        let imported = tokio::task::spawn_blocking(move || {
            if squash {
                image_db.import_local_raw_image(LocalImportRequest {
                    tag: target_for_import,
                    config: new_cfg,
                    raw_path: staged_raw,
                    boot_dir,
                    pack_options: PackOptions::default(),
                    seal_readonly: true,
                })
            } else {
                image_db.import_delta_image_with_opts(
                    DeltaImportRequest {
                        parent_ref_or_id: parent_id,
                        tag: has_repo.then_some(target_for_import),
                        config: new_cfg,
                        modified_disk_path: Some(staged_raw),
                        boot_dir: None,
                        pack_options: PackOptions::default(),
                        seal_readonly: true,
                    },
                    flatten,
                )
            }
        })
        .await
        .map_err(|e| {
            let _ = fs::remove_dir_all(&stage_dir);
            HttpError::internal(format!("commit worker failed: {e}"))
        })?
        .map_err(|e| {
            let _ = fs::remove_dir_all(&stage_dir);
            HttpError::internal(format!("commit import failed: {e}"))
        })?;
        let _ = fs::remove_dir_all(&stage_dir);

        if squash && repo.is_none() {
            // Leave image untagged if caller did not specify `repo`.
            let _ = self.image_db.remove(&temp_name, false);
        }

        self.emit_event("container", "commit", &container.id, HashMap::new());
        HttpResp::json(201, &CommitResponse { id: imported.id })
    }

    async fn handle_build(self: &Arc<Self>, mut req: HttpReq) -> Result<HttpResp, HttpError> {
        let tags: Vec<String> = req
            .query_params("t")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let dockerfile = req.query_param("dockerfile").map(str::to_string);
        let platform = req.query_param("platform").map(str::to_string);
        let no_cache = req.query_bool("nocache");
        let squash = req.query_bool("squash");
        let flatten = req.query_bool("flatten");
        let build_args: HashMap<String, String> = match req.query_param("buildargs") {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)
                .map_err(|e| HttpError::bad_request(format!("invalid `buildargs` JSON: {e}")))?,
            _ => HashMap::new(),
        };

        let body_rx = match req.body_stream.take() {
            Some(rx) => rx,
            None => {
                let (btx, brx) = tokio::sync::mpsc::channel(2);
                if !req.body.is_empty() {
                    let _ = btx.send(Ok(req.body.clone())).await;
                }
                brx
            }
        };

        let (tx, resp) = HttpResp::ndjson_stream();
        let engine = Arc::clone(self);
        let params = BuildRequestParams {
            dockerfile,
            tags,
            platform,
            build_args,
            no_cache,
            squash,
            flatten,
        };
        tokio::spawn(run_build_pipeline(
            engine,
            params,
            StreamBodyReader::new(body_rx),
            tx,
        ));
        Ok(resp)
    }

    // -----------------------------------------------------------------------
    // Volumes
    // -----------------------------------------------------------------------

    pub(crate) fn build_volume_list(&self) -> Result<VolumeListResponse, HttpError> {
        self.build_volume_list_filtered(&HashMap::new())
    }

    pub(crate) fn build_volume_list_filtered(
        &self,
        filters: &HashMap<String, Vec<String>>,
    ) -> Result<VolumeListResponse, HttpError> {
        let infos = self
            .volume_mgr
            .list_volumes()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let containers = self
            .state_db
            .list_containers()
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let dangling_filter = filters.get("dangling").and_then(|v| parse_bool_filter(v));
        let compiled_name_patterns: Option<Vec<CompiledPattern>> = filters
            .get("name")
            .filter(|v| !v.is_empty())
            .map(|vals| vals.iter().map(|p| CompiledPattern::compile(p)).collect());
        let referenced_volumes: HashSet<&str> = containers
            .iter()
            .flat_map(|c| c.mounts.iter())
            .filter_map(|m| match &m.kind {
                PersistedMountKind::NamedVolume { volume_name, .. } => Some(volume_name.as_str()),
                PersistedMountKind::BindMount { .. } => None,
            })
            .collect();

        let mut volumes = Vec::new();
        for info in &infos {
            let api_vol = self.volume_info_to_api(info);
            let vname = info.metadata.name.as_str();
            let active = info.active_exclusive_owner.is_some()
                || info.active_readonly_count > 0
                || info.active_cow_sessions > 0;
            let referenced = referenced_volumes.contains(vname);
            let is_dangling = !active && !referenced;

            if let Some(want_dangling) = dangling_filter
                && is_dangling != want_dangling
            {
                continue;
            }
            if let Some(ref patterns) = compiled_name_patterns
                && !patterns.iter().any(|pat| pat.is_match(&api_vol.name))
            {
                continue;
            }
            if let Some(drivers) = filters.get("driver")
                && !drivers.is_empty()
                && !drivers.iter().any(|d| api_vol.driver.eq_ignore_ascii_case(d))
            {
                continue;
            }
            if let Some(exprs) = filters.get("label")
                && !exprs.is_empty()
                && !matches_label_filters(api_vol.labels.as_ref(), exprs)
            {
                continue;
            }
            if let Some(neg_exprs) = filters.get("label!")
                && !neg_exprs.is_empty()
                && !matches_negated_label_filters(api_vol.labels.as_ref(), neg_exprs)
            {
                continue;
            }

            volumes.push(api_vol);
        }
        Ok(VolumeListResponse {
            volumes,
            warnings: None,
        })
    }

    fn volume_info_to_api(&self, info: &oskit_store::VolumeInfo) -> Volume {
        let labels: HashMap<String, String> = info
            .metadata
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let options: HashMap<String, String> = info
            .metadata
            .driver_opts
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let ref_count = (usize::from(info.active_exclusive_owner.is_some())
            + info.active_readonly_count
            + info.active_cow_sessions) as i64;
        let status = HashMap::from([
            ("generation".to_string(), json!(info.metadata.generation)),
            ("virtual_size".to_string(), json!(info.metadata.size_bytes)),
            ("allocated_bytes".to_string(), json!(info.allocated_bytes)),
            ("fs_type".to_string(), json!(info.metadata.fs_type)),
        ]);
        Volume {
            name: info.metadata.name.clone(),
            driver: "oskit".to_string(),
            mountpoint: info.path.display().to_string(),
            created_at: Some(format_unix_rfc3339(info.metadata.created_at_unix as i64, 0)),
            status: Some(status),
            labels: Some(labels),
            scope: Some("local".to_string()),
            options: Some(options),
            usage_data: Some(VolumeUsageData {
                size: info.allocated_bytes as i64,
                ref_count,
            }),
        }
    }

    fn handle_volume_create(&self, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let create_req: VolumeCreateRequest = req.json_body()?;
        let explicit_name = create_req
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let is_anonymous = explicit_name.is_none();
        let name = match explicit_name {
            Some(n) => n.to_string(),
            None => format!("vol-{}", &Uuid::new_v4().simple().to_string()[..16]),
        };

        // Docker's `POST /volumes/create` is idempotent if a volume with the same name already exists.
        if let Ok(existing) = self.volume_mgr.inspect_volume(&name) {
            return HttpResp::json(201, &self.volume_info_to_api(&existing));
        }

        let driver_opts: BTreeMap<String, String> = create_req
            .driver_opts
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();
        let labels_btree: BTreeMap<String, String> = create_req
            .labels
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect();

        let size_bytes = match driver_opts.get("size") {
            Some(sz) => Some(
                parse_size_bytes(sz)
                    .map_err(|e| HttpError::bad_request(format!("invalid volume size `{sz}`: {e}")))?,
            ),
            None => Some(1024 * 1024 * 1024), // 1 GiB sparse default when size omitted
        };

        let fs_type = match driver_opts.get("fs").map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("ext4") => VolumeFsType::Ext4,
            Some("ntfs") => VolumeFsType::Ntfs,
            Some("apfs") => VolumeFsType::Apfs,
            Some("raw") => VolumeFsType::Raw,
            _ => VolumeFsType::Ext4FastCache,
        };

        let info = self
            .volume_mgr
            .create_volume(
                &name,
                VolumeCreateOpts {
                    size_bytes,
                    fs_type,
                    driver_opts,
                    labels: labels_btree,
                },
            )
            .map_err(|e| HttpError::bad_request(e.to_string()))?;

        if let Err(e) = self.state_db.put_volume(&PersistedVolumeRecord {
            name: name.clone(),
            driver: create_req.driver.unwrap_or_else(|| "oskit".to_string()),
            labels: create_req.labels.unwrap_or_default(),
            options: create_req.driver_opts.unwrap_or_default(),
            created_rfc3339: now_rfc3339(),
            anonymous: is_anonymous,
        }) {
            tracing::warn!(volume = %name, error = %e, "failed persisting volume metadata to state.db");
        }

        self.emit_event(
            "volume",
            "create",
            &name,
            HashMap::from([("driver".to_string(), "oskit".to_string())]),
        );
        HttpResp::json(201, &self.volume_info_to_api(&info))
    }

    fn handle_volume_inspect(&self, name: &str) -> Result<HttpResp, HttpError> {
        let info = self
            .volume_mgr
            .inspect_volume(name)
            .map_err(|_| HttpError::not_found(format!("get {name}: no such volume")))?;
        HttpResp::json(200, &self.volume_info_to_api(&info))
    }

    fn handle_volume_remove(&self, name: &str, force: bool) -> Result<HttpResp, HttpError> {
        // Also ensure no stopped container references this volume unless `force` is true.
        if !force
            && let Ok(containers) = self.state_db.list_containers()
            && containers.iter().any(|c| {
                c.mounts.iter().any(|m| {
                    matches!(&m.kind, PersistedMountKind::NamedVolume { volume_name, .. } if volume_name == name)
                })
            })
        {
            return Err(HttpError::conflict(format!(
                "remove {name}: volume is in use"
            )));
        }

        self.volume_mgr
            .remove_volume(name, force)
            .map_err(|e| match e {
                oskit_store::StoreError::VolumeNotFound { .. } => {
                    HttpError::not_found(format!("get {name}: no such volume"))
                }
                oskit_store::StoreError::VolumeConflict { reason, .. } => {
                    HttpError::conflict(reason)
                }
                other => HttpError::internal(other.to_string()),
            })?;
        let _ = self.state_db.remove_volume(name);
        self.emit_event("volume", "destroy", name, HashMap::new());
        Ok(HttpResp::empty(204))
    }

    /// Docker API v1.42+ `POST /volumes/prune`:
    /// - By default, prunes ONLY unreferenced **anonymous** volumes so named user volumes are never
    ///   accidentally destroyed.
    /// - Prunes unreferenced named volumes ONLY when `filters` contains `all=["true"]` or explicit
    ///   `label` filters matching those volumes.
    fn handle_volumes_prune(
        &self,
        filters: &HashMap<String, Vec<String>>,
    ) -> Result<HttpResp, HttpError> {
        let infos = self
            .volume_mgr
            .list_volumes()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let containers = self
            .state_db
            .list_containers()
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let prune_all = filters
            .get("all")
            .and_then(|v| parse_bool_filter(v))
            .unwrap_or(false);
        let has_label_filter = filters
            .get("label")
            .is_some_and(|v| !v.is_empty());

        let mut deleted = Vec::new();
        let mut reclaimed = 0i64;
        for info in infos {
            let vname = &info.metadata.name;
            let active = info.active_exclusive_owner.is_some()
                || info.active_readonly_count > 0
                || info.active_cow_sessions > 0;
            let referenced = containers.iter().any(|c| {
                c.mounts.iter().any(|m| {
                    matches!(&m.kind, PersistedMountKind::NamedVolume { volume_name, .. } if volume_name == vname)
                })
            });
            if active || referenced {
                continue;
            }

            let labels: HashMap<String, String> = info
                .metadata
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();

            if let Some(exprs) = filters.get("label")
                && !exprs.is_empty()
                && !matches_label_filters(Some(&labels), exprs)
            {
                continue;
            }
            if let Some(neg_exprs) = filters.get("label!")
                && !neg_exprs.is_empty()
                && !matches_negated_label_filters(Some(&labels), neg_exprs)
            {
                continue;
            }

            let is_anonymous = self
                .state_db
                .get_volume(vname)
                .ok()
                .flatten()
                .is_some_and(|rec| rec.anonymous);

            // Protect named volumes unless `all=true` or matching `label` filter was explicitly provided.
            if !is_anonymous && !prune_all && !has_label_filter {
                continue;
            }

            if self.volume_mgr.remove_volume(vname, false).is_ok() {
                reclaimed += info.allocated_bytes as i64;
                let _ = self.state_db.remove_volume(vname);
                self.emit_event("volume", "destroy", vname, HashMap::new());
                deleted.push(vname.clone());
            }
        }

        HttpResp::json(
            200,
            &VolumePruneResponse {
                volumes_deleted: deleted,
                space_reclaimed: reclaimed,
            },
        )
    }

    // -----------------------------------------------------------------------
    // Networks
    // -----------------------------------------------------------------------

    fn build_network_inspect_obj(
        &self,
        info: &oskit_net::NetworkInfo,
        persisted: Option<&PersistedNetwork>,
        all_containers: &[crate::daemon::statedb::PersistedContainer],
    ) -> NetworkInspect {
        let mut containers_map = HashMap::new();
        for c in all_containers {
            for ep in c.networks.values() {
                if ep.network_name == info.name || ep.network_id == info.id {
                    let ipv4 = if ep.ip_address.is_empty() {
                        None
                    } else {
                        Some(format!("{}/{}", ep.ip_address, ep.ip_prefix_len))
                    };
                    containers_map.insert(
                        c.id.clone(),
                        NetworkContainer {
                            name: c.name.clone(),
                            endpoint_id: Some(ep.endpoint_id.clone()),
                            mac_address: Some(ep.mac_address.clone()),
                            ipv4_address: ipv4,
                            ipv6_address: Some(String::new()),
                        },
                    );
                }
            }
        }

        NetworkInspect {
            name: info.name.clone(),
            id: info.id.clone(),
            created: Some(
                persisted
                    .map(|p| p.created_rfc3339.clone())
                    .unwrap_or_else(now_rfc3339),
            ),
            scope: Some("local".to_string()),
            driver: Some(
                persisted
                    .map(|p| p.driver.clone())
                    .unwrap_or_else(|| "bridge".to_string()),
            ),
            enable_ipv6: Some(false),
            ipam: Some(Ipam {
                driver: Some("default".to_string()),
                config: Some(vec![IpamConfig {
                    subnet: Some(info.subnet.to_string()),
                    ip_range: None,
                    gateway: Some(info.gateway.to_string()),
                    auxiliary_addresses: None,
                }]),
                options: None,
            }),
            internal: Some(info.internal),
            attachable: Some(persisted.map(|p| p.attachable).unwrap_or(true)),
            ingress: Some(false),
            containers: Some(containers_map),
            options: Some(
                persisted
                    .map(|p| p.options.clone())
                    .unwrap_or_else(|| HashMap::from([("mtu".to_string(), info.mtu.to_string())])),
            ),
            labels: Some(persisted.map(|p| p.labels.clone()).unwrap_or_default()),
        }
    }

    fn build_networks_list(
        &self,
        filters: &HashMap<String, Vec<String>>,
    ) -> Result<Vec<NetworkInspect>, HttpError> {
        let net_infos = self.net_mgr.list_networks();
        let persisted_list = self
            .state_db
            .list_networks()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let containers = self
            .state_db
            .list_containers()
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let mut out = Vec::new();
        for info in &net_infos {
            let p = persisted_list.iter().find(|pn| pn.name == info.name);
            let inspect = self.build_network_inspect_obj(info, p, &containers);

            if let Some(names) = filters.get("name")
                && !names.is_empty()
                && !names.iter().any(|n| inspect.name.contains(n))
            {
                continue;
            }
            if let Some(ids) = filters.get("id")
                && !ids.is_empty()
                && !ids
                    .iter()
                    .any(|i| inspect.id == *i || inspect.id.starts_with(i))
            {
                continue;
            }
            if let Some(label_exprs) = filters.get("label")
                && !label_exprs.is_empty()
            {
                let labels = inspect.labels.as_ref();
                let ok = label_exprs.iter().all(|expr| match expr.split_once('=') {
                    Some((k, v)) => labels.and_then(|m| m.get(k)).is_some_and(|av| av == v),
                    None => labels.is_some_and(|m| m.contains_key(expr)),
                });
                if !ok {
                    continue;
                }
            }
            out.push(inspect);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn handle_network_create(&self, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let create_req: NetworkCreateRequest = req.json_body()?;
        let name = create_req.name.trim();
        if name.is_empty() {
            return Err(HttpError::bad_request("network name cannot be empty"));
        }

        let driver = create_req
            .driver
            .clone()
            .unwrap_or_else(|| "bridge".to_string());
        if driver.eq_ignore_ascii_case("tap-vhost") {
            ensure_tap_vhost_available()
                .map_err(|e| HttpError::bad_request(e.to_string()))?;
        } else if !matches!(
            driver.to_ascii_lowercase().as_str(),
            "bridge" | "oskit" | "default"
        ) {
            return Err(HttpError::bad_request(format!(
                "network driver `{driver}` not found (supported: `bridge`, `tap-vhost`)"
            )));
        }

        if self.net_mgr.get_network(name).is_some() {
            return Err(HttpError::conflict(format!(
                "network with name {name} already exists"
            )));
        }

        let mut cfg = NetworkConfig::new(name);
        cfg.internal = create_req.internal.unwrap_or(false);
        if let Some(ref ipam) = create_req.ipam
            && let Some(ref cfgs) = ipam.config
            && let Some(first) = cfgs.first()
        {
            if let Some(ref sub_str) = first.subnet {
                let parsed: Ipv4Subnet = sub_str.parse().map_err(|e| {
                    HttpError::bad_request(format!("invalid IPAM subnet `{sub_str}`: {e}"))
                })?;
                cfg.subnet = Some(parsed);
            }
            if let Some(ref gw_str) = first.gateway {
                let parsed = gw_str.parse().map_err(|e| {
                    HttpError::bad_request(format!("invalid IPAM gateway `{gw_str}`: {e}"))
                })?;
                cfg.gateway = Some(parsed);
            }
        }

        let net = self
            .net_mgr
            .create_network(cfg)
            .map_err(|e| HttpError::conflict(e.to_string()))?;
        let info = net.info();

        let persisted = PersistedNetwork {
            id: info.id.clone(),
            name: info.name.clone(),
            driver,
            subnet_cidr: Some(info.subnet.to_string()),
            gateway: Some(info.gateway.to_string()),
            internal: info.internal,
            attachable: create_req.attachable.unwrap_or(true),
            labels: create_req.labels.unwrap_or_default(),
            options: create_req.options.unwrap_or_default(),
            created_rfc3339: now_rfc3339(),
        };
        let _ = self.state_db.put_network(&persisted);

        self.emit_event(
            "network",
            "create",
            &info.id,
            HashMap::from([("name".to_string(), info.name)]),
        );
        HttpResp::json(
            201,
            &NetworkCreateResponse {
                id: info.id,
                warning: None,
            },
        )
    }

    fn handle_network_inspect(&self, id_or_name: &str) -> Result<HttpResp, HttpError> {
        let net = self
            .net_mgr
            .get_network(id_or_name)
            .ok_or_else(|| HttpError::not_found(format!("network {id_or_name} not found")))?;
        let info = net.info();
        let persisted = self.state_db.find_network(&info.name).ok().flatten();
        let containers = self
            .state_db
            .list_containers()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let inspect = self.build_network_inspect_obj(&info, persisted.as_ref(), &containers);
        HttpResp::json(200, &inspect)
    }

    fn handle_network_connect(&self, id_or_name: &str, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let net = self
            .net_mgr
            .get_network(id_or_name)
            .ok_or_else(|| HttpError::not_found(format!("network {id_or_name} not found")))?;
        let conn_req: NetworkConnectRequest = req.json_body()?;
        let mut container = self
            .state_db
            .find_container(&conn_req.container)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| {
                HttpError::not_found(format!("No such container: {}", conn_req.container))
            })?;

        let aliases = conn_req
            .endpoint_config
            .and_then(|e| e.aliases)
            .unwrap_or_default();

        let mut ep = PersistedNetworkEndpoint {
            network_id: net.id().to_string(),
            network_name: net.name().to_string(),
            endpoint_id: format!("ep-{}", &Uuid::new_v4().simple().to_string()[..16]),
            aliases: aliases.clone(),
            ..Default::default()
        };

        if container.status == "running" || container.status == "paused" {
            let mac = [0x02, 0x4F, 0x99, 0x11, 0x22, (container.networks.len() as u8).wrapping_add(1)];
            let att = net
                .attach_vm(VmEndpointConfig {
                    vm_id: container.id.clone(),
                    name: container.name.clone(),
                    mac,
                    ip: None,
                    aliases,
                })
                .map_err(|e| HttpError::conflict(e.to_string()))?;
            ep.ip_address = att.ip().to_string();
            ep.ip_prefix_len = att.subnet().prefix_len() as i64;
            ep.gateway = att.gateway_ip().to_string();
            ep.mac_address = format_mac(mac);

            if let Some(rt) = self
                .running
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&container.id)
            {
                rt.attached_networks
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(Arc::clone(&net));
            }
        }

        container.networks.insert(net.name().to_string(), ep);
        self.state_db
            .put_container(&container)
            .map_err(|e| HttpError::internal(e.to_string()))?;
        self.emit_event(
            "network",
            "connect",
            net.id(),
            HashMap::from([("container".to_string(), container.id)]),
        );
        Ok(HttpResp::empty(200))
    }

    async fn handle_network_disconnect(
        &self,
        id_or_name: &str,
        req: &HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let net = self
            .net_mgr
            .get_network(id_or_name)
            .ok_or_else(|| HttpError::not_found(format!("network {id_or_name} not found")))?;
        let disc_req: NetworkDisconnectRequest = req.json_body()?;
        let mut container = self
            .state_db
            .find_container(&disc_req.container)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| {
                HttpError::not_found(format!("No such container: {}", disc_req.container))
            })?;

        net.detach_vm(&container.id).await;
        container.networks.remove(net.name());
        self.state_db
            .put_container(&container)
            .map_err(|e| HttpError::internal(e.to_string()))?;
        self.emit_event(
            "network",
            "disconnect",
            net.id(),
            HashMap::from([("container".to_string(), container.id)]),
        );
        Ok(HttpResp::empty(200))
    }

    async fn handle_network_remove(&self, id_or_name: &str) -> Result<HttpResp, HttpError> {
        let net = self
            .net_mgr
            .get_network(id_or_name)
            .ok_or_else(|| HttpError::not_found(format!("network {id_or_name} not found")))?;
        let id = net.id().to_string();
        let name = net.name().to_string();
        self.net_mgr.remove_network(id_or_name).await.map_err(|e| match e {
            oskit_net::NetError::CannotRemoveDefaultNetwork => {
                HttpError::new(403, e.to_string())
            }
            oskit_net::NetError::NetworkBusy(_) => HttpError::conflict(e.to_string()),
            oskit_net::NetError::NetworkNotFound(_) => HttpError::not_found(e.to_string()),
            other => HttpError::internal(other.to_string()),
        })?;
        let _ = self.state_db.remove_network(&id);
        self.emit_event(
            "network",
            "destroy",
            &id,
            HashMap::from([("name".to_string(), name)]),
        );
        Ok(HttpResp::empty(204))
    }

    async fn handle_networks_prune(
        &self,
        filters: &HashMap<String, Vec<String>>,
    ) -> Result<HttpResp, HttpError> {
        let now_secs = now_unix_secs();
        let until_ts = match filters.get("until").and_then(|v| v.last()) {
            Some(raw) => Some(
                parse_docker_timestamp_secs(raw, now_secs)
                    .ok_or_else(|| HttpError::bad_request(format!("invalid `until` filter `{raw}`")))?,
            ),
            None => None,
        };

        let infos = self.net_mgr.list_networks();
        let persisted_list = self
            .state_db
            .list_networks()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let containers = self
            .state_db
            .list_containers()
            .map_err(|e| HttpError::internal(e.to_string()))?;

        let mut deleted = Vec::new();
        for info in infos {
            if info.name == "bridge" || info.attached_vms > 0 {
                continue;
            }
            let referenced = containers.iter().any(|c| {
                c.networks
                    .values()
                    .any(|ep| ep.network_name == info.name || ep.network_id == info.id)
            });
            if referenced {
                continue;
            }
            let persisted = persisted_list.iter().find(|p| p.name == info.name || p.id == info.id);
            let labels = persisted.map(|p| &p.labels);
            if let Some(exprs) = filters.get("label")
                && !exprs.is_empty()
                && !matches_label_filters(labels, exprs)
            {
                continue;
            }
            if let Some(neg_exprs) = filters.get("label!")
                && !neg_exprs.is_empty()
                && !matches_negated_label_filters(labels, neg_exprs)
            {
                continue;
            }
            if let Some(u) = until_ts {
                let created = persisted
                    .and_then(|p| parse_rfc3339_to_unix_secs(&p.created_rfc3339))
                    .unwrap_or(now_secs);
                if created >= u {
                    continue;
                }
            }

            if self.net_mgr.remove_network(&info.id).await.is_ok() {
                let _ = self.state_db.remove_network(&info.id);
                self.emit_event(
                    "network",
                    "destroy",
                    &info.id,
                    HashMap::from([("name".to_string(), info.name.clone())]),
                );
                deleted.push(info.name);
            }
        }
        HttpResp::json(
            200,
            &NetworkPruneResponse {
                networks_deleted: deleted,
            },
        )
    }

    // -----------------------------------------------------------------------
    // OSKit VM Extension Endpoints (`/oskit/v1/*`)
    // -----------------------------------------------------------------------

    pub(crate) async fn route_oskit_v1(
        self: Arc<Self>,
        req: HttpReq,
    ) -> Result<HttpResp, HttpError> {
        let method = req.method.as_str();
        let path = req.path.as_str();

        match (method, path) {
            ("POST", "/oskit/v1/snapshots/warmup") => {
                let tier = req.query_param("tier");
                let wreq: WarmupRequest = req.json_body()?;
                let resp = self.warmup_image_with_tier(wreq, tier).await?;
                HttpResp::json(200, &resp)
            }
            ("GET", "/oskit/v1/snapshots") => self.handle_snapshots_list(),
            ("POST", "/oskit/v1/snapshots/prune") => self.handle_snapshots_prune(),
            ("POST", "/oskit/v1/images/import-local") => {
                let ireq: LocalImageImportRequest = req.json_body()?;
                self.handle_import_local(ireq).await
            }
            ("POST", "/oskit/v1/images/bootstrap-mobile") => {
                let breq: MobileBootstrapRequest = req.json_body()?;
                self.handle_bootstrap_mobile(breq).await
            }
            ("GET", "/oskit/v1/providers") => self.handle_providers_list().await,
            ("POST", "/oskit/v1/images/manifest-create") => {
                let creq: ManifestCreateRequest = req.json_body()?;
                self.handle_manifest_create(creq)
            }
            ("GET", "/oskit/v1/images/manifest-inspect") => {
                self.handle_manifest_inspect(&req).await
            }
            ("POST", "/oskit/v1/images/manifest-push") => {
                let mreq: ManifestPushRequest = req.json_body()?;
                self.handle_manifest_push(&req, mreq).await
            }
            ("GET", "/oskit/v1/storage/status") => self.handle_storage_status(),
            ("POST", "/oskit/v1/storage/reclaim") => {
                let rreq: ReclaimRequest = req.json_body()?;
                self.handle_storage_reclaim(rreq).await
            }
            ("GET", "/oskit/v1/registry/config") | ("GET", "/oskit/v1/registry/mirrors") => {
                self.handle_registry_config_get()
            }
            ("POST", "/oskit/v1/registry/insecure") => {
                let ireq: RegistryInsecureRequest = req.json_body()?;
                self.handle_registry_insecure_add(&ireq.host_port)
            }
            ("DELETE", "/oskit/v1/registry/insecure") => {
                let hp = if let Some(q) = req.query_param("host_port") {
                    q.to_string()
                } else {
                    let body: RegistryInsecureRequest = req.json_body()?;
                    body.host_port
                };
                self.handle_registry_insecure_remove(&hp)
            }
            ("POST", "/oskit/v1/registry/mirrors") => {
                let mreq: RegistryMirrorAddRequest = req.json_body()?;
                self.handle_registry_mirror_add(&mreq.upstream, &mreq.mirror)
            }
            ("DELETE", "/oskit/v1/registry/mirrors") => {
                if let Some(upstream) = req.query_param("upstream") {
                    self.handle_registry_mirror_remove(upstream, req.query_param("mirror"))
                } else {
                    let body: RegistryMirrorRemoveRequest = req.json_body()?;
                    self.handle_registry_mirror_remove(&body.upstream, body.mirror.as_deref())
                }
            }
            ("GET", "/oskit/v1/standby") => self.handle_standby_list().await,
            ("POST", "/oskit/v1/standby") => {
                let sreq: StandbyPoolSpec = req.json_body()?;
                self.handle_standby_set(sreq).await
            }
            ("GET", "/oskit/v1/doctor") => self.handle_doctor(),
            _ => {
                if let Some(id) = path.strip_prefix("/oskit/v1/snapshots/")
                    && method == "DELETE"
                    && !id.is_empty()
                {
                    return self.handle_snapshot_remove(id);
                }
                if let Some(rest) = path.strip_prefix("/oskit/v1/containers/") {
                    if let Some(id) = rest.strip_suffix("/vnc")
                        && method == "GET"
                        && !id.is_empty()
                    {
                        return self.handle_container_vnc(id);
                    }
                    if let Some(id) = rest.strip_suffix("/fork")
                        && method == "POST"
                        && !id.is_empty()
                    {
                        let freq: ContainerForkRequest = req.json_body()?;
                        return self.handle_container_fork(id, freq).await;
                    }
                }
                Err(HttpError::not_found(format!("unknown OSKit endpoint: {method} {path}")))
            }
        }
    }

    fn handle_container_vnc(&self, id_or_name: &str) -> Result<HttpResp, HttpError> {
        let c = self
            .state_db
            .find_container(id_or_name)
            .map_err(|e| HttpError::internal(e.to_string()))?
            .ok_or_else(|| HttpError::not_found(format!("No such container: {id_or_name}")))?;
        let spec = c
            .config
            .labels
            .as_ref()
            .and_then(|l| l.get("io.oskit.vnc"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let active = c.status == "running" || c.status == "paused";
        let endpoint = if active { c.vnc_endpoint.clone() } else { None };
        let resp = ContainerVncResponse {
            container_id: c.id,
            enabled: endpoint.is_some(),
            endpoint,
            spec,
        };
        HttpResp::json(200, &resp)
    }

    pub async fn warmup_image(&self, wreq: WarmupRequest) -> Result<WarmupResponse, HttpError> {
        self.warmup_image_with_tier(wreq, None).await
    }

    pub async fn warmup_image_with_tier(
        &self,
        wreq: WarmupRequest,
        tier: Option<&str>,
    ) -> Result<WarmupResponse, HttpError> {
        let img_name = wreq.image.trim();
        if img_name.is_empty() {
            return Err(HttpError::bad_request("warmup `image` cannot be empty"));
        }
        let record = self
            .image_db
            .inspect(img_name)
            .map_err(|_| HttpError::not_found(format!("No such image: {img_name}")))?;

        let cpus = wreq.cpus.unwrap_or(record.config.defaults.cpus).max(1);
        let memory_mib = wreq
            .memory_mib
            .unwrap_or(record.config.defaults.memory_mib)
            .max(64);

        let mut spec = self.build_vm_spec_for_image(
            &format!("warmup-{}", &Uuid::new_v4().simple().to_string()[..8]),
            &record,
            cpus,
            memory_mib,
            None,
            true,
        )?;
        if let Some(raw_tier) = tier.map(str::trim).filter(|s| !s.is_empty()) {
            spec.tier_policy =
                TierPolicy::from_str(raw_tier).map_err(|e| HttpError::bad_request(e.to_string()))?;
        }
        let key = self
            .vm_mgr
            .snapshot_key_for(&spec)
            .map_err(|e| HttpError::bad_request(e.to_string()))?;

        if !wreq.force
            && let Ok(Some((_, existing))) = self.vm_mgr.snapshots().inspect_snapshot(&key)
        {
            return Ok(WarmupResponse {
                snapshot_id: existing.fingerprint,
                image: record.tags.first().cloned().unwrap_or(record.id),
                cpus,
                memory_mib,
                size_bytes: existing.ram_allocated_bytes + existing.vmstate_bytes,
                created_at: format_unix_rfc3339(existing.created_at_unix as i64, 0),
                reused: true,
            });
        }

        let meta = self
            .vm_mgr
            .warmup(spec)
            .await
            .map_err(|e| HttpError::internal(format!("SharedRam warmup failed: {e}")))?;

        Ok(WarmupResponse {
            snapshot_id: meta.fingerprint,
            image: record.tags.first().cloned().unwrap_or(record.id),
            cpus,
            memory_mib,
            size_bytes: meta.ram_allocated_bytes + meta.vmstate_bytes,
            created_at: format_unix_rfc3339(meta.created_at_unix as i64, 0),
            reused: false,
        })
    }

    fn handle_snapshots_list(&self) -> Result<HttpResp, HttpError> {
        let snaps = self
            .vm_mgr
            .snapshots()
            .list_snapshots()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let mut out = Vec::with_capacity(snaps.len());
        for (_, meta) in snaps {
            let img_label = self
                .image_db
                .inspect(&meta.key.image_id)
                .ok()
                .and_then(|r| r.tags.into_iter().next())
                .unwrap_or_else(|| meta.key.image_id.clone());
            out.push(SnapshotSummary {
                id: meta.fingerprint,
                image: img_label,
                cpus: meta.key.cpus,
                memory_mib: meta.key.memory_mib,
                size_bytes: meta.ram_allocated_bytes + meta.vmstate_bytes,
                created_at: format_unix_rfc3339(meta.created_at_unix as i64, 0),
                os: Some(meta.key.guest_platform.os().as_str().to_string()),
                arch: Some(meta.key.guest_platform.arch().oci_str().to_string()),
            });
        }
        HttpResp::json(200, &out)
    }

    fn handle_snapshot_remove(&self, id: &str) -> Result<HttpResp, HttpError> {
        let snaps = self
            .vm_mgr
            .snapshots()
            .list_snapshots()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        for (art, meta) in snaps {
            let dir_name = art
                .dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if meta.fingerprint == id
                || dir_name == id
                || (id.len() >= 6 && meta.fingerprint.starts_with(id))
            {
                self.vm_mgr
                    .snapshots()
                    .remove_snapshot(&meta.key)
                    .map_err(|e| HttpError::internal(e.to_string()))?;
                return Ok(HttpResp::empty(204));
            }
        }
        Err(HttpError::not_found(format!("snapshot `{id}` not found")))
    }

    fn handle_snapshots_prune(&self) -> Result<HttpResp, HttpError> {
        let snaps = self
            .vm_mgr
            .snapshots()
            .list_snapshots()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        let mut deleted = Vec::new();
        let mut reclaimed = 0u64;
        for (_, meta) in snaps {
            let image_still_exists = self.image_db.inspect(&meta.key.image_id).is_ok();
            if !image_still_exists
                && self
                    .vm_mgr
                    .snapshots()
                    .remove_snapshot(&meta.key)
                    .unwrap_or(false)
            {
                reclaimed = reclaimed
                    .saturating_add(meta.ram_allocated_bytes)
                    .saturating_add(meta.vmstate_bytes);
                deleted.push(meta.fingerprint);
            }
        }
        HttpResp::json(
            200,
            &SnapshotPruneResponse {
                deleted,
                space_reclaimed_bytes: reclaimed,
            },
        )
    }

    async fn handle_import_local(
        &self,
        ireq: LocalImageImportRequest,
    ) -> Result<HttpResp, HttpError> {
        let tag_ref = ImageRef::parse(&ireq.tag)
            .map_err(|e| HttpError::bad_request(format!("invalid tag `{}`: {e}", ireq.tag)))?;
        let raw_path = PathBuf::from(&ireq.base_raw_path);
        if !raw_path.is_file() {
            return Err(HttpError::bad_request(format!(
                "base_raw_path `{}` does not exist",
                raw_path.display()
            )));
        }

        // Load sibling `vm.config.json` if present, otherwise initialize default for OS/arch.
        let sibling_cfg = raw_path
            .parent()
            .map(|p| p.join("vm.config.json"))
            .filter(|p| p.is_file())
            .and_then(|p| fs::read(&p).ok())
            .and_then(|b| serde_json::from_slice::<VmImageConfig>(&b).ok());

        let os = ireq
            .os
            .as_deref()
            .map(normalize_os)
            .or_else(|| sibling_cfg.as_ref().map(|c| c.os.clone()))
            .unwrap_or_else(|| "linux".to_string());
        let arch = ireq
            .arch
            .as_deref()
            .map(normalize_arch)
            .or_else(|| sibling_cfg.as_ref().map(|c| c.architecture.clone()))
            .unwrap_or_else(|| {
                if std::env::consts::ARCH == "aarch64" {
                    "arm64".to_string()
                } else {
                    "amd64".to_string()
                }
            });

        let mut cfg = sibling_cfg.unwrap_or_else(|| VmImageConfig::default_for(&os, &arch));
        cfg.os = os;
        cfg.architecture = arch;

        if let Some(cpus) = ireq.cpus {
            cfg.defaults.cpus = cpus.max(1);
        }
        if let Some(mem) = ireq.memory_mib {
            cfg.defaults.memory_mib = mem.max(64);
        }
        if let Some(cmdline) = ireq.cmdline {
            cfg.boot.cmdline = Some(cmdline);
        }
        if let Some(ep) = ireq.entrypoint {
            cfg.runtime.entrypoint = ep;
        }
        if let Some(cmd) = ireq.cmd {
            cfg.runtime.cmd = cmd;
        }
        if let Some(env) = ireq.env {
            cfg.runtime.env = env;
        }
        if let Some(wd) = ireq.workdir {
            cfg.runtime.workdir = Some(wd);
        }
        let explicit_uefi = ireq
            .boot_mode
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("uefi"));
        let explicit_vmapple = ireq
            .boot_mode
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("vmapple"));
        let explicit_apple_vz = ireq
            .boot_mode
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("apple-vz") || m.eq_ignore_ascii_case("apple_vz"));
        if explicit_uefi {
            cfg.boot.mode = BootMode::Uefi;
            cfg.boot.kernel_filename = None;
            cfg.boot.initrd_filename = None;
            cfg.boot.cmdline = None;
        } else if explicit_vmapple {
            cfg.boot.mode = BootMode::Vmapple;
            cfg.boot.machine = Some("vmapple".to_string());
            cfg.boot.kernel_filename = None;
            cfg.boot.initrd_filename = None;
            cfg.boot.cmdline = None;
        } else if explicit_apple_vz {
            cfg.boot.mode = BootMode::AppleVz;
            cfg.boot.machine = None;
            cfg.boot.kernel_filename = None;
            cfg.boot.initrd_filename = None;
            cfg.boot.cmdline = None;
        }
        if let Some(ecid) = ireq.ecid {
            cfg.boot.ecid = Some(ecid);
        }
        if let Some(serial) = ireq.serial_number.clone() {
            cfg.boot.serial_number = Some(serial);
        }

        // Stage boot directory (`vmlinuz` + optional `initramfs`) without packing `base.raw`.
        let resolved_kernel: Option<PathBuf> =
            if explicit_uefi || explicit_vmapple || explicit_apple_vz {
                None
            } else {
            match ireq.kernel_path.as_deref() {
                Some(kp) if !kp.is_empty() => {
                    let p = PathBuf::from(kp);
                    if !p.is_file() {
                        return Err(HttpError::bad_request(format!(
                            "kernel_path `{}` does not exist",
                            p.display()
                        )));
                    }
                    Some(p)
                }
                _ => raw_path
                    .parent()
                    .map(|p| p.join("vmlinuz"))
                    .filter(|p| cfg.os == "linux" && p.is_file()),
            }
        };

        let resolved_initrd: Option<PathBuf> = match ireq.initrd_path.as_deref() {
            Some(ip) if !ip.is_empty() => {
                let p = PathBuf::from(ip);
                if !p.is_file() {
                    return Err(HttpError::bad_request(format!(
                        "initrd_path `{}` does not exist",
                        p.display()
                    )));
                }
                Some(p)
            }
            _ => None,
        };

        let resolved_uefi_vars: Option<PathBuf> = match ireq.uefi_vars_path.as_deref() {
            Some(vp) if !vp.is_empty() => {
                let p = PathBuf::from(vp);
                if !p.is_file() {
                    return Err(HttpError::bad_request(format!(
                        "uefi_vars_path `{}` does not exist",
                        p.display()
                    )));
                }
                Some(p)
            }
            _ => raw_path
                .parent()
                .map(|p| p.join("uefi_vars.fd"))
                .filter(|p| p.is_file()),
        };
        if resolved_kernel.is_none() && resolved_uefi_vars.is_some() && cfg.os == "linux" {
            cfg.boot.mode = BootMode::Uefi;
            cfg.boot.kernel_filename = None;
            cfg.boot.initrd_filename = None;
            cfg.boot.cmdline = None;
        }

        let resolved_opencore_esp: Option<PathBuf> = match ireq.opencore_esp_path.as_deref() {
            Some(ep) if !ep.is_empty() => {
                let p = PathBuf::from(ep);
                if !p.is_file() {
                    return Err(HttpError::bad_request(format!(
                        "opencore_esp_path `{}` does not exist",
                        p.display()
                    )));
                }
                Some(p)
            }
            _ => raw_path
                .parent()
                .map(|p| p.join("opencore-esp.raw"))
                .filter(|p| (cfg.os == "darwin" || cfg.os == "macos") && p.is_file()),
        };

        let resolve_optional_file =
            |explicit: Option<&str>, fallback_name: &str| -> Result<Option<PathBuf>, HttpError> {
                match explicit {
                    Some(s) if !s.is_empty() => {
                        let p = PathBuf::from(s);
                        if !p.is_file() {
                            return Err(HttpError::bad_request(format!(
                                "artifact `{}` does not exist",
                                p.display()
                            )));
                        }
                        Ok(Some(p))
                    }
                    _ => Ok(raw_path
                        .parent()
                        .map(|p| p.join(fallback_name))
                        .filter(|p| (cfg.os == "darwin" || cfg.os == "macos") && p.is_file())),
                }
            };
        let resolved_aux_img = resolve_optional_file(
            ireq.auxiliary_img_path.as_deref(),
            if explicit_vmapple {
                "aux.img.trimmed"
            } else {
                "auxiliary.img"
            },
        )?
        .or_else(|| {
            raw_path
                .parent()
                .map(|p| p.join("auxiliary.img"))
                .filter(|p| (cfg.os == "darwin" || cfg.os == "macos") && p.is_file())
        });
        let resolved_hw_model =
            resolve_optional_file(ireq.hardware_model_path.as_deref(), "hardware_model.bin")?;
        let resolved_machine_id =
            resolve_optional_file(ireq.machine_id_path.as_deref(), "machine_id.bin")?;
        let resolved_bundle_tcg = resolve_optional_file(
            ireq.ambrosia_bundle_tcg_path.as_deref(),
            "ambrosia-tcg.cpio",
        )?;
        let resolved_bundle_kvm = resolve_optional_file(
            ireq.ambrosia_bundle_kvm_path.as_deref(),
            "ambrosia-kvm.cpio",
        )?;
        if (resolved_bundle_tcg.is_some() || resolved_bundle_kvm.is_some())
            && !explicit_apple_vz
            && !explicit_uefi
        {
            cfg.boot.mode = BootMode::Vmapple;
            cfg.boot.machine = Some("vmapple".to_string());
        }

        let staged_boot_dir = if resolved_kernel.is_some()
            || resolved_initrd.is_some()
            || resolved_uefi_vars.is_some()
            || resolved_opencore_esp.is_some()
            || resolved_aux_img.is_some()
            || resolved_hw_model.is_some()
            || resolved_machine_id.is_some()
            || resolved_bundle_tcg.is_some()
            || resolved_bundle_kvm.is_some()
        {
            let tmp_boot = self
                .image_db
                .staging_dir()
                .join(format!("import-boot-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&tmp_boot).map_err(|e| HttpError::internal(e.to_string()))?;
            if let Some(ref kp) = resolved_kernel {
                fs::copy(kp, tmp_boot.join("vmlinuz"))
                    .map_err(|e| HttpError::internal(e.to_string()))?;
                cfg.boot.mode = BootMode::DirectKernel;
                cfg.boot.kernel_filename = Some("vmlinuz".to_string());
                if cfg.boot.cmdline.is_none() {
                    let console = if cfg.architecture == "arm64" {
                        "ttyAMA0"
                    } else {
                        "ttyS0"
                    };
                    cfg.boot.cmdline = Some(format!(
                        "console={console} root=/dev/vda rootfstype=ext4 rw rootwait init=/sbin/oskit-init quiet loglevel=3 random.trust_cpu=on"
                    ));
                }
            }
            if let Some(ref ip) = resolved_initrd {
                fs::copy(ip, tmp_boot.join("initramfs"))
                    .map_err(|e| HttpError::internal(e.to_string()))?;
                cfg.boot.initrd_filename = Some("initramfs".to_string());
            } else if resolved_kernel.is_some() {
                cfg.boot.initrd_filename = None;
            }
            if let Some(ref vp) = resolved_uefi_vars {
                fs::copy(vp, tmp_boot.join("uefi_vars.fd"))
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            }
            if let Some(ref ep) = resolved_opencore_esp {
                fs::copy(ep, tmp_boot.join("opencore-esp.raw"))
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            }
            if let Some(ref ap) = resolved_aux_img {
                fs::copy(ap, tmp_boot.join("auxiliary.img"))
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            }
            if let Some(ref hp) = resolved_hw_model {
                fs::copy(hp, tmp_boot.join("hardware_model.bin"))
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            }
            if let Some(ref mp) = resolved_machine_id {
                fs::copy(mp, tmp_boot.join("machine_id.bin"))
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            }
            if let Some(ref b_tcg) = resolved_bundle_tcg {
                fs::copy(b_tcg, tmp_boot.join("ambrosia-tcg.cpio"))
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            }
            if let Some(ref b_kvm) = resolved_bundle_kvm {
                fs::copy(b_kvm, tmp_boot.join("ambrosia-kvm.cpio"))
                    .map_err(|e| HttpError::internal(e.to_string()))?;
            }
            Some(tmp_boot)
        } else {
            None
        };

        let image_db = self.image_db.clone();
        let boot_for_import = staged_boot_dir.clone();
        let tag_for_import = tag_ref.clone();
        let record = tokio::task::spawn_blocking(move || {
            image_db.import_local_raw_image(LocalImportRequest {
                tag: tag_for_import,
                config: cfg,
                raw_path,
                boot_dir: boot_for_import,
                pack_options: PackOptions::default(),
                seal_readonly: true,
            })
        })
        .await
        .map_err(|e| HttpError::internal(format!("import worker failed: {e}")))?
        .map_err(|e| HttpError::internal(format!("import_local_raw_image failed: {e}")))?;

        if let Some(tmp_boot) = staged_boot_dir {
            let _ = fs::remove_dir_all(tmp_boot);
        }

        self.emit_event(
            "image",
            "import",
            &record.id,
            HashMap::from([("name".to_string(), tag_ref.canonical())]),
        );

        let warmup_snapshot_id = if ireq.auto_warmup {
            let wu = self
                .warmup_image(WarmupRequest {
                    image: record.id.clone(),
                    cpus: Some(record.config.defaults.cpus),
                    memory_mib: Some(record.config.defaults.memory_mib),
                    force: true,
                })
                .await?;
            Some(wu.snapshot_id)
        } else {
            None
        };

        HttpResp::json(
            200,
            &LocalImageImportResponse {
                id: record.id,
                tags: record.tags,
                os: record.config.os,
                architecture: record.config.architecture,
                disk_virtual_size: record.disk_virtual_size,
                allocated_size: record.allocated_size,
                warmup_snapshot_id,
            },
        )
    }

    async fn handle_providers_list(&self) -> Result<HttpResp, HttpError> {
        let registry = self.discover_external_providers().await;
        let out: Vec<ExternalProviderInfo> = registry
            .providers()
            .iter()
            .map(|p| ExternalProviderInfo {
                name: p.capabilities.name.clone(),
                version: p.capabilities.version.clone(),
                license: p.capabilities.license.clone(),
                binary_path: p.binary_path.display().to_string(),
                platforms: p.capabilities.supported_platforms.clone(),
                supports_snapshots: p.capabilities.supports_snapshot,
                supports_port_forward: p.capabilities.supports_forward,
                supports_file_sync: p.capabilities.supports_file_sync,
                host_requirements: p.capabilities.host_requirements.clone(),
            })
            .collect();
        HttpResp::json(200, &out)
    }

    async fn handle_bootstrap_mobile(
        &self,
        breq: MobileBootstrapRequest,
    ) -> Result<HttpResp, HttpError> {
        let target = breq.target.trim().to_ascii_lowercase();
        let disk_size_bytes = breq.disk_gb.unwrap_or(0).saturating_mul(1024 * 1024 * 1024);
        let image_db = self.image_db.clone();
        let tag_label = breq.tag.clone();

        let record = tokio::task::spawn_blocking(move || match target.as_str() {
            "android" => {
                let mut opts =
                    AndroidBootstrapOpts::new(&breq.arch, &breq.tag, &breq.agent_binary);
                opts.rootfs_dir = breq.rootfs_dir.map(PathBuf::from);
                opts.rootfs_tar = breq.rootfs_tar.map(PathBuf::from);
                opts.native_bridge_dir = breq.native_bridge_dir.map(PathBuf::from);
                opts.disk_size_bytes = disk_size_bytes;
                bootstrap_android_image(&image_db, &opts)
            }
            "openharmony" | "ohos" => {
                let mut opts =
                    OpenHarmonyBootstrapOpts::new(&breq.arch, &breq.tag, &breq.agent_binary);
                opts.rootfs_dir = breq.rootfs_dir.map(PathBuf::from);
                opts.rootfs_tar = breq.rootfs_tar.map(PathBuf::from);
                opts.disk_size_bytes = disk_size_bytes;
                bootstrap_openharmony_image(&image_db, &opts)
            }
            other => Err(oskit_image::ImageError::InvalidPlatform(format!(
                "unsupported mobile bootstrap target `{other}` (expected `android` or `openharmony`)"
            ))),
        })
        .await
        .map_err(|e| HttpError::internal(format!("mobile bootstrap worker failed: {e}")))?
        .map_err(|e| HttpError::bad_request(format!("mobile bootstrap failed: {e}")))?;

        self.emit_event(
            "image",
            "import",
            &record.id,
            HashMap::from([("name".to_string(), tag_label)]),
        );

        let warmup_snapshot_id = if breq.warmup {
            let wu = self
                .warmup_image(WarmupRequest {
                    image: record.id.clone(),
                    cpus: Some(record.config.defaults.cpus),
                    memory_mib: Some(record.config.defaults.memory_mib),
                    force: true,
                })
                .await?;
            Some(wu.snapshot_id)
        } else {
            None
        };

        HttpResp::json(
            200,
            &LocalImageImportResponse {
                id: record.id,
                tags: record.tags,
                os: record.config.os,
                architecture: record.config.architecture,
                disk_virtual_size: record.disk_virtual_size,
                allocated_size: record.allocated_size,
                warmup_snapshot_id,
            },
        )
    }

    fn handle_manifest_create(
        &self,
        creq: ManifestCreateRequest,
    ) -> Result<HttpResp, HttpError> {
        let target = creq.target.trim();
        if target.is_empty() {
            return Err(HttpError::bad_request("manifest list target cannot be empty"));
        }
        if creq.sources.is_empty() {
            return Err(HttpError::bad_request(
                "manifest create requires at least one member image",
            ));
        }
        let staged = self
            .image_db
            .create_manifest_list(target, &creq.sources, creq.amend)
            .map_err(|e| match e {
                oskit_image::ImageError::ImageNotFound(m) => {
                    HttpError::not_found(format!("No such image: {m}"))
                }
                other => HttpError::bad_request(other.to_string()),
            })?;
        let manifests: Vec<ManifestMemberInfo> = staged
            .members
            .into_iter()
            .map(|m| ManifestMemberInfo {
                reference: m.reference,
                digest: m.digest,
                size: m.size,
                os: m.platform.os,
                architecture: m.platform.architecture,
            })
            .collect();
        HttpResp::json(
            201,
            &ManifestCreateResponse {
                name: staged.name,
                digest: staged.digest,
                manifests,
            },
        )
    }

    async fn handle_manifest_inspect(&self, req: &HttpReq) -> Result<HttpResp, HttpError> {
        let reference = req
            .query_param("ref")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| HttpError::bad_request("missing `ref` query parameter"))?;
        let force_remote = req.query_bool("remote");
        let allow_insecure = req.query_bool("insecure");

        if !force_remote
            && let Ok(staged) = self.image_db.inspect_manifest_list(reference)
        {
            return HttpResp::json(200, &staged.index);
        }

        let img_ref = ImageRef::parse(reference).map_err(|e| {
            HttpError::bad_request(format!("invalid manifest reference `{reference}`: {e}"))
        })?;
        let mut reg_cfg = self
            .image_db
            .registry_config()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        if allow_insecure {
            let host_lc = img_ref.registry.to_ascii_lowercase();
            if !reg_cfg.insecure_registries.contains(&host_lc) {
                reg_cfg.insecure_registries.push(host_lc);
            }
        }
        let reg_client =
            RegistryClient::new(reg_cfg).map_err(|e| HttpError::internal(e.to_string()))?;
        apply_registry_auth_header(&reg_client, req, &img_ref.registry);

        let (doc, _digest) = reg_client.fetch_manifest(&img_ref).await.map_err(|e| match e {
            oskit_image::ImageError::ImageNotFound(_) => {
                HttpError::not_found(format!("No such manifest: {reference}"))
            }
            oskit_image::ImageError::RegistryHttp { status: 404, .. } => {
                HttpError::not_found(format!("No such manifest: {reference}"))
            }
            other => HttpError::bad_request(format!("manifest inspect failed: {other}")),
        })?;

        match doc {
            ManifestDocument::Index(idx) => HttpResp::json(200, &idx),
            ManifestDocument::Manifest(mf) => HttpResp::json(200, &mf),
        }
    }

    async fn handle_manifest_push(
        &self,
        http_req: &HttpReq,
        mut mreq: ManifestPushRequest,
    ) -> Result<HttpResp, HttpError> {
        let purge = http_req.query_bool("purge");
        if mreq.sources.is_empty() {
            if let Ok(staged) = self.image_db.get_manifest_list(&mreq.target) {
                mreq.sources = staged.members.into_iter().map(|m| m.reference).collect();
            } else {
                return Err(HttpError::not_found(format!(
                    "no staged manifest list `{}` found and no member images provided",
                    mreq.target
                )));
            }
        }
        let target_ref = ImageRef::parse(&mreq.target).map_err(|e| {
            HttpError::bad_request(format!("invalid target index `{}`: {e}", mreq.target))
        })?;
        let reg_client =
            build_registry_client_with_auth(&self.image_db, http_req, &target_ref.registry)?;

        let mut descriptors = Vec::with_capacity(mreq.sources.len());
        let mut members = Vec::with_capacity(mreq.sources.len());

        for src in &mreq.sources {
            let src_ref = ImageRef::parse(src).map_err(|e| {
                HttpError::bad_request(format!("invalid member image `{src}`: {e}"))
            })?;
            let rec = self
                .image_db
                .inspect(&src_ref.canonical())
                .or_else(|_| self.image_db.inspect(src))
                .map_err(|_| HttpError::not_found(format!("No such image: {src}")))?;

            let norm_os = normalize_os(&rec.config.os);
            let norm_arch = normalize_arch(&rec.config.architecture);

            let remote_member_ref = if src_ref.registry == target_ref.registry
                && src_ref.repository == target_ref.repository
            {
                src_ref.clone()
            } else {
                let fallback_tag = format!("{norm_os}-{norm_arch}");
                let tag = src_ref
                    .tag
                    .as_deref()
                    .filter(|t| Some(*t) != target_ref.tag.as_deref())
                    .unwrap_or(&fallback_tag)
                    .to_string();
                ImageRef {
                    registry: target_ref.registry.clone(),
                    repository: target_ref.repository.clone(),
                    tag: Some(tag),
                    digest: None,
                }
            };

            let manifest_bytes =
                serde_json::to_vec(&rec.manifest).map_err(|e| HttpError::internal(e.to_string()))?;
            let size = manifest_bytes.len() as u64;
            let digest = if mreq.push_members {
                let push_res = reg_client
                    .push(&self.image_db, &src_ref, Some(&remote_member_ref))
                    .await
                    .map_err(|e| {
                        HttpError::internal(format!(
                            "failed pushing member image `{src}` to `{remote_member_ref}`: {e}"
                        ))
                    })?;
                push_res.manifest_digest
            } else {
                sha256_digest(&manifest_bytes)
            };

            let media_type = rec
                .manifest
                .media_type
                .clone()
                .unwrap_or_else(|| MEDIA_TYPE_OCI_MANIFEST.to_string());

            descriptors.push(OciDescriptor {
                media_type,
                digest: digest.clone(),
                size,
                annotations: None,
                platform: Some(OciPlatform {
                    os: norm_os.clone(),
                    architecture: norm_arch.clone(),
                    variant: None,
                    os_version: None,
                }),
            });
            members.push(ManifestMemberInfo {
                reference: remote_member_ref.canonical(),
                digest,
                size,
                os: norm_os,
                architecture: norm_arch,
            });
        }

        let index = OciImageIndex::new(descriptors);
        let index_digest = reg_client
            .push_index(&target_ref, &index)
            .await
            .map_err(|e| HttpError::internal(format!("failed pushing OCI image index: {e}")))?;

        if purge {
            let _ = self.image_db.remove_manifest_list(&mreq.target);
        }

        self.emit_event(
            "image",
            "push",
            &target_ref.canonical(),
            HashMap::from([
                ("name".to_string(), target_ref.canonical()),
                ("manifest_digest".to_string(), index_digest.clone()),
            ]),
        );

        HttpResp::json(
            200,
            &ManifestPushResponse {
                target: target_ref.canonical(),
                digest: index_digest,
                manifests: members,
            },
        )
    }

    fn handle_storage_status(&self) -> Result<HttpResp, HttpError> {
        let images_bytes = dir_size_bytes(&self.paths.images_dir());
        let snapshots_bytes = dir_size_bytes(self.vm_mgr.snapshots().snapshots_dir());
        let volumes_bytes = dir_size_bytes(&self.paths.volumes_dir());
        let containers_bytes = dir_size_bytes(self.vm_mgr.instances_dir())
            + dir_size_bytes(&self.paths.containers_dir());
        let used_oskit = images_bytes + snapshots_bytes + volumes_bytes + containers_bytes;
        let (total_bytes, free_bytes) = probe_fs_space(&self.paths.root);
        let used_bytes = total_bytes.saturating_sub(free_bytes).max(used_oskit);
        let reflink_supported =
            probe_reflink_capability(&self.paths.images_dir()).is_ok_and(|r| r.supported);

        let status = StorageStatus {
            root_dir: self.paths.root.display().to_string(),
            total_bytes,
            used_bytes,
            free_bytes,
            images_bytes,
            snapshots_bytes,
            volumes_bytes,
            containers_bytes,
            reclaimable_bytes: 0,
            reflink_supported,
        };
        HttpResp::json(200, &status)
    }

    async fn handle_storage_reclaim(&self, rreq: ReclaimRequest) -> Result<HttpResp, HttpError> {
        let mut reclaimed_bytes = 0u64;
        let mut details = Vec::new();

        // 1. Trigger online `trim_fs` + `sync_fs` (5s timeout) on running VMs first.
        let running_vms: Vec<RunningVmVolumeEntry> = {
            let guard = self.running.read().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .map(|(cid, rt)| {
                    let vols = rt
                        .volume_leases
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .map(|l| (l.volume_name.clone(), l.mode))
                        .collect::<Vec<_>>();
                    (cid.clone(), Arc::clone(rt), vols)
                })
                .collect()
        };

        for (cid, rt, vols) in &running_vms {
            let relevant = match rreq.volume.as_deref() {
                Some(target_vol) => vols.iter().any(|(vname, _)| vname == target_vol),
                None => true,
            };
            if !relevant {
                continue;
            }
            if let Some(ref ag) = rt.agent {
                if let Ok(Ok(trim_resp)) =
                    tokio::time::timeout(Duration::from_secs(5), ag.trim_fs(Vec::new())).await
                    && trim_resp.trimmed_bytes > 0
                {
                    details.push(format!(
                        "container `{}`: guest FITRIM trimmed {} bytes",
                        &cid[..cid.len().min(12)],
                        trim_resp.trimmed_bytes
                    ));
                }
                let _ = tokio::time::timeout(Duration::from_secs(5), ag.sync_fs()).await;
            }
        }

        // 2. Reclaim requested volume (supporting both offline volumes and online ExclusiveRw raw volumes).
        if let Some(ref vol_name) = rreq.volume {
            let (bytes, line) = self
                .reclaim_single_volume(vol_name, &running_vms)
                .await?;
            reclaimed_bytes += bytes;
            details.push(line);
        } else {
            if let Ok(vols) = self.volume_mgr.list_volumes() {
                for v in vols {
                    if let Ok((bytes, line)) = self
                        .reclaim_single_volume(&v.metadata.name, &running_vms)
                        .await
                    {
                        reclaimed_bytes += bytes;
                        details.push(line);
                    }
                }
            }
            if let Ok(snaps) = self.vm_mgr.snapshots().list_snapshots() {
                for (art, meta) in snaps {
                    if art.ram_bin.is_file() {
                        let ram_path = art.ram_bin.clone();
                        let fp = meta.fingerprint[..meta.fingerprint.len().min(12)].to_string();
                        if let Ok(Ok(stats)) = tokio::task::spawn_blocking(move || {
                            let _ = unseal_writable(&ram_path);
                            let res = punch_zero_holes(&ram_path);
                            let _ = seal_readonly_base(&ram_path);
                            res
                        })
                        .await
                        {
                            reclaimed_bytes += stats.punched_bytes;
                            details.push(format!(
                                "snapshot `{fp}`: punched {} bytes",
                                stats.punched_bytes
                            ));
                        }
                    }
                }
            }
        }

        HttpResp::json(
            200,
            &ReclaimResponse {
                volume: rreq.volume,
                reclaimed_bytes,
                details,
            },
        )
    }

    async fn reclaim_single_volume(
        &self,
        vol_name: &str,
        running_vms: &[RunningVmVolumeEntry],
    ) -> Result<(u64, String), HttpError> {
        let active_excl = running_vms.iter().find_map(|(_, rt, vols)| {
            vols.iter()
                .any(|(vn, mode)| vn == vol_name && *mode == VolumeMountMode::ExclusiveRw)
                .then(|| Arc::clone(rt))
        });

        if let Some(rt) = active_excl {
            let info = self
                .volume_mgr
                .inspect_volume(vol_name)
                .map_err(|e| HttpError::not_found(e.to_string()))?;
            let mut vm = rt.vm.lock().await;
            let was_running = vm.state() == VmState::Running;
            if was_running {
                let _ = vm.pause().await;
            }
            let path = info.path.clone();
            let punch_res = tokio::task::spawn_blocking(move || punch_zero_holes(&path))
                .await
                .map_err(|e| HttpError::internal(format!("reclaim worker failed: {e}")))?;
            if was_running {
                let _ = vm.unpause().await;
            }
            let stats = punch_res.map_err(|e| HttpError::internal(e.to_string()))?;
            Ok((
                stats.punched_bytes,
                format!(
                    "volume `{vol_name}` (online): punched {} bytes",
                    stats.punched_bytes
                ),
            ))
        } else {
            let mgr = self.volume_mgr.clone();
            let vn = vol_name.to_string();
            let stats = tokio::task::spawn_blocking(move || mgr.reclaim_volume(&vn))
                .await
                .map_err(|e| HttpError::internal(format!("reclaim worker failed: {e}")))?
                .map_err(|e| match e {
                    oskit_store::StoreError::VolumeNotFound { .. } => {
                        HttpError::not_found(e.to_string())
                    }
                    other => HttpError::conflict(other.to_string()),
                })?;
            Ok((
                stats.punched_bytes,
                format!("volume `{vol_name}`: punched {} bytes", stats.punched_bytes),
            ))
        }
    }

    fn handle_registry_config_get(&self) -> Result<HttpResp, HttpError> {
        let cfg = self
            .image_db
            .registry_config()
            .map_err(|e| HttpError::internal(e.to_string()))?;
        HttpResp::json(200, &to_api_registry_config(&cfg))
    }

    fn handle_registry_insecure_add(&self, host_port: &str) -> Result<HttpResp, HttpError> {
        let trimmed = host_port.trim();
        if trimmed.is_empty() {
            return Err(HttpError::bad_request("`host_port` cannot be empty"));
        }
        let cfg = self
            .image_db
            .add_insecure_registry(trimmed)
            .map_err(|e| HttpError::internal(e.to_string()))?;
        HttpResp::json(200, &to_api_registry_config(&cfg))
    }

    fn handle_registry_insecure_remove(&self, host_port: &str) -> Result<HttpResp, HttpError> {
        let trimmed = host_port.trim();
        if trimmed.is_empty() {
            return Err(HttpError::bad_request("`host_port` cannot be empty"));
        }
        let cfg = self
            .image_db
            .remove_insecure_registry(trimmed)
            .map_err(|e| HttpError::internal(e.to_string()))?;
        HttpResp::json(200, &to_api_registry_config(&cfg))
    }

    fn handle_registry_mirror_add(
        &self,
        upstream: &str,
        mirror: &str,
    ) -> Result<HttpResp, HttpError> {
        let cfg = self
            .image_db
            .add_registry_mirror(upstream, mirror)
            .map_err(|e| HttpError::bad_request(e.to_string()))?;
        HttpResp::json(200, &to_api_registry_config(&cfg))
    }

    fn handle_registry_mirror_remove(
        &self,
        upstream: &str,
        mirror: Option<&str>,
    ) -> Result<HttpResp, HttpError> {
        let trimmed = upstream.trim();
        if trimmed.is_empty() {
            return Err(HttpError::bad_request("`upstream` cannot be empty"));
        }
        let cfg = self
            .image_db
            .remove_registry_mirror(trimmed, mirror.filter(|s| !s.trim().is_empty()))
            .map_err(|e| HttpError::bad_request(e.to_string()))?;
        HttpResp::json(200, &to_api_registry_config(&cfg))
    }

    fn handle_doctor(&self) -> Result<HttpResp, HttpError> {
        let caps = probe_host_capabilities();
        let reflink = probe_reflink_capability(&self.paths.images_dir()).ok();

        let accel = if caps.kvm_available {
            Some("kvm".to_string())
        } else if caps.whpx_available {
            Some("whpx".to_string())
        } else if caps.apple_vz_available {
            Some("apple-vz".to_string())
        } else if caps.hvf_available {
            Some("hvf".to_string())
        } else {
            Some("mttcg".to_string())
        };

        let mut checks = Vec::new();
        checks.push(DoctorCheck {
            name: "hypervisor".to_string(),
            status: if caps.has_native_hypervisor() {
                "ok"
            } else {
                "warn"
            }
            .to_string(),
            message: if caps.has_native_hypervisor() {
                format!(
                    "Hardware virtualization accelerator available ({})",
                    accel.as_deref().unwrap_or("native")
                )
            } else {
                "Hardware hypervisor unavailable; falling back to software MTTCG".to_string()
            },
            hint: if caps.has_native_hypervisor() {
                None
            } else {
                Some("Ensure /dev/kvm (Linux), WHPX (Windows), or HVF/AppleVZ (macOS) is enabled".to_string())
            },
        });

        let host_arch = if std::env::consts::ARCH == "aarch64" {
            Arch::Arm64
        } else {
            Arch::Amd64
        };
        let qemu_check = match self.vm_mgr.runtime_paths().binary_for(host_arch) {
            Ok(bin) => DoctorCheck {
                name: "qemu-runtime".to_string(),
                status: "ok".to_string(),
                message: format!(
                    "{} (customized={}, version={})",
                    bin.path.display(),
                    bin.is_customized,
                    bin.version.as_deref().unwrap_or("unknown")
                ),
                hint: None,
            },
            Err(e) => DoctorCheck {
                name: "qemu-runtime".to_string(),
                status: "fail".to_string(),
                message: e.to_string(),
                hint: Some("Install oskit-qemu-* into ~/.oskit/runtime/bin or set OSKIT_RUNTIME_DIR".to_string()),
            },
        };
        let qemu_ok = qemu_check.status == "ok";
        checks.push(qemu_check);

        let reflink_ok = reflink.as_ref().is_some_and(|r| r.supported);
        let fs_label = reflink
            .as_ref()
            .map(|r| format!("{:?}", r.filesystem))
            .unwrap_or_else(|| "unknown".to_string());
        checks.push(DoctorCheck {
            name: "storage-reflink".to_string(),
            status: if reflink_ok { "ok" } else { "info" }.to_string(),
            message: if reflink_ok {
                format!("0ms CoW reflink supported ({fs_label})")
            } else {
                format!("Reflink not supported on {fs_label}; using 256 KiB qcow2 v3 overlay")
            },
            hint: None,
        });

        #[cfg(target_os = "linux")]
        checks.push(DoctorCheck {
            name: "io-uring".to_string(),
            status: if caps.io_uring_available { "ok" } else { "info" }.to_string(),
            message: if caps.io_uring_available {
                "Linux io_uring block AIO available".to_string()
            } else {
                "io_uring unavailable; using native/threads AIO fallback".to_string()
            },
            hint: None,
        });

        let tap_avail = detect_tap_vhost();
        checks.push(DoctorCheck {
            name: "tap-vhost".to_string(),
            status: if tap_avail.is_supported() { "ok" } else { "info" }.to_string(),
            message: tap_avail.diagnostic_message(),
            hint: None,
        });

        let rt_paths = self.vm_mgr.runtime_paths();
        let mobile_x64 = rt_paths.mobile_kernel_x86_64.as_deref();
        let mobile_arm64 = rt_paths.mobile_kernel_aarch64.as_deref();
        let (mobile_status, mobile_msg, mobile_hint) = match (mobile_x64, mobile_arm64) {
            (Some(x64), Some(arm64)) => (
                "ok",
                format!(
                    "mobile kernels ready: x86_64={}, aarch64={}",
                    x64.display(),
                    arm64.display()
                ),
                None,
            ),
            (Some(x64), None) => (
                "ok",
                format!(
                    "mobile kernel x86_64 ready ({}); aarch64 missing",
                    x64.display()
                ),
                Some("Build missing arch with: ./kernel-custom/scripts/build-kernels.sh --variant mobile --arch arm64".to_string()),
            ),
            (None, Some(arm64)) => (
                "ok",
                format!(
                    "mobile kernel aarch64 ready ({}); x86_64 missing",
                    arm64.display()
                ),
                Some("Build missing arch with: ./kernel-custom/scripts/build-kernels.sh --variant mobile --arch amd64".to_string()),
            ),
            (None, None) => (
                "info",
                "mobile Linux kernels (oskit-vmlinuz-mobile-{x86_64,aarch64}) not found".to_string(),
                Some("Build mobile kernels with: ./kernel-custom/scripts/build-kernels.sh --variant mobile".to_string()),
            ),
        };
        checks.push(DoctorCheck {
            name: "mobile-kernels".to_string(),
            status: mobile_status.to_string(),
            message: mobile_msg,
            hint: mobile_hint,
        });

        let report = DoctorReport {
            healthy: qemu_ok,
            platform: caps
                .host_platform
                .map(|p| p.to_string())
                .unwrap_or_else(|| std::env::consts::OS.to_string()),
            arch: std::env::consts::ARCH.to_string(),
            accelerator: accel,
            checks,
        };
        HttpResp::json(200, &report)
    }
}

// ---------------------------------------------------------------------------
// Local Helpers
// ---------------------------------------------------------------------------

fn to_api_registry_config(cfg: &oskit_image::RegistryConfig) -> ApiRegistryConfig {
    let mut mirrors = Vec::new();
    for (reg, list) in &cfg.registry_mirrors {
        for m in list {
            mirrors.push(format!("{reg}={m}"));
        }
    }
    ApiRegistryConfig {
        insecure_registries: cfg.insecure_registries.clone(),
        mirrors,
        registry_mirrors: cfg.registry_mirrors.clone(),
    }
}

struct ChannelTarWriter {
    tx: tokio::sync::mpsc::Sender<Bytes>,
    buf: Vec<u8>,
}

impl ChannelTarWriter {
    const FLUSH_THRESHOLD: usize = 64 * 1024;

    fn new(tx: tokio::sync::mpsc::Sender<Bytes>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(Self::FLUSH_THRESHOLD),
        }
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = Bytes::copy_from_slice(&self.buf);
        self.buf.clear();
        self.tx
            .blocking_send(chunk)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "client closed tar download"))
    }
}

impl io::Write for ChannelTarWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut offset = 0;
        while offset < data.len() {
            let space = Self::FLUSH_THRESHOLD.saturating_sub(self.buf.len());
            let take = space.min(data.len() - offset);
            self.buf.extend_from_slice(&data[offset..offset + take]);
            offset += take;
            if self.buf.len() >= Self::FLUSH_THRESHOLD {
                self.flush_buf()?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf()
    }
}

struct ChannelTarReader {
    rx: tokio::sync::mpsc::Receiver<io::Result<Bytes>>,
    cur: Bytes,
    eof: bool,
}

impl ChannelTarReader {
    fn new(rx: tokio::sync::mpsc::Receiver<io::Result<Bytes>>) -> Self {
        Self {
            rx,
            cur: Bytes::new(),
            eof: false,
        }
    }
}

impl io::Read for ChannelTarReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.cur.is_empty() {
                let take = self.cur.len().min(out.len());
                let slice = self.cur.split_to(take);
                out[..take].copy_from_slice(&slice);
                return Ok(take);
            }
            if self.eof {
                return Ok(0);
            }
            match self.rx.blocking_recv() {
                None => {
                    self.eof = true;
                    return Ok(0);
                }
                Some(Err(e)) => {
                    self.eof = true;
                    return Err(e);
                }
                Some(Ok(chunk)) => {
                    if !chunk.is_empty() {
                        self.cur = chunk;
                    }
                }
            }
        }
    }
}

fn has_explicit_tag(image: &str) -> bool {
    let last_slash = image.rfind('/').map(|i| i + 1).unwrap_or(0);
    image[last_slash..].contains(':')
}

fn apply_registry_auth_header(
    client: &RegistryClient,
    req: &HttpReq,
    registry_host: &str,
) {
    if let Some(raw_auth) = req.header("X-Registry-Auth") {
        let decoded = base64::engine::general_purpose::URL_SAFE
            .decode(raw_auth.trim())
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw_auth.trim()))
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(raw_auth.trim()));
        if let Ok(bytes) = decoded
            && let Ok(auth) = serde_json::from_slice::<RegistryAuth>(&bytes)
            && let (Some(u), Some(p)) = (auth.username.as_deref(), auth.password.as_deref())
        {
            let host = auth.serveraddress.as_deref().unwrap_or(registry_host);
            client.set_credentials(host, u, p);
        }
    }
}

fn build_registry_client_with_auth(
    image_db: &oskit_image::ImageDb,
    req: &HttpReq,
    registry_host: &str,
) -> Result<RegistryClient, HttpError> {
    let client =
        RegistryClient::from_db(image_db).map_err(|e| HttpError::internal(e.to_string()))?;
    apply_registry_auth_header(&client, req, registry_host);
    Ok(client)
}

async fn send_img_progress(tx: &tokio::sync::mpsc::Sender<Bytes>, prog: ImageProgress) {
    if let Ok(mut vec) = serde_json::to_vec(&prog) {
        vec.push(b'\n');
        let _ = tx.send(Bytes::from(vec)).await;
    }
}

fn probe_fs_space(path: &Path) -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
            let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statvfs(cpath.as_ptr(), &mut st) } == 0 {
                let frsize = if st.f_frsize > 0 {
                    st.f_frsize as u64
                } else {
                    st.f_bsize as u64
                };
                let total = (st.f_blocks as u64).saturating_mul(frsize);
                let free = (st.f_bavail as u64).saturating_mul(frsize);
                return (total, free);
            }
        }
    }
    let _ = path;
    (0, 0)
}
