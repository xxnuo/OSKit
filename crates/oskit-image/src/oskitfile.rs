//! Declarative `OSKitfile` / `Dockerfile` parser and deterministic build planner.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ImageError, Result};
use crate::spec::{VmHistoryEntry, VmImageConfig};

/// Parsed `OSKitfile` containing global `ARG` defaults and one or more build stages.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OskitFile {
    pub global_args: BTreeMap<String, Option<String>>,
    pub stages: Vec<BuildStage>,
}

/// A single build stage starting at a `FROM` instruction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildStage {
    pub index: usize,
    pub name: Option<String>,
    pub platform: Option<String>,
    pub base_image: String,
    pub instructions: Vec<Instruction>,
}

/// Hardware resource overrides declared via `RESOURCES`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ResourceSpec {
    pub cpus: Option<u32>,
    pub memory_mib: Option<u64>,
    pub disk_gb: Option<u64>,
}

/// File copy specification shared by `COPY` and `ADD`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CopySpec {
    pub sources: Vec<String>,
    pub destination: String,
    pub chmod: Option<String>,
    pub chown: Option<String>,
    pub from_stage: Option<String>,
}

/// Shell string or JSON exec-array form used by `RUN`, `ENTRYPOINT`, and `CMD`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ShellOrExec {
    Shell(String),
    Exec(Vec<String>),
}

/// Supported `OSKitfile` instructions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Instruction {
    Arg {
        name: String,
        default: Option<String>,
    },
    Resources(ResourceSpec),
    Copy(CopySpec),
    Add(CopySpec),
    Run(ShellOrExec),
    Env(Vec<(String, String)>),
    Workdir(String),
    Entrypoint(ShellOrExec),
    Cmd(ShellOrExec),
    User(String),
    Label(Vec<(String, String)>),
    Expose(Vec<String>),
    Volume(Vec<String>),
    WarmupSnapshot,
}

/// Planned deterministic build step with chained content-addressed cache key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildStep {
    pub index: usize,
    pub instruction: Instruction,
    pub input_digest: Option<String>,
    pub cache_key: String,
}

/// Complete execution plan for a single [`BuildStage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPlan {
    pub stage_name: Option<String>,
    pub base_image: String,
    pub base_image_id: String,
    pub steps: Vec<BuildStep>,
    pub final_config: VmImageConfig,
}

/// Reads and parses an `OSKitfile` from disk.
pub fn parse_oskitfile_path(path: &Path) -> Result<OskitFile> {
    let text = fs::read_to_string(path)?;
    parse_oskitfile(&text)
}

/// Parses an `OSKitfile` / `Dockerfile` string supporting comments, `\` continuations,
/// `ARG` variable expansion, multi-stage `FROM`, `RESOURCES`, and `WARMUP SNAPSHOT`.
pub fn parse_oskitfile(input: &str) -> Result<OskitFile> {
    parse_oskitfile_with_args(input, &BTreeMap::new())
}

/// Parses an `OSKitfile` / `Dockerfile` string applying caller-supplied `--build-arg` overrides
/// to global and stage `ARG` declarations.
pub fn parse_oskitfile_with_args(
    input: &str,
    build_args: &BTreeMap<String, String>,
) -> Result<OskitFile> {
    let logical_lines = collect_logical_lines(input);
    let mut global_args: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut stages: Vec<BuildStage> = Vec::new();
    let mut current_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut declared_vars: BTreeSet<String> = BTreeSet::new();

    for (line_no, raw_line) in logical_lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (keyword, rest) = split_keyword(trimmed);
        let kw = keyword.to_ascii_uppercase();

        match kw.as_str() {
            "FROM" => {
                let expanded = expand_vars(rest, &current_vars);
                let (platform, base_image, name) = parse_from(line_no, &expanded)?;
                let stage_idx = stages.len();
                stages.push(BuildStage {
                    index: stage_idx,
                    name,
                    platform,
                    base_image,
                    instructions: Vec::new(),
                });
                // Global ARGs remain visible to FROM and stage scope (including `--build-arg` overrides).
                current_vars = global_args
                    .iter()
                    .filter_map(|(k, v)| v.as_ref().map(|val| (k.clone(), val.clone())))
                    .collect();
                declared_vars = global_args.keys().cloned().collect();
            }
            "ARG" => {
                let (name, default) = parse_arg(line_no, rest, &current_vars)?;
                let effective = build_args.get(&name).cloned().or_else(|| default.clone());
                declared_vars.insert(name.clone());
                if stages.is_empty() {
                    if let Some(ref val) = effective {
                        current_vars.insert(name.clone(), val.clone());
                    }
                    global_args.insert(name, effective);
                } else {
                    let stage_val = effective.or_else(|| {
                        global_args
                            .get(&name)
                            .and_then(|opt| opt.as_ref().cloned())
                    });
                    if let Some(ref val) = stage_val {
                        current_vars.insert(name.clone(), val.clone());
                    }
                    stages
                        .last_mut()
                        .expect("checked")
                        .instructions
                        .push(Instruction::Arg { name, default });
                }
            }
            _ => {
                let stage = stages.last_mut().ok_or_else(|| ImageError::OskitfileParse {
                    line: line_no,
                    message: format!("instruction '{kw}' must appear after FROM"),
                })?;

                let inst = match kw.as_str() {
                    "RESOURCES" => {
                        let expanded = expand_vars(rest, &current_vars);
                        Instruction::Resources(parse_resources(line_no, &expanded)?)
                    }
                    "COPY" => {
                        let expanded = expand_vars(rest, &current_vars);
                        Instruction::Copy(parse_copy_or_add(line_no, &expanded, true)?)
                    }
                    "ADD" => {
                        let expanded = expand_vars(rest, &current_vars);
                        Instruction::Add(parse_copy_or_add(line_no, &expanded, false)?)
                    }
                    "RUN" => {
                        let expanded =
                            expand_vars_preserving_unknown(rest, &current_vars, &declared_vars);
                        Instruction::Run(parse_shell_or_exec(&expanded))
                    }
                    "ENV" => {
                        let pairs = parse_kv_pairs(line_no, rest, &current_vars)?;
                        for (k, v) in &pairs {
                            declared_vars.insert(k.clone());
                            current_vars.insert(k.clone(), v.clone());
                        }
                        Instruction::Env(pairs)
                    }
                    "WORKDIR" => {
                        let expanded = expand_vars(rest, &current_vars).trim().to_string();
                        if expanded.is_empty() {
                            return Err(ImageError::OskitfileParse {
                                line: line_no,
                                message: "WORKDIR requires a path".to_string(),
                            });
                        }
                        Instruction::Workdir(unquote(&expanded))
                    }
                    "ENTRYPOINT" => {
                        let expanded = expand_vars(rest, &current_vars);
                        Instruction::Entrypoint(parse_shell_or_exec(&expanded))
                    }
                    "CMD" => {
                        let expanded = expand_vars(rest, &current_vars);
                        Instruction::Cmd(parse_shell_or_exec(&expanded))
                    }
                    "USER" => {
                        let expanded = expand_vars(rest, &current_vars).trim().to_string();
                        if expanded.is_empty() {
                            return Err(ImageError::OskitfileParse {
                                line: line_no,
                                message: "USER requires a user name or uid".to_string(),
                            });
                        }
                        Instruction::User(unquote(&expanded))
                    }
                    "LABEL" => {
                        let pairs = parse_kv_pairs(line_no, rest, &current_vars)?;
                        Instruction::Label(pairs)
                    }
                    "EXPOSE" => {
                        let expanded = expand_vars(rest, &current_vars);
                        let ports: Vec<String> = expanded
                            .split_whitespace()
                            .map(str::to_string)
                            .collect();
                        if ports.is_empty() {
                            return Err(ImageError::OskitfileParse {
                                line: line_no,
                                message: "EXPOSE requires at least one port".to_string(),
                            });
                        }
                        Instruction::Expose(ports)
                    }
                    "VOLUME" => {
                        let expanded = expand_vars(rest, &current_vars);
                        let vols = parse_json_or_words(&expanded);
                        if vols.is_empty() {
                            return Err(ImageError::OskitfileParse {
                                line: line_no,
                                message: "VOLUME requires at least one path".to_string(),
                            });
                        }
                        Instruction::Volume(vols)
                    }
                    "WARMUP" => {
                        let arg = expand_vars(rest, &current_vars).trim().to_ascii_uppercase();
                        if arg != "SNAPSHOT" {
                            return Err(ImageError::OskitfileParse {
                                line: line_no,
                                message: format!("unsupported WARMUP target '{arg}', expected SNAPSHOT"),
                            });
                        }
                        Instruction::WarmupSnapshot
                    }
                    other => {
                        return Err(ImageError::OskitfileParse {
                            line: line_no,
                            message: format!("unsupported instruction '{other}'"),
                        });
                    }
                };
                stage.instructions.push(inst);
            }
        }
    }

    if stages.is_empty() {
        return Err(ImageError::OskitfileParse {
            line: 1,
            message: "OSKitfile contains no FROM instruction".to_string(),
        });
    }

    Ok(OskitFile {
        global_args,
        stages,
    })
}

/// Builds a deterministic step plan (with chained SHA-256 cache keys and final [`VmImageConfig`])
/// for a stage (defaults to the final stage when `stage_index` is `None`).
pub fn plan_build(
    file: &OskitFile,
    stage_index: Option<usize>,
    base_image_id: &str,
    base_config: &VmImageConfig,
    context_dir: &Path,
    build_args: &BTreeMap<String, String>,
) -> Result<BuildPlan> {
    let idx = stage_index.unwrap_or_else(|| file.stages.len() - 1);
    let stage = file.stages.get(idx).ok_or_else(|| ImageError::OskitfileParse {
        line: 1,
        message: format!("stage index {idx} out of range"),
    })?;

    let mut prev_key = base_image_id.to_string();
    let mut cfg = base_config.clone();
    let mut steps = Vec::with_capacity(stage.instructions.len());

    // Incorporate caller-provided build args in sorted order into initial cache chain.
    if !build_args.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(prev_key.as_bytes());
        for (k, v) in build_args {
            hasher.update(k.as_bytes());
            hasher.update(b"=");
            hasher.update(v.as_bytes());
            hasher.update(b"\n");
        }
        prev_key = format!("sha256:{}", hex::encode(hasher.finalize()));
    }

    for (i, inst) in stage.instructions.iter().enumerate() {
        let input_digest = match inst {
            Instruction::Copy(spec) | Instruction::Add(spec) if spec.from_stage.is_none() => {
                Some(hash_context_sources(context_dir, &spec.sources)?)
            }
            _ => None,
        };

        let mut hasher = Sha256::new();
        hasher.update(prev_key.as_bytes());
        hasher.update(b"\n");
        hasher.update(serde_json::to_vec(inst)?);
        if let Some(ref d) = input_digest {
            hasher.update(b"\ninput=");
            hasher.update(d.as_bytes());
        }
        let cache_key = format!("sha256:{}", hex::encode(hasher.finalize()));

        apply_instruction_to_config(&mut cfg, inst);
        prev_key = cache_key.clone();

        steps.push(BuildStep {
            index: i,
            instruction: inst.clone(),
            input_digest,
            cache_key,
        });
    }

    Ok(BuildPlan {
        stage_name: stage.name.clone(),
        base_image: stage.base_image.clone(),
        base_image_id: base_image_id.to_string(),
        steps,
        final_config: cfg,
    })
}

/// Applies a single instruction's metadata effects onto `cfg`.
pub fn apply_instruction_to_config(cfg: &mut VmImageConfig, inst: &Instruction) {
    match inst {
        Instruction::Arg { .. } => {}
        Instruction::Resources(spec) => {
            if let Some(cpus) = spec.cpus {
                cfg.defaults.cpus = cpus;
            }
            if let Some(mem) = spec.memory_mib {
                cfg.defaults.memory_mib = mem;
            }
            if let Some(disk) = spec.disk_gb {
                cfg.defaults.disk_gb = disk;
            }
            cfg.history.push(history_entry("RESOURCES", true));
        }
        Instruction::Copy(spec) => {
            cfg.history
                .push(history_entry(&format!("COPY {} {}", spec.sources.join(" "), spec.destination), false));
        }
        Instruction::Add(spec) => {
            cfg.history
                .push(history_entry(&format!("ADD {} {}", spec.sources.join(" "), spec.destination), false));
        }
        Instruction::Run(cmd) => {
            let text = match cmd {
                ShellOrExec::Shell(s) => format!("RUN {s}"),
                ShellOrExec::Exec(v) => format!("RUN {}", serde_json::to_string(v).unwrap_or_default()),
            };
            cfg.history.push(history_entry(&text, false));
        }
        Instruction::Env(pairs) => {
            for (k, v) in pairs {
                let prefix = format!("{k}=");
                cfg.runtime.env.retain(|e| !e.starts_with(&prefix));
                cfg.runtime.env.push(format!("{k}={v}"));
            }
            cfg.history.push(history_entry("ENV", true));
        }
        Instruction::Workdir(dir) => {
            cfg.runtime.workdir = Some(dir.clone());
            cfg.history.push(history_entry(&format!("WORKDIR {dir}"), true));
        }
        Instruction::Entrypoint(cmd) => {
            cfg.runtime.entrypoint = match cmd {
                ShellOrExec::Exec(v) => v.clone(),
                ShellOrExec::Shell(s) => {
                    if cfg.os == "windows" {
                        vec!["cmd.exe".to_string(), "/C".to_string(), s.clone()]
                    } else {
                        vec!["/bin/sh".to_string(), "-c".to_string(), s.clone()]
                    }
                }
            };
            cfg.history.push(history_entry("ENTRYPOINT", true));
        }
        Instruction::Cmd(cmd) => {
            cfg.runtime.cmd = match cmd {
                ShellOrExec::Exec(v) => v.clone(),
                ShellOrExec::Shell(s) => {
                    if cfg.os == "windows" {
                        vec!["cmd.exe".to_string(), "/C".to_string(), s.clone()]
                    } else {
                        vec!["/bin/sh".to_string(), "-c".to_string(), s.clone()]
                    }
                }
            };
            cfg.history.push(history_entry("CMD", true));
        }
        Instruction::User(user) => {
            cfg.runtime.user = Some(user.clone());
            cfg.history.push(history_entry(&format!("USER {user}"), true));
        }
        Instruction::Label(pairs) => {
            for (k, v) in pairs {
                cfg.runtime.labels.insert(k.clone(), v.clone());
            }
            cfg.history.push(history_entry("LABEL", true));
        }
        Instruction::Expose(ports) => {
            for p in ports {
                if !cfg.runtime.exposed_ports.contains(p) {
                    cfg.runtime.exposed_ports.push(p.clone());
                }
            }
            cfg.history.push(history_entry("EXPOSE", true));
        }
        Instruction::Volume(vols) => {
            for v in vols {
                if !cfg.runtime.volumes.contains(v) {
                    cfg.runtime.volumes.push(v.clone());
                }
            }
            cfg.history.push(history_entry("VOLUME", true));
        }
        Instruction::WarmupSnapshot => {
            cfg.runtime.auto_warmup_snapshot = true;
            cfg.history.push(history_entry("WARMUP SNAPSHOT", true));
        }
    }
}

fn history_entry(created_by: &str, empty_layer: bool) -> VmHistoryEntry {
    VmHistoryEntry {
        created: None,
        created_by: Some(created_by.to_string()),
        empty_layer,
        comment: None,
    }
}

/// Maximum recursion depth for nested `${VAR:-${...}}` variable expansion.
const MAX_VAR_EXPAND_DEPTH: usize = 32;

/// Validates that a `COPY`/`ADD` context source path is strictly relative and stays inside
/// the build context root (rejecting absolute paths, drive prefixes, NUL bytes, and `..`).
pub(crate) fn validate_context_source_path(src: &str) -> Result<PathBuf> {
    if src.is_empty() || src.contains('\0') {
        return Err(ImageError::UnsafeArchivePath(src.to_string()));
    }
    if src.starts_with('/') || src.starts_with('\\') {
        return Err(ImageError::UnsafeArchivePath(src.to_string()));
    }
    // Also reject Windows drive-letter prefixes such as `C:\foo` or `C:/foo` on Unix hosts.
    let bytes = src.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ImageError::UnsafeArchivePath(src.to_string()));
    }
    let normalized = src.replace('\\', "/");
    let mut clean = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ImageError::UnsafeArchivePath(src.to_string()));
            }
        }
    }
    Ok(clean)
}

/// Computes a deterministic SHA-256 hash over one or more files/directories inside `context_dir`.
pub fn hash_context_sources(context_dir: &Path, sources: &[String]) -> Result<String> {
    let canonical_root = fs::canonicalize(context_dir)?;
    let mut hasher = Sha256::new();
    for src in sources {
        let rel_clean = validate_context_source_path(src)?;
        let full = canonical_root.join(&rel_clean);
        if fs::symlink_metadata(&full).is_err() {
            return Err(ImageError::ContextPathNotFound(full));
        }
        // Verify no intermediate or terminal symlink escapes `canonical_root`.
        ensure_within_context_root(&canonical_root, &rel_clean, src)?;
        let mut files = Vec::new();
        collect_paths_sorted(&canonical_root, &full, &full, &mut files)?;
        hasher.update(src.as_bytes());
        hasher.update(b"\0");
        for (abs, rel) in files {
            hasher.update(rel.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            let meta = fs::symlink_metadata(&abs)?;
            if meta.file_type().is_symlink() {
                hasher.update(b"L:");
                let target = fs::read_link(&abs)?;
                hasher.update(target.to_string_lossy().as_bytes());
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    hasher.update(meta.permissions().mode().to_le_bytes());
                }
                let mut f = File::open(&abs)?;
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
            }
            hasher.update(b"\0");
        }
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn ensure_within_context_root(canonical_root: &Path, rel: &Path, raw_src: &str) -> Result<()> {
    let mut cur = canonical_root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(part) => {
                cur.push(part);
                let meta = fs::symlink_metadata(&cur)?;
                if meta.file_type().is_symlink() {
                    let resolved = fs::canonicalize(&cur)
                        .map_err(|_| ImageError::UnsafeArchivePath(raw_src.to_string()))?;
                    if !resolved.starts_with(canonical_root) {
                        return Err(ImageError::UnsafeArchivePath(raw_src.to_string()));
                    }
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ImageError::UnsafeArchivePath(raw_src.to_string()));
            }
        }
    }
    let resolved = fs::canonicalize(&cur)
        .map_err(|_| ImageError::UnsafeArchivePath(raw_src.to_string()))?;
    if !resolved.starts_with(canonical_root) {
        return Err(ImageError::UnsafeArchivePath(raw_src.to_string()));
    }
    Ok(())
}

fn collect_paths_sorted(
    canonical_root: &Path,
    root: &Path,
    path: &Path,
    out: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() {
        let canon = fs::canonicalize(path)?;
        if !canon.starts_with(canonical_root) {
            return Err(ImageError::UnsafeArchivePath(path.display().to_string()));
        }
        let mut children = Vec::new();
        for entry in fs::read_dir(path)? {
            children.push(entry?.path());
        }
        children.sort();
        for child in children {
            collect_paths_sorted(canonical_root, root, &child, out)?;
        }
    } else {
        if meta.file_type().is_symlink()
            && let Ok(resolved) = fs::canonicalize(path)
            && !resolved.starts_with(canonical_root)
        {
            return Err(ImageError::UnsafeArchivePath(path.display().to_string()));
        }
        let rel = if path == root {
            path.file_name()
                .map(PathBuf::from)
                .unwrap_or_else(|| path.to_path_buf())
        } else {
            path.strip_prefix(root)
                .map(PathBuf::from)
                .unwrap_or_else(|_| path.to_path_buf())
        };
        out.push((path.to_path_buf(), rel));
    }
    Ok(())
}

/// Joins `\` line continuations and drops comment lines while keeping starting line numbers.
fn collect_logical_lines(input: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut acc = String::new();
    let mut start_line = 0usize;

    for (idx, raw) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim_end_matches('\r');
        let trimmed_start = line.trim_start();

        if acc.is_empty() {
            if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
                continue;
            }
            start_line = line_no;
        } else if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }

        let trimmed_end = line.trim_end();
        if let Some(without_bs) = trimmed_end.strip_suffix('\\') {
            acc.push_str(without_bs);
            acc.push(' ');
        } else {
            acc.push_str(line);
            out.push((start_line, std::mem::take(&mut acc)));
        }
    }
    if !acc.is_empty() {
        out.push((start_line, acc));
    }
    out
}

fn split_keyword(line: &str) -> (&str, &str) {
    match line.find(char::is_whitespace) {
        Some(pos) => (&line[..pos], line[pos..].trim()),
        None => (line, ""),
    }
}

fn parse_from(line_no: usize, rest: &str) -> Result<(Option<String>, String, Option<String>)> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.is_empty() {
        return Err(ImageError::OskitfileParse {
            line: line_no,
            message: "FROM requires a base image".to_string(),
        });
    }
    let mut platform = None;
    let mut idx = 0;
    while idx < tokens.len() && tokens[idx].starts_with("--") {
        if let Some(p) = tokens[idx].strip_prefix("--platform=") {
            platform = Some(p.to_string());
        } else {
            return Err(ImageError::OskitfileParse {
                line: line_no,
                message: format!("unknown FROM flag '{}'", tokens[idx]),
            });
        }
        idx += 1;
    }
    let base_image = tokens
        .get(idx)
        .ok_or_else(|| ImageError::OskitfileParse {
            line: line_no,
            message: "FROM missing image name".to_string(),
        })?
        .to_string();
    let name = if tokens.len() > idx + 1 {
        if !tokens[idx + 1].eq_ignore_ascii_case("AS") || tokens.len() != idx + 3 {
            return Err(ImageError::OskitfileParse {
                line: line_no,
                message: "invalid FROM ... AS <stage> syntax".to_string(),
            });
        }
        Some(tokens[idx + 2].to_string())
    } else {
        None
    };
    Ok((platform, base_image, name))
}

fn parse_arg(
    line_no: usize,
    rest: &str,
    vars: &BTreeMap<String, String>,
) -> Result<(String, Option<String>)> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(ImageError::OskitfileParse {
            line: line_no,
            message: "ARG requires a name".to_string(),
        });
    }
    match trimmed.split_once('=') {
        Some((k, v)) => Ok((
            k.trim().to_string(),
            Some(unquote(&expand_vars(v.trim(), vars))),
        )),
        None => Ok((trimmed.to_string(), None)),
    }
}

fn parse_resources(line_no: usize, rest: &str) -> Result<ResourceSpec> {
    let mut spec = ResourceSpec::default();
    for token in rest.split_whitespace() {
        let Some((k, v)) = token.split_once('=') else {
            return Err(ImageError::OskitfileParse {
                line: line_no,
                message: format!("RESOURCES expects key=value, got '{token}'"),
            });
        };
        match k.to_ascii_lowercase().as_str() {
            "cpus" | "cpu" => {
                let n: u32 = v.parse().map_err(|_| ImageError::OskitfileParse {
                    line: line_no,
                    message: format!("invalid cpus value '{v}'"),
                })?;
                if n == 0 {
                    return Err(ImageError::OskitfileParse {
                        line: line_no,
                        message: "cpus must be >= 1".to_string(),
                    });
                }
                spec.cpus = Some(n);
            }
            "memory" | "mem" => {
                let bytes = parse_byte_size(v).ok_or_else(|| ImageError::OskitfileParse {
                    line: line_no,
                    message: format!("invalid memory size '{v}'"),
                })?;
                spec.memory_mib = Some((bytes / (1024 * 1024)).max(1));
            }
            "disk" => {
                let bytes = parse_byte_size(v).ok_or_else(|| ImageError::OskitfileParse {
                    line: line_no,
                    message: format!("invalid disk size '{v}'"),
                })?;
                spec.disk_gb = Some((bytes / (1024 * 1024 * 1024)).max(1));
            }
            other => {
                return Err(ImageError::OskitfileParse {
                    line: line_no,
                    message: format!("unknown RESOURCES key '{other}'"),
                });
            }
        }
    }
    Ok(spec)
}

/// Parses human byte sizes (`8G`, `8GiB`, `6144M`, `512MiB`, `80GB`, `1024K`, raw bytes).
pub fn parse_byte_size(input: &str) -> Option<u64> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at(split);
    let num: u64 = num_part.parse().ok()?;
    let mult: u64 = match unit_part.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024 * 1024 * 1024 * 1024,
        _ => return None,
    };
    num.checked_mul(mult)
}

fn parse_copy_or_add(line_no: usize, rest: &str, allow_from: bool) -> Result<CopySpec> {
    let mut chmod = None;
    let mut chown = None;
    let mut from_stage = None;
    let mut cursor = rest.trim();

    while cursor.starts_with("--") {
        let (flag, after) = split_keyword(cursor);
        if let Some(val) = flag.strip_prefix("--chmod=") {
            chmod = Some(val.to_string());
        } else if let Some(val) = flag.strip_prefix("--chown=") {
            chown = Some(val.to_string());
        } else if allow_from {
            if let Some(val) = flag.strip_prefix("--from=") {
                from_stage = Some(val.to_string());
            } else {
                return Err(ImageError::OskitfileParse {
                    line: line_no,
                    message: format!("unknown COPY flag '{flag}'"),
                });
            }
        } else {
            return Err(ImageError::OskitfileParse {
                line: line_no,
                message: format!("unknown ADD flag '{flag}'"),
            });
        }
        cursor = after;
    }

    let items = parse_json_or_words(cursor);
    if items.len() < 2 {
        return Err(ImageError::OskitfileParse {
            line: line_no,
            message: "COPY/ADD requires at least one source and a destination".to_string(),
        });
    }
    let destination = items.last().expect("checked").clone();
    let sources = items[..items.len() - 1].to_vec();
    if from_stage.is_none() {
        for src in &sources {
            let is_http_add =
                !allow_from && (src.starts_with("http://") || src.starts_with("https://"));
            if !is_http_add {
                validate_context_source_path(src)?;
            }
        }
    }
    Ok(CopySpec {
        sources,
        destination,
        chmod,
        chown,
        from_stage,
    })
}

fn parse_shell_or_exec(rest: &str) -> ShellOrExec {
    let trimmed = rest.trim();
    if trimmed.starts_with('[') {
        if let Ok(vec) = serde_json::from_str::<Vec<String>>(trimmed) {
            return ShellOrExec::Exec(vec);
        }
    }
    ShellOrExec::Shell(trimmed.to_string())
}

fn parse_json_or_words(rest: &str) -> Vec<String> {
    let trimmed = rest.trim();
    if trimmed.starts_with('[') {
        if let Ok(vec) = serde_json::from_str::<Vec<String>>(trimmed) {
            return vec;
        }
    }
    split_shell_words(trimmed)
}

fn parse_kv_pairs(
    line_no: usize,
    rest: &str,
    vars: &BTreeMap<String, String>,
) -> Result<Vec<(String, String)>> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(ImageError::OskitfileParse {
            line: line_no,
            message: "expected key=value pair".to_string(),
        });
    }

    let tokens = split_shell_words(trimmed);
    // Support legacy `ENV KEY VALUE` / `LABEL KEY VALUE` when first token has no '='.
    if tokens.first().is_some_and(|t| !t.contains('=')) {
        let (key, val) = split_keyword(trimmed);
        return Ok(vec![(
            key.to_string(),
            unquote(&expand_vars(val, vars)),
        )]);
    }

    let mut pairs = Vec::new();
    for token in tokens {
        let Some((k, v)) = token.split_once('=') else {
            return Err(ImageError::OskitfileParse {
                line: line_no,
                message: format!("invalid key=value token '{token}'"),
            });
        };
        pairs.push((k.to_string(), expand_vars(&unquote(v), vars)));
    }
    Ok(pairs)
}

fn split_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            (None, '"' | '\'') => quote = Some(ch),
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') | (None, '\\') => {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\'' | '\\' | ' ' | '\t') {
                        chars.next();
                        cur.push(next);
                    } else {
                        cur.push('\\');
                    }
                } else {
                    cur.push('\\');
                }
            }
            (_, c) => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Expands `$VAR`, `${VAR}`, `${VAR:-default}`, and `${VAR:+alt}` while respecting `\$`,
/// bounded to [`MAX_VAR_EXPAND_DEPTH`] nested expansions to prevent recursion stack overflow.
pub fn expand_vars(input: &str, vars: &BTreeMap<String, String>) -> String {
    expand_vars_inner(input, vars, 0)
}

fn expand_vars_inner(input: &str, vars: &BTreeMap<String, String>, depth: usize) -> String {
    if depth >= MAX_VAR_EXPAND_DEPTH {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1] == '$' {
            out.push('$');
            i += 2;
            continue;
        }
        if chars[i] != '$' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            out.push('$');
            break;
        }
        if chars[i] == '{' {
            i += 1;
            let start = i;
            let mut brace_depth = 1usize;
            while i < chars.len() && brace_depth > 0 {
                if chars[i] == '{' {
                    brace_depth += 1;
                } else if chars[i] == '}' {
                    brace_depth -= 1;
                    if brace_depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            let expr: String = chars[start..i].iter().collect();
            if i < chars.len() && chars[i] == '}' {
                i += 1;
            }
            out.push_str(&eval_brace_var_inner(&expr, vars, depth + 1));
        } else if chars[i].is_ascii_alphabetic() || chars[i] == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let name: String = chars[start..i].iter().collect();
            if let Some(val) = vars.get(&name) {
                out.push_str(val);
            }
        } else {
            out.push('$');
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn eval_brace_var_inner(expr: &str, vars: &BTreeMap<String, String>, depth: usize) -> String {
    if depth >= MAX_VAR_EXPAND_DEPTH {
        return format!("${{{expr}}}");
    }
    if let Some((name, default)) = expr.split_once(":-") {
        match vars.get(name) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => expand_vars_inner(default, vars, depth),
        }
    } else if let Some((name, alt)) = expr.split_once(":+") {
        match vars.get(name) {
            Some(v) if !v.is_empty() => expand_vars_inner(alt, vars, depth),
            _ => String::new(),
        }
    } else {
        vars.get(expr).cloned().unwrap_or_default()
    }
}

/// Expands declared `ARG` / `ENV` references in `RUN` commands while leaving undeclared
/// runtime shell variables (such as `$PATH`, `$HOME`, or loop variables) intact for `/bin/sh`.
fn expand_vars_preserving_unknown(
    input: &str,
    vars: &BTreeMap<String, String>,
    declared: &BTreeSet<String>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1] == '$' {
            out.push('\\');
            out.push('$');
            i += 2;
            continue;
        }
        if chars[i] != '$' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let dollar_pos = i;
        i += 1;
        if i >= chars.len() {
            out.push('$');
            break;
        }
        if chars[i] == '{' {
            i += 1;
            let start = i;
            let mut depth = 1usize;
            while i < chars.len() && depth > 0 {
                if chars[i] == '{' {
                    depth += 1;
                } else if chars[i] == '}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            let expr: String = chars[start..i].iter().collect();
            let closed = i < chars.len() && chars[i] == '}';
            if closed {
                i += 1;
            }
            let var_name = expr
                .split_once(":-")
                .or_else(|| expr.split_once(":+"))
                .map(|(n, _)| n)
                .unwrap_or(expr.as_str());
            if closed && declared.contains(var_name) {
                out.push_str(&eval_brace_var_inner(&expr, vars, 1));
            } else {
                for ch in &chars[dollar_pos..i] {
                    out.push(*ch);
                }
            }
        } else if chars[i].is_ascii_alphabetic() || chars[i] == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let name: String = chars[start..i].iter().collect();
            if declared.contains(&name) {
                if let Some(val) = vars.get(&name) {
                    out.push_str(val);
                }
            } else {
                for ch in &chars[dollar_pos..i] {
                    out.push(*ch);
                }
            }
        } else {
            out.push('$');
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod build_arg_tests {
    use super::*;

    #[test]
    fn build_args_override_global_and_stage_args_and_preserve_runtime_shell_vars() {
        let recipe = r#"
ARG BASE_IMAGE=oskit/linux-base:24.04
ARG RUNNER_VERSION=2.323.0
ARG RUNNER_ARCH=x64
ARG RUNNER_SHA256=

FROM ${BASE_IMAGE}
LABEL io.oskit.runner.version="${RUNNER_VERSION}" io.oskit.runner.arch="${RUNNER_ARCH}"
RUN export PATH="/usr/local/bin:$PATH" && /opt/bootstrap.sh --version "${RUNNER_VERSION}" --arch "${RUNNER_ARCH}" ${RUNNER_SHA256:+--sha256 ${RUNNER_SHA256}} && echo "$HOME"
"#;
        let mut args = BTreeMap::new();
        args.insert("BASE_IMAGE".into(), "custom/base:v2".into());
        args.insert("RUNNER_VERSION".into(), "2.339.1".into());
        args.insert("RUNNER_ARCH".into(), "arm64".into());
        args.insert("RUNNER_SHA256".into(), "deadbeef".into());

        let parsed = parse_oskitfile_with_args(recipe, &args).unwrap();
        assert_eq!(parsed.stages[0].base_image, "custom/base:v2");

        let Instruction::Label(ref lbls) = parsed.stages[0].instructions[0] else {
            panic!("expected LABEL");
        };
        assert_eq!(
            lbls,
            &vec![
                ("io.oskit.runner.version".into(), "2.339.1".into()),
                ("io.oskit.runner.arch".into(), "arm64".into()),
            ]
        );

        let Instruction::Run(ShellOrExec::Shell(ref cmd)) = parsed.stages[0].instructions[1] else {
            panic!("expected RUN shell");
        };
        assert!(cmd.contains(r#"export PATH="/usr/local/bin:$PATH""#), "cmd={cmd}");
        assert!(cmd.contains(r#"--version "2.339.1""#), "cmd={cmd}");
        assert!(cmd.contains(r#"--arch "arm64""#), "cmd={cmd}");
        assert!(cmd.contains("--sha256 deadbeef"), "cmd={cmd}");
        assert!(cmd.contains(r#"echo "$HOME""#), "cmd={cmd}");
    }

    #[test]
    fn copy_and_hash_context_reject_escape_and_var_expansion_is_depth_bounded() {
        // 1. COPY with absolute or parent-dir source must be rejected at parse time.
        assert!(matches!(
            parse_oskitfile("FROM oskit/base:1\nCOPY /etc/passwd /tmp/p\n"),
            Err(ImageError::UnsafeArchivePath(_))
        ));
        assert!(matches!(
            parse_oskitfile("FROM oskit/base:1\nCOPY ../secret.txt /tmp/s\n"),
            Err(ImageError::UnsafeArchivePath(_))
        ));
        assert!(matches!(
            parse_oskitfile("FROM oskit/base:1\nCOPY sub/../../secret.txt /tmp/s\n"),
            Err(ImageError::UnsafeArchivePath(_))
        ));
        // Multi-stage COPY --from=builder /abs/path remains valid.
        assert!(
            parse_oskitfile("FROM oskit/base:1 AS builder\nFROM oskit/base:1\nCOPY --from=builder /out/app /app\n").is_ok()
        );

        // 2. hash_context_sources must reject absolute paths, `..`, and escaping symlinks.
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.tmp/test-image")
            .join(format!("oskitfile-ctx-{}", uuid::Uuid::new_v4().simple()));
        let ctx = dir.join("ctx");
        fs::create_dir_all(&ctx).unwrap();
        let outside = dir.join("outside.txt");
        fs::write(&outside, b"secret").unwrap();
        fs::write(ctx.join("ok.txt"), b"hello").unwrap();

        assert!(hash_context_sources(&ctx, &["ok.txt".to_string()]).is_ok());
        assert!(matches!(
            hash_context_sources(&ctx, &[outside.to_string_lossy().into_owned()]),
            Err(ImageError::UnsafeArchivePath(_))
        ));
        assert!(matches!(
            hash_context_sources(&ctx, &["../outside.txt".to_string()]),
            Err(ImageError::UnsafeArchivePath(_))
        ));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, ctx.join("link-out")).unwrap();
            assert!(matches!(
                hash_context_sources(&ctx, &["link-out".to_string()]),
                Err(ImageError::UnsafeArchivePath(_))
            ));
        }
        let _ = fs::remove_dir_all(&dir);

        // 3. Deeply nested variable expansion must terminate without stack overflow.
        let mut nested = "leaf".to_string();
        for _ in 0..80 {
            nested = format!("${{UNSET:-{nested}}}");
        }
        let vars = BTreeMap::new();
        let expanded = expand_vars(&nested, &vars);
        assert!(!expanded.is_empty());
    }
}
