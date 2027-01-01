//! OCI/Docker image reference and platform parsing.

use std::fmt;
use std::str::FromStr;

use crate::error::{ImageError, Result};

/// Default registry assigned to short image names without an explicit host.
pub const DEFAULT_REGISTRY: &str = "docker.io";
/// Docker Hub registry API hostname corresponding to [`DEFAULT_REGISTRY`].
pub const DOCKER_HUB_API_HOST: &str = "registry-1.docker.io";
/// Default namespace for single-segment official Docker Hub images.
pub const DEFAULT_NAMESPACE: &str = "library";
/// Default tag when neither tag nor digest is specified.
pub const DEFAULT_TAG: &str = "latest";

/// Parsed OCI/Docker image reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageRef {
    /// Registry hostname with optional port (e.g. `127.0.0.1:5000`, `ghcr.io`, `docker.io`).
    pub registry: String,
    /// Repository path without leading slash (e.g. `oskit/ubuntu`, `library/alpine`).
    pub repository: String,
    /// Optional tag (defaults to `latest` when `digest` is `None`).
    pub tag: Option<String>,
    /// Optional immutable digest (e.g. `sha256:...`).
    pub digest: Option<String>,
}

impl ImageRef {
    /// Parses a Docker/OCI image reference string and applies default completions.
    ///
    /// Examples:
    /// - `127.0.0.1:5000/oskit/ubuntu:24.04`
    /// - `localhost:5000/rk-win:latest@sha256:...`
    /// - `[::1]:5000/oskit/app:v1`
    /// - `ubuntu` -> `docker.io/library/ubuntu:latest`
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ImageError::InvalidReference {
                input: input.to_string(),
                reason: "reference is empty".to_string(),
            });
        }
        if trimmed.chars().any(char::is_whitespace) {
            return Err(ImageError::InvalidReference {
                input: input.to_string(),
                reason: "reference contains whitespace".to_string(),
            });
        }

        let (name_and_tag, digest) = match trimmed.split_once('@') {
            Some((left, dig)) => {
                validate_digest(dig)?;
                (left, Some(dig.to_string()))
            }
            None => (trimmed, None),
        };

        if name_and_tag.is_empty() {
            return Err(ImageError::InvalidReference {
                input: input.to_string(),
                reason: "missing repository name".to_string(),
            });
        }

        let (registry, remainder) = split_registry(name_and_tag, input)?;
        if remainder.is_empty() || remainder.ends_with('/') {
            return Err(ImageError::InvalidReference {
                input: input.to_string(),
                reason: "missing repository path".to_string(),
            });
        }

        // Split tag from the final path segment (after the last '/').
        let (repository, tag) = match remainder.rsplit_once('/') {
            Some((prefix, last)) => match last.rsplit_once(':') {
                Some((repo_last, t)) => (format!("{prefix}/{repo_last}"), Some(t.to_string())),
                None => (remainder.to_string(), None),
            },
            None => match remainder.rsplit_once(':') {
                Some((repo_last, t)) => (repo_last.to_string(), Some(t.to_string())),
                None => (remainder.to_string(), None),
            },
        };

        if repository.is_empty() {
            return Err(ImageError::InvalidReference {
                input: input.to_string(),
                reason: "empty repository path".to_string(),
            });
        }

        if let Some(ref t) = tag
            && (t.is_empty() || t.contains('/')) {
                return Err(ImageError::InvalidReference {
                    input: input.to_string(),
                    reason: format!("invalid tag '{t}'"),
                });
            }

        let repository = if registry == DEFAULT_REGISTRY && !repository.contains('/') {
            format!("{DEFAULT_NAMESPACE}/{repository}")
        } else {
            repository
        };

        let tag = match (tag, &digest) {
            (Some(t), _) => Some(t),
            (None, None) => Some(DEFAULT_TAG.to_string()),
            (None, Some(_)) => None,
        };

        Ok(Self {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// Returns the HTTP host used when contacting this registry's `/v2/` endpoints.
    pub fn api_host(&self) -> &str {
        if self.registry.eq_ignore_ascii_case(DEFAULT_REGISTRY) {
            DOCKER_HUB_API_HOST
        } else {
            &self.registry
        }
    }

    /// Returns the OCI manifest reference segment (digest if set, otherwise tag).
    pub fn reference(&self) -> &str {
        if let Some(ref d) = self.digest {
            d.as_str()
        } else if let Some(ref t) = self.tag {
            t.as_str()
        } else {
            DEFAULT_TAG
        }
    }

    /// Returns the canonical `registry/repository[:tag][@digest]` string.
    pub fn canonical(&self) -> String {
        self.to_string()
    }

    /// Returns true if the registry host points to a loopback address.
    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.registry)
    }

    /// Returns a copy targeting a different registry host while keeping repository/tag/digest.
    pub fn with_registry(&self, registry: impl Into<String>) -> Self {
        Self {
            registry: registry.into(),
            repository: self.repository.clone(),
            tag: self.tag.clone(),
            digest: self.digest.clone(),
        }
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(ref tag) = self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(ref digest) = self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

impl FromStr for ImageRef {
    type Err = ImageError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

fn split_registry<'a>(name_and_tag: &'a str, original: &str) -> Result<(String, &'a str)> {
    // Handle bracketed IPv6 host like `[::1]:5000/repo:tag`.
    if name_and_tag.starts_with('[') {
        let Some((host, rest)) = name_and_tag.split_once('/') else {
            return Err(ImageError::InvalidReference {
                input: original.to_string(),
                reason: "missing repository path after IPv6 host".to_string(),
            });
        };
        return Ok((host.to_string(), rest));
    }

    let Some((first, rest)) = name_and_tag.split_once('/') else {
        return Ok((DEFAULT_REGISTRY.to_string(), name_and_tag));
    };

    if first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost") {
        let normalized = if first.eq_ignore_ascii_case("index.docker.io") {
            DEFAULT_REGISTRY.to_string()
        } else {
            first.to_ascii_lowercase()
        };
        Ok((normalized, rest))
    } else {
        Ok((DEFAULT_REGISTRY.to_string(), name_and_tag))
    }
}

/// Validates an OCI content digest (`sha256:<64 hex>` or `sha512:<128 hex>`).
pub fn validate_digest(digest: &str) -> Result<()> {
    let Some((algo, hex_part)) = digest.split_once(':') else {
        return Err(ImageError::InvalidDigest(digest.to_string()));
    };
    let expected_len = match algo {
        "sha256" => 64,
        "sha512" => 128,
        _ => return Err(ImageError::InvalidDigest(digest.to_string())),
    };
    if hex_part.len() != expected_len || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ImageError::InvalidDigest(digest.to_string()));
    }
    Ok(())
}

/// Strips port from a host string (handling `[::1]:5000` and `host:port`).
pub fn strip_port(host: &str) -> &str {
    let trimmed = host.trim();
    if let Some(after_open) = trimmed.strip_prefix('[')
        && let Some((ip, _)) = after_open.split_once(']') {
            return ip;
        }
    if trimmed.matches(':').count() == 1
        && let Some((h, port)) = trimmed.rsplit_once(':')
            && port.chars().all(|c| c.is_ascii_digit()) {
                return h;
            }
    trimmed
}

/// Returns true for `localhost`, `127.0.0.1`, `::1`, or `[::1]` (with optional port).
pub fn is_loopback_host(host: &str) -> bool {
    let bare = strip_port(host).to_ascii_lowercase();
    bare == "localhost"
        || bare == "127.0.0.1"
        || bare == "::1"
        || bare.starts_with("127.")
}

/// Normalized target platform (`os/architecture`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}

impl Platform {
    /// Creates a platform with normalized OS and architecture names.
    pub fn new(os: impl AsRef<str>, architecture: impl AsRef<str>) -> Self {
        Self {
            os: normalize_os(os.as_ref()),
            architecture: normalize_arch(architecture.as_ref()),
            variant: None,
        }
    }

    /// Returns the current host platform.
    pub fn host() -> Self {
        Self::new(std::env::consts::OS, std::env::consts::ARCH)
    }

    /// Parses strings like `linux/amd64`, `macos/arm64`, `darwin/aarch64`, or `windows/amd64`.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let mut parts = trimmed.split('/');
        let os = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ImageError::InvalidPlatform(input.to_string()))?;
        let arch = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ImageError::InvalidPlatform(input.to_string()))?;
        let variant = parts.next().filter(|s| !s.is_empty()).map(str::to_string);
        if parts.next().is_some() {
            return Err(ImageError::InvalidPlatform(input.to_string()));
        }
        Ok(Self {
            os: normalize_os(os),
            architecture: normalize_arch(arch),
            variant,
        })
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(ref v) = self.variant {
            write!(f, "/{v}")?;
        }
        Ok(())
    }
}

impl FromStr for Platform {
    type Err = ImageError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Normalizes OS names (`macos`/`osx` -> `darwin`, `win32`/`win` -> `windows`, `ohos` -> `openharmony`).
pub fn normalize_os(os: &str) -> String {
    match os.trim().to_ascii_lowercase().as_str() {
        "macos" | "darwin" | "osx" | "apple" => "darwin".to_string(),
        "win" | "win32" | "win64" | "windows" => "windows".to_string(),
        "linux" => "linux".to_string(),
        "android" => "android".to_string(),
        "openharmony" | "ohos" => "openharmony".to_string(),
        "ios" => "ios".to_string(),
        other => other.to_string(),
    }
}

/// Normalizes CPU architecture names (`x86_64`/`x64` -> `amd64`, `aarch64` -> `arm64`).
pub fn normalize_arch(arch: &str) -> String {
    match arch.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "x64" | "amd64" => "amd64".to_string(),
        "aarch64" | "arm64" | "arm64v8" => "arm64".to_string(),
        other => other.to_string(),
    }
}
