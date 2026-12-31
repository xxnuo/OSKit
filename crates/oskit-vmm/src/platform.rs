use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default translation block cache size (1 GiB) for cross-architecture MTTCG runs.
pub const DEFAULT_MTTCG_TB_SIZE_MIB: u32 = 1024;

/// Full Hyper-V enlightenments enabled automatically for Windows guests on x86_64.
pub const HYPERV_ENLIGHTENMENTS: &[&str] = &[
    "hv_relaxed",
    "hv_spinlocks=0x1fff",
    "hv_vapic",
    "hv_time",
    "hv_vpindex",
    "hv_runtime",
    "hv_synic",
    "hv_stimer",
    "hv_ipi",
    "hv_tlbflush",
    "hv_frequencies",
];

/// OpenCore & XNU Sequoia-validated migratable CPU baseline for `macos/amd64` guests.
pub const MACOS_AMD64_CPU_FEATURES: &str = "Skylake-Client-v4,vendor=GenuineIntel,vmx=off,vmware-cpuid-freq=on,-pdpe1gb,-hle,-rtm,+ssse3,+sse4.2,+popcnt,+avx,+avx2,+aes,+pclmulqdq,+fma,+bmi1,+bmi2,+movbe,+rdrand,+xsave,+xsaveopt,+xgetbv1";

/// Reduced-overhead MTTCG CPU flags when emulating `amd64`.
pub const MTTCG_AMD64_CPU_MODEL: &str = "max,l3-cache=off,-avx512f";

/// Reduced-overhead MTTCG CPU flags when emulating `arm64`.
pub const MTTCG_ARM64_CPU_MODEL: &str = "max,sve=off,sme=off,pauth=off";

/// Reduced-overhead MTTCG CPU flags for `macos/arm64` (`arm64e` ABI with zero-cost `pauth-null`).
pub const MTTCG_MACOS_ARM64_CPU_MODEL: &str = "max,sve=off,sme=off,pauth-null=on";

/// Maximum vCPU count under software MTTCG to avoid internal lock & TLB shootdown contention.
pub const MAX_MTTCG_VCPUS: u32 = 8;

/// Clamps vCPU count for software MTTCG runs (`1..=8`).
pub const fn clamp_tcg_vcpus(requested: u32) -> u32 {
    if requested == 0 {
        1
    } else if requested > MAX_MTTCG_VCPUS {
        MAX_MTTCG_VCPUS
    } else {
        requested
    }
}

/// Three-tier execution dispatch classification (`07-three-tier-dispatch-and-universal-macos-arm64.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTier {
    /// Tier 1: Same-architecture native hardware virtualization (`KVM` / `HVF` / `WHPX` / `AppleVz`).
    Tier1Native,
    /// Tier 2: Same-architecture 4KB Linux micro-VM + user-mode binary translator (`Rosetta 2` / `FEX` / `Rootstock-user`).
    Tier2UserspaceMicroVm,
    /// Tier 3: Cross-architecture full-system execution (`Rootstock` KVM hardware paging or `MTTCG` + `SharedRam`).
    Tier3FullSystem,
}

/// User-configurable execution tier selection policy (`--tier auto|1|2|3` or `io.oskit.tier`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierPolicy {
    #[default]
    Auto,
    Tier1,
    Tier2,
    Tier3,
}

impl TierPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Tier1 => "1",
            Self::Tier2 => "2",
            Self::Tier3 => "3",
        }
    }
}

impl fmt::Display for TierPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TierPolicy {
    type Err = PlatformError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "1" | "tier1" | "tier-1" | "tier_1" | "native" => Ok(Self::Tier1),
            "2" | "tier2" | "tier-2" | "tier_2" | "microvm" | "userspace" => Ok(Self::Tier2),
            "3" | "tier3" | "tier-3" | "tier_3" | "full" | "tcg" | "mttcg" => Ok(Self::Tier3),
            _ => Err(PlatformError::InvalidTierPolicy(s.to_string())),
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlatformError {
    #[error("unsupported host OS/architecture combination: {os}/{arch}")]
    UnsupportedHost { os: String, arch: String },

    #[error("unrecognized platform specifier '{0}'")]
    ParsePlatform(String),

    #[error("unrecognized execution tier policy '{0}' (expected auto, 1, 2, or 3)")]
    InvalidTierPolicy(String),

    #[error("execution tier '{tier}' is unsupported for host {host} running guest {guest}: {reason}")]
    TierUnsupported {
        host: HostPlatform,
        guest: GuestPlatform,
        tier: TierPolicy,
        reason: String,
    },

    #[error(
        "guest platform {guest} requires Apple Silicon host (darwin-arm64) Virtualization.framework (current host: {host}); pull or run '{fallback}' instead, or enable MacosArm64Policy::FallbackToMacosAmd64"
    )]
    MacosArm64RequiresAppleSilicon {
        host: HostPlatform,
        guest: GuestPlatform,
        fallback: GuestPlatform,
    },

    #[error("QEMU binary for target architecture '{arch}' not found (searched: {searched:?})")]
    QemuBinaryNotFound { arch: Arch, searched: Vec<String> },

    #[error("UEFI firmware for target architecture '{arch}' not found (searched: {searched:?})")]
    UefiFirmwareNotFound { arch: Arch, searched: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    Amd64,
    Arm64,
}

impl Arch {
    pub const fn oci_str(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    pub const fn qemu_suffix(self) -> &'static str {
        match self {
            Self::Amd64 => "x86_64",
            Self::Arm64 => "aarch64",
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.oci_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostOs {
    Linux,
    Windows,
    Darwin,
}

impl HostOs {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Darwin => "darwin",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestOs {
    Linux,
    Windows,
    Macos,
}

impl GuestOs {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Macos => "macos",
        }
    }

    pub const fn oci_os(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Macos => "darwin",
        }
    }
}

/// Six supported host platforms (`{linux, windows, darwin} × {amd64, arm64}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostPlatform {
    LinuxAmd64,
    LinuxArm64,
    WindowsAmd64,
    WindowsArm64,
    DarwinAmd64,
    DarwinArm64,
}

impl HostPlatform {
    pub const ALL: [Self; 6] = [
        Self::LinuxAmd64,
        Self::LinuxArm64,
        Self::WindowsAmd64,
        Self::WindowsArm64,
        Self::DarwinAmd64,
        Self::DarwinArm64,
    ];

    /// Detects the compile/runtime host platform.
    pub fn current() -> Result<Self, PlatformError> {
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        match (os, arch) {
            ("linux", "x86_64") => Ok(Self::LinuxAmd64),
            ("linux", "aarch64") => Ok(Self::LinuxArm64),
            ("windows", "x86_64") => Ok(Self::WindowsAmd64),
            ("windows", "aarch64") => Ok(Self::WindowsArm64),
            ("macos", "x86_64") => Ok(Self::DarwinAmd64),
            ("macos", "aarch64") => Ok(Self::DarwinArm64),
            _ => Err(PlatformError::UnsupportedHost {
                os: os.to_string(),
                arch: arch.to_string(),
            }),
        }
    }

    pub const fn os(self) -> HostOs {
        match self {
            Self::LinuxAmd64 | Self::LinuxArm64 => HostOs::Linux,
            Self::WindowsAmd64 | Self::WindowsArm64 => HostOs::Windows,
            Self::DarwinAmd64 | Self::DarwinArm64 => HostOs::Darwin,
        }
    }

    pub const fn arch(self) -> Arch {
        match self {
            Self::LinuxAmd64 | Self::WindowsAmd64 | Self::DarwinAmd64 => Arch::Amd64,
            Self::LinuxArm64 | Self::WindowsArm64 | Self::DarwinArm64 => Arch::Arm64,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "linux-amd64",
            Self::LinuxArm64 => "linux-arm64",
            Self::WindowsAmd64 => "windows-amd64",
            Self::WindowsArm64 => "windows-arm64",
            Self::DarwinAmd64 => "darwin-amd64",
            Self::DarwinArm64 => "darwin-arm64",
        }
    }
}

impl fmt::Display for HostPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HostPlatform {
    type Err = PlatformError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase().replace('/', "-");
        match norm.as_str() {
            "linux-amd64" | "linux-x86_64" => Ok(Self::LinuxAmd64),
            "linux-arm64" | "linux-aarch64" => Ok(Self::LinuxArm64),
            "windows-amd64" | "windows-x86_64" => Ok(Self::WindowsAmd64),
            "windows-arm64" | "windows-aarch64" => Ok(Self::WindowsArm64),
            "darwin-amd64" | "darwin-x86_64" | "macos-amd64" | "macos-x86_64" => {
                Ok(Self::DarwinAmd64)
            }
            "darwin-arm64" | "darwin-aarch64" | "macos-arm64" | "macos-aarch64" => {
                Ok(Self::DarwinArm64)
            }
            _ => Err(PlatformError::ParsePlatform(s.to_string())),
        }
    }
}

/// Six supported guest VM platforms (`{linux, windows, macos} × {amd64, arm64}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestPlatform {
    LinuxAmd64,
    LinuxArm64,
    WindowsAmd64,
    WindowsArm64,
    MacosAmd64,
    MacosArm64,
}

impl GuestPlatform {
    pub const ALL: [Self; 6] = [
        Self::LinuxAmd64,
        Self::LinuxArm64,
        Self::WindowsAmd64,
        Self::WindowsArm64,
        Self::MacosAmd64,
        Self::MacosArm64,
    ];

    pub const fn os(self) -> GuestOs {
        match self {
            Self::LinuxAmd64 | Self::LinuxArm64 => GuestOs::Linux,
            Self::WindowsAmd64 | Self::WindowsArm64 => GuestOs::Windows,
            Self::MacosAmd64 | Self::MacosArm64 => GuestOs::Macos,
        }
    }

    pub const fn arch(self) -> Arch {
        match self {
            Self::LinuxAmd64 | Self::WindowsAmd64 | Self::MacosAmd64 => Arch::Amd64,
            Self::LinuxArm64 | Self::WindowsArm64 | Self::MacosArm64 => Arch::Arm64,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "linux/amd64",
            Self::LinuxArm64 => "linux/arm64",
            Self::WindowsAmd64 => "windows/amd64",
            Self::WindowsArm64 => "windows/arm64",
            Self::MacosAmd64 => "macos/amd64",
            Self::MacosArm64 => "macos/arm64",
        }
    }

    pub const fn oci_platform(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "linux/amd64",
            Self::LinuxArm64 => "linux/arm64",
            Self::WindowsAmd64 => "windows/amd64",
            Self::WindowsArm64 => "windows/arm64",
            Self::MacosAmd64 => "darwin/amd64",
            Self::MacosArm64 => "darwin/arm64",
        }
    }

    /// Recommended default vCPU allocation (`min(4, max(1, host_cpus / 2))`).
    pub fn default_cpus(host_cpus: u32) -> u32 {
        let half = (host_cpus / 2).max(1);
        half.min(4)
    }

    /// Recommended default guest RAM in MiB (`4096` for Linux, `6144` for Windows/macOS).
    pub const fn default_memory_mib(self) -> u64 {
        match self.os() {
            GuestOs::Linux => 4096,
            GuestOs::Windows | GuestOs::Macos => 6144,
        }
    }
}

impl fmt::Display for GuestPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GuestPlatform {
    type Err = PlatformError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase().replace('-', "/");
        match norm.as_str() {
            "linux/amd64" | "linux/x86_64" => Ok(Self::LinuxAmd64),
            "linux/arm64" | "linux/aarch64" => Ok(Self::LinuxArm64),
            "windows/amd64" | "windows/x86_64" => Ok(Self::WindowsAmd64),
            "windows/arm64" | "windows/aarch64" => Ok(Self::WindowsArm64),
            "macos/amd64" | "macos/x86_64" | "darwin/amd64" | "darwin/x86_64" => {
                Ok(Self::MacosAmd64)
            }
            "macos/arm64" | "macos/aarch64" | "darwin/arm64" | "darwin/aarch64" => {
                Ok(Self::MacosArm64)
            }
            _ => Err(PlatformError::ParsePlatform(s.to_string())),
        }
    }
}

/// Resolution policy when requesting `macos/arm64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacosArm64Policy {
    /// Require Apple Silicon `Virtualization.framework` (`AppleVz`), returning an error on other hosts.
    #[default]
    Reject,
    /// Automatically substitute `macos/amd64` on non-`darwin-arm64` hosts and record a fallback note.
    FallbackToMacosAmd64,
    /// Run `macos/arm64` universally across all 6 hosts via QEMU 11.2 `-M vmapple` + `Ambrosia`
    /// (`HVF` on `darwin-arm64`, `KVM` on `linux-arm64`, `WHPX` on `windows-arm64`, `MTTCG` on `amd64`).
    UniversalVmapple,
    /// Same as [`Self::UniversalVmapple`], preferring `-accel rootstock` hardware-paged translation on `linux-amd64`.
    PreferRootstock,
}

/// Hardware hypervisor or software translation engine selected for a `(Host, Guest)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccelBackend {
    Kvm,
    Whpx { migration_on: bool },
    Hvf,
    AppleVz,
    Rootstock,
    Mttcg { tb_size_mib: u32 },
}

impl AccelBackend {
    pub const fn is_native(self) -> bool {
        !matches!(self, Self::Mttcg { .. } | Self::Rootstock)
    }

    pub const fn is_qemu(self) -> bool {
        !matches!(self, Self::AppleVz)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Whpx { .. } => "whpx",
            Self::Hvf => "hvf",
            Self::AppleVz => "apple-vz",
            Self::Rootstock => "rootstock",
            Self::Mttcg { .. } => "mttcg",
        }
    }

    /// Returns the QEMU `-accel` argument string for backends that take sub-options,
    /// or the bare accelerator name for `Kvm`/`Hvf`.
    pub fn qemu_accel_spec(self) -> Option<String> {
        match self {
            Self::Kvm => Some("kvm".to_string()),
            Self::Whpx { migration_on: true } => Some("whpx,migration=on".to_string()),
            Self::Whpx {
                migration_on: false,
            } => Some("whpx".to_string()),
            Self::Hvf => Some("hvf".to_string()),
            Self::AppleVz => None,
            Self::Rootstock => Some("rootstock".to_string()),
            Self::Mttcg { tb_size_mib } => {
                Some(format!("tcg,thread=multi,tb-size={tb_size_mib}"))
            }
        }
    }
}

/// Resolved execution plan for a `(HostPlatform, GuestPlatform)` pair in the 6×6 matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccelPlan {
    pub host: HostPlatform,
    pub requested_guest: GuestPlatform,
    pub effective_guest: GuestPlatform,
    pub backend: AccelBackend,
    pub cpu_arg: String,
    pub fallback_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_override: Option<ExecutionTier>,
}

impl AccelPlan {
    /// Resolves the 6×6 support matrix under the strict default policy (`MacosArm64Policy::Reject`).
    pub fn resolve(host: HostPlatform, guest: GuestPlatform) -> Result<Self, PlatformError> {
        Self::resolve_with_policy(host, guest, MacosArm64Policy::Reject)
    }

    /// Resolves the 6×6 support matrix with an explicit `macos/arm64` fallback policy.
    pub fn resolve_with_policy(
        host: HostPlatform,
        guest: GuestPlatform,
        policy: MacosArm64Policy,
    ) -> Result<Self, PlatformError> {
        let (effective_guest, fallback_note) = if guest == GuestPlatform::MacosArm64 {
            match policy {
                MacosArm64Policy::Reject => {
                    if host == HostPlatform::DarwinArm64 {
                        return Ok(Self {
                            host,
                            requested_guest: guest,
                            effective_guest: guest,
                            backend: AccelBackend::AppleVz,
                            cpu_arg: "apple-silicon-vz".to_string(),
                            fallback_note: None,
                            tier_override: None,
                        });
                    }
                    return Err(PlatformError::MacosArm64RequiresAppleSilicon {
                        host,
                        guest,
                        fallback: GuestPlatform::MacosAmd64,
                    });
                }
                MacosArm64Policy::FallbackToMacosAmd64 => {
                    if host == HostPlatform::DarwinArm64 {
                        return Ok(Self {
                            host,
                            requested_guest: guest,
                            effective_guest: guest,
                            backend: AccelBackend::AppleVz,
                            cpu_arg: "apple-silicon-vz".to_string(),
                            fallback_note: None,
                            tier_override: None,
                        });
                    }
                    (
                        GuestPlatform::MacosAmd64,
                        Some(format!(
                            "host {host} cannot run native AppleVz macos/arm64; automatically fell back to macos/amd64"
                        )),
                    )
                }
                MacosArm64Policy::UniversalVmapple => (guest, None),
                MacosArm64Policy::PreferRootstock => {
                    if host == HostPlatform::LinuxAmd64 {
                        return Ok(Self {
                            host,
                            requested_guest: guest,
                            effective_guest: guest,
                            backend: AccelBackend::Rootstock,
                            cpu_arg: "max".to_string(),
                            fallback_note: None,
                            tier_override: None,
                        });
                    }
                    (guest, None)
                }
            }
        } else {
            (guest, None)
        };

        let same_arch = host.arch() == effective_guest.arch();
        let backend = if same_arch {
            match host.os() {
                HostOs::Linux => AccelBackend::Kvm,
                HostOs::Windows => AccelBackend::Whpx { migration_on: true },
                HostOs::Darwin => AccelBackend::Hvf,
            }
        } else {
            AccelBackend::Mttcg {
                tb_size_mib: DEFAULT_MTTCG_TB_SIZE_MIB,
            }
        };

        let cpu_arg = build_cpu_arg(backend, effective_guest);
        Ok(Self {
            host,
            requested_guest: guest,
            effective_guest,
            backend,
            cpu_arg,
            fallback_note,
            tier_override: None,
        })
    }

    /// Resolves the 3-tier execution plan (`Tier1Native`, `Tier2UserspaceMicroVm`, or `Tier3FullSystem`)
    /// taking into account explicit `tier_policy` and whether the workload requires a full guest kernel.
    pub fn resolve_with_tier(
        host: HostPlatform,
        guest: GuestPlatform,
        macos_policy: MacosArm64Policy,
        tier_policy: TierPolicy,
        requires_full_kernel: bool,
    ) -> Result<Self, PlatformError> {
        match tier_policy {
            TierPolicy::Tier1 => {
                let plan = Self::resolve_with_policy(host, guest, macos_policy)?;
                if !plan.backend.is_native() {
                    return Err(PlatformError::TierUnsupported {
                        host,
                        guest,
                        tier: TierPolicy::Tier1,
                        reason: "Tier 1 native hardware virtualization requires matching host and guest CPU architectures".to_string(),
                    });
                }
                Ok(plan)
            }
            TierPolicy::Tier2 => {
                if guest.os() != GuestOs::Linux {
                    return Err(PlatformError::TierUnsupported {
                        host,
                        guest,
                        tier: TierPolicy::Tier2,
                        reason: "Tier 2 userspace translation micro-VM only supports Linux guests"
                            .to_string(),
                    });
                }
                if host.arch() == guest.arch() {
                    return Err(PlatformError::TierUnsupported {
                        host,
                        guest,
                        tier: TierPolicy::Tier2,
                        reason: "host and guest share the same CPU architecture; use Tier 1 native virtualization".to_string(),
                    });
                }
                Ok(Self::build_tier2_microvm_plan(host, guest))
            }
            TierPolicy::Tier3 => {
                let plan = Self::resolve_with_policy(host, guest, macos_policy)?;
                if !plan.backend.is_native() {
                    return Ok(plan);
                }
                // Explicit `--tier 3` on a same-architecture guest forces software MTTCG.
                let backend = AccelBackend::Mttcg {
                    tb_size_mib: DEFAULT_MTTCG_TB_SIZE_MIB,
                };
                let effective_guest = plan.effective_guest;
                let cpu_arg = build_cpu_arg(backend, effective_guest);
                Ok(Self {
                    host,
                    requested_guest: guest,
                    effective_guest,
                    backend,
                    cpu_arg,
                    fallback_note: plan.fallback_note,
                    tier_override: Some(ExecutionTier::Tier3FullSystem),
                })
            }
            TierPolicy::Auto => {
                if guest.os() == GuestOs::Linux
                    && host.arch() != guest.arch()
                    && !requires_full_kernel
                {
                    return Ok(Self::build_tier2_microvm_plan(host, guest));
                }
                Self::resolve_with_policy(host, guest, macos_policy)
            }
        }
    }

    fn build_tier2_microvm_plan(host: HostPlatform, requested_guest: GuestPlatform) -> Self {
        let effective_guest = match host.arch() {
            Arch::Amd64 => GuestPlatform::LinuxAmd64,
            Arch::Arm64 => GuestPlatform::LinuxArm64,
        };
        let backend = match host.os() {
            HostOs::Linux => AccelBackend::Kvm,
            HostOs::Windows => AccelBackend::Whpx { migration_on: true },
            HostOs::Darwin => AccelBackend::Hvf,
        };
        let cpu_arg = build_cpu_arg(backend, effective_guest);
        Self {
            host,
            requested_guest,
            effective_guest,
            backend,
            cpu_arg,
            fallback_note: None,
            tier_override: Some(ExecutionTier::Tier2UserspaceMicroVm),
        }
    }

    pub const fn is_native(&self) -> bool {
        self.backend.is_native()
    }

    pub const fn uses_apple_vz(&self) -> bool {
        matches!(self.backend, AccelBackend::AppleVz)
    }

    pub const fn execution_tier(&self) -> ExecutionTier {
        if let Some(tier) = self.tier_override {
            return tier;
        }
        match self.backend {
            AccelBackend::Kvm
            | AccelBackend::Whpx { .. }
            | AccelBackend::Hvf
            | AccelBackend::AppleVz => ExecutionTier::Tier1Native,
            AccelBackend::Rootstock | AccelBackend::Mttcg { .. } => ExecutionTier::Tier3FullSystem,
        }
    }
}

/// Normalizes vCPU core counts into an XNU-compatible SMP topology string
/// (`"{cores},sockets={sockets},dies=1,cores={per_socket},threads=1"`).
pub fn format_macos_smp_arg(requested: u32) -> String {
    let cores = match requested {
        0 => 2,
        1 => 1,
        n if n <= 64 && n % 2 == 1 => n - 1,
        other => other.min(64),
    };
    let (sockets, per_socket) = match cores {
        1 | 2 | 4 | 8 | 16 | 24 | 32 | 64 => (1, cores),
        n => {
            let ps = 1u32 << n.trailing_zeros();
            (n / ps, ps)
        }
    };
    format!("{cores},sockets={sockets},dies=1,cores={per_socket},threads=1")
}

#[cfg(target_os = "linux")]
fn macos_kvm_host_cpu_adjustments() -> String {
    let Ok(raw) = std::fs::read_to_string("/proc/cpuinfo") else {
        return String::new();
    };
    let mut is_amd = false;
    let mut flags = std::collections::HashSet::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim() {
                "vendor_id" if v.trim() == "AuthenticAMD" => is_amd = true,
                "flags" => {
                    for f in v.split_whitespace() {
                        flags.insert(f);
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    if flags.is_empty() || (!is_amd && flags.contains("tsc_deadline_timer")) {
        return String::new();
    }
    let mut extra = Vec::new();
    if !(flags.contains("spec_ctrl") || flags.contains("ibrs")) {
        extra.push("-spec-ctrl");
    }
    for (qemu_flag, linux_flag) in [
        ("pcid", "pcid"),
        ("invpcid", "invpcid"),
        ("tsc-deadline", "tsc_deadline_timer"),
        ("xsavec", "xsavec"),
        ("xsaves", "xsaves"),
    ] {
        if !flags.contains(linux_flag) {
            extra.push(match qemu_flag {
                "pcid" => "-pcid",
                "invpcid" => "-invpcid",
                "tsc-deadline" => "-tsc-deadline",
                "xsavec" => "-xsavec",
                _ => "-xsaves",
            });
        }
    }
    if extra.is_empty() {
        String::new()
    } else {
        format!(",{}", extra.join(","))
    }
}

fn build_cpu_arg(backend: AccelBackend, guest: GuestPlatform) -> String {
    let hv_suffix = HYPERV_ENLIGHTENMENTS.join(",");
    match (backend, guest) {
        // macOS amd64 guest always requires OpenCore/XNU-compatible Skylake-Client-v4 feature set.
        (AccelBackend::Hvf, GuestPlatform::MacosAmd64) => {
            format!("{MACOS_AMD64_CPU_FEATURES},-invtsc")
        }
        (AccelBackend::Mttcg { .. }, GuestPlatform::MacosAmd64) => {
            format!("{MACOS_AMD64_CPU_FEATURES},l3-cache=off,-avx512f")
        }
        (AccelBackend::Kvm, GuestPlatform::MacosAmd64) => {
            #[cfg(target_os = "linux")]
            {
                format!("{MACOS_AMD64_CPU_FEATURES}{}", macos_kvm_host_cpu_adjustments())
            }
            #[cfg(not(target_os = "linux"))]
            {
                MACOS_AMD64_CPU_FEATURES.to_string()
            }
        }
        (_, GuestPlatform::MacosAmd64) => MACOS_AMD64_CPU_FEATURES.to_string(),

        // Cross-architecture MTTCG reduced-overhead CPU models.
        (AccelBackend::Mttcg { .. }, GuestPlatform::LinuxAmd64) => {
            MTTCG_AMD64_CPU_MODEL.to_string()
        }
        (AccelBackend::Mttcg { .. }, GuestPlatform::WindowsAmd64) => {
            format!("{MTTCG_AMD64_CPU_MODEL},{hv_suffix}")
        }
        (AccelBackend::Mttcg { .. }, GuestPlatform::LinuxArm64 | GuestPlatform::WindowsArm64) => {
            MTTCG_ARM64_CPU_MODEL.to_string()
        }
        (AccelBackend::Mttcg { .. }, GuestPlatform::MacosArm64) => {
            MTTCG_MACOS_ARM64_CPU_MODEL.to_string()
        }
        (AccelBackend::Rootstock, _) => "max".to_string(),

        // Same-architecture native acceleration.
        (AccelBackend::Kvm, GuestPlatform::LinuxAmd64) => "host,migratable=on".to_string(),
        (AccelBackend::Kvm, GuestPlatform::WindowsAmd64) => {
            format!("host,migratable=on,{hv_suffix}")
        }
        (AccelBackend::Kvm, GuestPlatform::LinuxArm64 | GuestPlatform::MacosArm64) => {
            "host".to_string()
        }
        (AccelBackend::Kvm, GuestPlatform::WindowsArm64) => windows_arm64_kvm_cpu_arg(),

        (AccelBackend::Whpx { .. }, GuestPlatform::LinuxAmd64) => "host".to_string(),
        (AccelBackend::Whpx { .. }, GuestPlatform::WindowsAmd64) => {
            format!("host,{hv_suffix}")
        }
        (
            AccelBackend::Whpx { .. },
            GuestPlatform::LinuxArm64 | GuestPlatform::WindowsArm64 | GuestPlatform::MacosArm64,
        ) => "host".to_string(),

        (AccelBackend::Hvf, GuestPlatform::LinuxAmd64) => "host,-invtsc".to_string(),
        (AccelBackend::Hvf, GuestPlatform::WindowsAmd64) => {
            format!("host,-invtsc,{hv_suffix}")
        }
        (
            AccelBackend::Hvf,
            GuestPlatform::LinuxArm64 | GuestPlatform::WindowsArm64 | GuestPlatform::MacosArm64,
        ) => "host".to_string(),

        (AccelBackend::AppleVz, _) => "apple-silicon-vz".to_string(),
    }
}

fn windows_arm64_kvm_cpu_arg() -> String {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        // Windows 11 ARM64 NT context switch does not manage ARMv9 SVE Z0-Z31 vector state;
        // disable SVE exposure when the ARM64 KVM host advertises `sve` in `/proc/cpuinfo`.
        if let Ok(raw) = std::fs::read_to_string("/proc/cpuinfo")
            && raw.lines().any(|line| {
                line.split_once(':').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("Features")
                        && v.split_whitespace().any(|f| f == "sve")
                })
            })
        {
            return "host,sve=off".to_string();
        }
    }
    "host".to_string()
}
