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
    /// Tier 2: Same-architecture 4KB Linux micro-VM + user-mode binary translator (`Rosetta 2` / `FEX` / `Rootstock-user` / `Digitalis`).
    Tier2UserspaceMicroVm,
    /// Tier 3: Cross-architecture full-system execution (`Rootstock` KVM hardware paging or `MTTCG` + `SharedRam`).
    Tier3FullSystem,
    /// Out-of-process External Provider runtime (e.g. `oskit-provider-simctl` / `oskit-provider-idroid`).
    ExternalProvider,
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

    #[error(
        "mobile Linux kernel for architecture '{arch}' (`oskit-vmlinuz-mobile-{suffix}`) not found (searched: {searched:?}); build it with: ./kernel-custom/scripts/build-kernels.sh --variant mobile",
        suffix = arch.qemu_suffix()
    )]
    MobileKernelNotFound { arch: Arch, searched: Vec<String> },

    #[error(
        "guest platform {guest} on host {host} requires an out-of-process External Provider plugin (cannot be launched directly inside QEMU): {hint}"
    )]
    ExternalProviderRequired {
        host: HostPlatform,
        guest: GuestPlatform,
        hint: String,
    },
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
    Android,
    OpenHarmony,
    Ios,
}

impl GuestOs {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Android => "android",
            Self::OpenHarmony => "openharmony",
            Self::Ios => "ios",
        }
    }

    pub const fn oci_os(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Macos => "darwin",
            Self::Android => "android",
            Self::OpenHarmony => "openharmony",
            Self::Ios => "ios",
        }
    }

    /// Returns `true` for mobile operating systems (`Android`, `OpenHarmony`, `Ios`).
    pub const fn is_mobile(self) -> bool {
        matches!(self, Self::Android | Self::OpenHarmony | Self::Ios)
    }

    /// Returns `true` for mobile guests that run inside OSKit's `mobile` Linux 6.18 micro-VM.
    pub const fn uses_mobile_linux_kernel(self) -> bool {
        matches!(self, Self::Android | Self::OpenHarmony)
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

/// Supported guest platforms: 6 core desktop/server platforms (`{linux, windows, macos} × {amd64, arm64}`)
/// plus 6 mobile platforms (`android/{amd64,arm64}`, `openharmony/{arm64,amd64}`, `ios/{arm64,simulator}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestPlatform {
    LinuxAmd64,
    LinuxArm64,
    WindowsAmd64,
    WindowsArm64,
    MacosAmd64,
    MacosArm64,
    AndroidAmd64,
    AndroidArm64,
    OpenHarmonyArm64,
    OpenHarmonyAmd64,
    IosArm64,
    IosSimulator,
}

impl GuestPlatform {
    /// Core 6 desktop/server guest platforms (preserved unchanged for 6×6 matrix compatibility).
    pub const ALL: [Self; 6] = [
        Self::LinuxAmd64,
        Self::LinuxArm64,
        Self::WindowsAmd64,
        Self::WindowsArm64,
        Self::MacosAmd64,
        Self::MacosArm64,
    ];

    /// All 6 mobile guest platforms.
    pub const ALL_MOBILE: [Self; 6] = [
        Self::AndroidAmd64,
        Self::AndroidArm64,
        Self::OpenHarmonyArm64,
        Self::OpenHarmonyAmd64,
        Self::IosArm64,
        Self::IosSimulator,
    ];

    /// All 12 supported guest platforms (desktop/server + mobile).
    pub const ALL_WITH_MOBILE: [Self; 12] = [
        Self::LinuxAmd64,
        Self::LinuxArm64,
        Self::WindowsAmd64,
        Self::WindowsArm64,
        Self::MacosAmd64,
        Self::MacosArm64,
        Self::AndroidAmd64,
        Self::AndroidArm64,
        Self::OpenHarmonyArm64,
        Self::OpenHarmonyAmd64,
        Self::IosArm64,
        Self::IosSimulator,
    ];

    pub fn parse(s: &str) -> Result<Self, PlatformError> {
        s.parse()
    }

    pub const fn os(self) -> GuestOs {
        match self {
            Self::LinuxAmd64 | Self::LinuxArm64 => GuestOs::Linux,
            Self::WindowsAmd64 | Self::WindowsArm64 => GuestOs::Windows,
            Self::MacosAmd64 | Self::MacosArm64 => GuestOs::Macos,
            Self::AndroidAmd64 | Self::AndroidArm64 => GuestOs::Android,
            Self::OpenHarmonyArm64 | Self::OpenHarmonyAmd64 => GuestOs::OpenHarmony,
            Self::IosArm64 | Self::IosSimulator => GuestOs::Ios,
        }
    }

    pub const fn arch(self) -> Arch {
        match self {
            Self::LinuxAmd64
            | Self::WindowsAmd64
            | Self::MacosAmd64
            | Self::AndroidAmd64
            | Self::OpenHarmonyAmd64 => Arch::Amd64,
            Self::LinuxArm64
            | Self::WindowsArm64
            | Self::MacosArm64
            | Self::AndroidArm64
            | Self::OpenHarmonyArm64
            | Self::IosArm64
            | Self::IosSimulator => Arch::Arm64,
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
            Self::AndroidAmd64 => "android/amd64",
            Self::AndroidArm64 => "android/arm64",
            Self::OpenHarmonyArm64 => "openharmony/arm64",
            Self::OpenHarmonyAmd64 => "openharmony/amd64",
            Self::IosArm64 => "ios/arm64",
            Self::IosSimulator => "ios/simulator",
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
            Self::AndroidAmd64 => "android/amd64",
            Self::AndroidArm64 => "android/arm64",
            Self::OpenHarmonyArm64 => "openharmony/arm64",
            Self::OpenHarmonyAmd64 => "openharmony/amd64",
            Self::IosArm64 => "ios/arm64",
            Self::IosSimulator => "ios/simulator",
        }
    }

    /// Returns `true` if this guest platform must be managed via an out-of-process External Provider
    /// plugin (`ios/arm64`, `ios/simulator`) instead of launching directly inside QEMU.
    pub const fn requires_external_provider(self) -> bool {
        matches!(self, Self::IosArm64 | Self::IosSimulator)
    }

    /// Returns `true` for guests running inside a Linux kernel micro-VM (`Linux`, `Android`, `OpenHarmony`).
    pub const fn is_linux_family(self) -> bool {
        matches!(
            self.os(),
            GuestOs::Linux | GuestOs::Android | GuestOs::OpenHarmony
        )
    }

    /// Returns the `InitInstanceRequest::mobile_mode` string for in-tree mobile Linux guests.
    pub const fn mobile_mode(self) -> Option<&'static str> {
        match self.os() {
            GuestOs::Android => Some("android"),
            GuestOs::OpenHarmony => Some("openharmony"),
            _ => None,
        }
    }

    /// Recommended default vCPU allocation (`min(4, max(1, host_cpus / 2))`).
    pub fn default_cpus(host_cpus: u32) -> u32 {
        let half = (host_cpus / 2).max(1);
        half.min(4)
    }

    /// Recommended default guest RAM in MiB (`4096` for Linux and mobile OSes, `6144` for Windows/macOS).
    pub const fn default_memory_mib(self) -> u64 {
        match self.os() {
            GuestOs::Linux | GuestOs::Android | GuestOs::OpenHarmony | GuestOs::Ios => 4096,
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
            "android/amd64" | "android/x86_64" => Ok(Self::AndroidAmd64),
            "android/arm64" | "android/aarch64" => Ok(Self::AndroidArm64),
            "openharmony/arm64" | "openharmony/aarch64" | "ohos/arm64" | "ohos/aarch64" => {
                Ok(Self::OpenHarmonyArm64)
            }
            "openharmony/amd64" | "openharmony/x86_64" | "ohos/amd64" | "ohos/x86_64" => {
                Ok(Self::OpenHarmonyAmd64)
            }
            "ios/arm64" | "ios/aarch64" => Ok(Self::IosArm64),
            "ios/simulator" | "ios/sim" => Ok(Self::IosSimulator),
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

/// Hardware hypervisor, software translation engine, or out-of-process external provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccelBackend {
    Kvm,
    Whpx { migration_on: bool },
    Hvf,
    AppleVz,
    Rootstock,
    Mttcg { tb_size_mib: u32 },
    ExternalProvider,
}

impl AccelBackend {
    pub const fn is_native(self) -> bool {
        !matches!(
            self,
            Self::Mttcg { .. } | Self::Rootstock | Self::ExternalProvider
        )
    }

    pub const fn is_qemu(self) -> bool {
        !matches!(self, Self::AppleVz | Self::ExternalProvider)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Whpx { .. } => "whpx",
            Self::Hvf => "hvf",
            Self::AppleVz => "apple-vz",
            Self::Rootstock => "rootstock",
            Self::Mttcg { .. } => "mttcg",
            Self::ExternalProvider => "external-provider",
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
            Self::AppleVz | Self::ExternalProvider => None,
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

    /// Resolves the host/guest support matrix with an explicit `macos/arm64` fallback policy.
    pub fn resolve_with_policy(
        host: HostPlatform,
        guest: GuestPlatform,
        policy: MacosArm64Policy,
    ) -> Result<Self, PlatformError> {
        if guest.requires_external_provider() {
            let hint = match guest {
                GuestPlatform::IosSimulator => {
                    "install an external provider such as `oskit-provider-simctl` (macOS Xcode CoreSimulator)"
                }
                GuestPlatform::IosArm64 => {
                    "install an out-of-process arm64 provider such as `oskit-provider-idroid` (GPL-3.0 external repo)"
                }
                _ => "install a compatible `oskit-provider-*` plugin",
            };
            return Ok(Self {
                host,
                requested_guest: guest,
                effective_guest: guest,
                backend: AccelBackend::ExternalProvider,
                cpu_arg: "external-provider".to_string(),
                fallback_note: Some(hint.to_string()),
                tier_override: Some(ExecutionTier::ExternalProvider),
            });
        }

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

    /// Resolves the 3-tier execution plan (`Tier1Native`, `Tier2UserspaceMicroVm`, `Tier3FullSystem`,
    /// or `ExternalProvider`) taking into account explicit `tier_policy` and whether the workload
    /// requires a full guest kernel.
    pub fn resolve_with_tier(
        host: HostPlatform,
        guest: GuestPlatform,
        macos_policy: MacosArm64Policy,
        tier_policy: TierPolicy,
        requires_full_kernel: bool,
    ) -> Result<Self, PlatformError> {
        if guest.requires_external_provider() {
            return match tier_policy {
                TierPolicy::Auto => Self::resolve_with_policy(host, guest, macos_policy),
                explicit => Err(PlatformError::TierUnsupported {
                    host,
                    guest,
                    tier: explicit,
                    reason: format!(
                        "guest platform '{guest}' is routed via an out-of-process External Provider plugin, not QEMU Tier {}",
                        explicit.as_str()
                    ),
                }),
            };
        }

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
                if !guest.is_linux_family() {
                    return Err(PlatformError::TierUnsupported {
                        host,
                        guest,
                        tier: TierPolicy::Tier2,
                        reason: "Tier 2 userspace translation micro-VM only supports Linux, Android, and OpenHarmony guests"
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
                if guest.is_linux_family()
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
        let (effective_guest, fallback_note) = match (requested_guest.os(), host.arch()) {
            (GuestOs::Android, Arch::Amd64) => (
                GuestPlatform::AndroidAmd64,
                Some(
                    "cross-arch android/arm64 routed to same-arch android/amd64 mobile micro-VM (Tier 2 Digitalis NativeBridge)"
                        .to_string(),
                ),
            ),
            (GuestOs::Android, Arch::Arm64) => (
                GuestPlatform::AndroidArm64,
                Some(
                    "cross-arch android/amd64 routed to same-arch android/arm64 mobile micro-VM (Tier 2)"
                        .to_string(),
                ),
            ),
            (GuestOs::OpenHarmony, Arch::Amd64) => (
                GuestPlatform::OpenHarmonyAmd64,
                Some(
                    "cross-arch openharmony/arm64 routed to same-arch openharmony/amd64 mobile micro-VM (Tier 2)"
                        .to_string(),
                ),
            ),
            (GuestOs::OpenHarmony, Arch::Arm64) => (
                GuestPlatform::OpenHarmonyArm64,
                Some(
                    "cross-arch openharmony/amd64 routed to same-arch openharmony/arm64 mobile micro-VM (Tier 2)"
                        .to_string(),
                ),
            ),
            (_, Arch::Amd64) => (GuestPlatform::LinuxAmd64, None),
            (_, Arch::Arm64) => (GuestPlatform::LinuxArm64, None),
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
            fallback_note,
            tier_override: Some(ExecutionTier::Tier2UserspaceMicroVm),
        }
    }

    pub const fn is_native(&self) -> bool {
        self.backend.is_native()
    }

    pub const fn uses_apple_vz(&self) -> bool {
        matches!(self.backend, AccelBackend::AppleVz)
    }

    pub const fn uses_external_provider(&self) -> bool {
        matches!(self.backend, AccelBackend::ExternalProvider)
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
            AccelBackend::ExternalProvider => ExecutionTier::ExternalProvider,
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
        (
            AccelBackend::Mttcg { .. },
            GuestPlatform::LinuxAmd64
            | GuestPlatform::AndroidAmd64
            | GuestPlatform::OpenHarmonyAmd64,
        ) => MTTCG_AMD64_CPU_MODEL.to_string(),
        (AccelBackend::Mttcg { .. }, GuestPlatform::WindowsAmd64) => {
            format!("{MTTCG_AMD64_CPU_MODEL},{hv_suffix}")
        }
        (
            AccelBackend::Mttcg { .. },
            GuestPlatform::LinuxArm64
            | GuestPlatform::WindowsArm64
            | GuestPlatform::AndroidArm64
            | GuestPlatform::OpenHarmonyArm64
            | GuestPlatform::IosArm64
            | GuestPlatform::IosSimulator,
        ) => MTTCG_ARM64_CPU_MODEL.to_string(),
        (AccelBackend::Mttcg { .. }, GuestPlatform::MacosArm64) => {
            MTTCG_MACOS_ARM64_CPU_MODEL.to_string()
        }
        (AccelBackend::Rootstock, _) => "max".to_string(),

        // Same-architecture native acceleration.
        (
            AccelBackend::Kvm,
            GuestPlatform::LinuxAmd64
            | GuestPlatform::AndroidAmd64
            | GuestPlatform::OpenHarmonyAmd64,
        ) => "host,migratable=on".to_string(),
        (AccelBackend::Kvm, GuestPlatform::WindowsAmd64) => {
            format!("host,migratable=on,{hv_suffix}")
        }
        (
            AccelBackend::Kvm,
            GuestPlatform::LinuxArm64
            | GuestPlatform::MacosArm64
            | GuestPlatform::AndroidArm64
            | GuestPlatform::OpenHarmonyArm64
            | GuestPlatform::IosArm64
            | GuestPlatform::IosSimulator,
        ) => "host".to_string(),
        (AccelBackend::Kvm, GuestPlatform::WindowsArm64) => windows_arm64_kvm_cpu_arg(),

        (
            AccelBackend::Whpx { .. },
            GuestPlatform::LinuxAmd64
            | GuestPlatform::AndroidAmd64
            | GuestPlatform::OpenHarmonyAmd64,
        ) => "host".to_string(),
        (AccelBackend::Whpx { .. }, GuestPlatform::WindowsAmd64) => {
            format!("host,{hv_suffix}")
        }
        (
            AccelBackend::Whpx { .. },
            GuestPlatform::LinuxArm64
            | GuestPlatform::WindowsArm64
            | GuestPlatform::MacosArm64
            | GuestPlatform::AndroidArm64
            | GuestPlatform::OpenHarmonyArm64
            | GuestPlatform::IosArm64
            | GuestPlatform::IosSimulator,
        ) => "host".to_string(),

        (
            AccelBackend::Hvf,
            GuestPlatform::LinuxAmd64
            | GuestPlatform::AndroidAmd64
            | GuestPlatform::OpenHarmonyAmd64,
        ) => "host,-invtsc".to_string(),
        (AccelBackend::Hvf, GuestPlatform::WindowsAmd64) => {
            format!("host,-invtsc,{hv_suffix}")
        }
        (
            AccelBackend::Hvf,
            GuestPlatform::LinuxArm64
            | GuestPlatform::WindowsArm64
            | GuestPlatform::MacosArm64
            | GuestPlatform::AndroidArm64
            | GuestPlatform::OpenHarmonyArm64
            | GuestPlatform::IosArm64
            | GuestPlatform::IosSimulator,
        ) => "host".to_string(),

        (AccelBackend::AppleVz, _) => "apple-silicon-vz".to_string(),
        (AccelBackend::ExternalProvider, _) => "external-provider".to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_guest_platforms_parse_display_and_metadata() {
        let cases = [
            (
                "android/amd64",
                GuestPlatform::AndroidAmd64,
                GuestOs::Android,
                Arch::Amd64,
                "android",
                false,
                Some("android"),
            ),
            (
                "android/arm64",
                GuestPlatform::AndroidArm64,
                GuestOs::Android,
                Arch::Arm64,
                "android",
                false,
                Some("android"),
            ),
            (
                "openharmony/arm64",
                GuestPlatform::OpenHarmonyArm64,
                GuestOs::OpenHarmony,
                Arch::Arm64,
                "openharmony",
                false,
                Some("openharmony"),
            ),
            (
                "openharmony/amd64",
                GuestPlatform::OpenHarmonyAmd64,
                GuestOs::OpenHarmony,
                Arch::Amd64,
                "openharmony",
                false,
                Some("openharmony"),
            ),
            (
                "ios/arm64",
                GuestPlatform::IosArm64,
                GuestOs::Ios,
                Arch::Arm64,
                "ios",
                true,
                None,
            ),
            (
                "ios/simulator",
                GuestPlatform::IosSimulator,
                GuestOs::Ios,
                Arch::Arm64,
                "ios",
                true,
                None,
            ),
        ];

        for (raw, expected, os, arch, os_str, ext_provider, mobile_mode) in cases {
            let parsed = GuestPlatform::parse(raw).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
            assert_eq!(parsed.os(), os);
            assert_eq!(parsed.os().as_str(), os_str);
            assert_eq!(parsed.arch(), arch);
            assert_eq!(parsed.default_memory_mib(), 4096);
            assert_eq!(parsed.requires_external_provider(), ext_provider);
            assert_eq!(parsed.mobile_mode(), mobile_mode);
        }

        // Aliases
        assert_eq!(
            GuestPlatform::parse("android-x86_64").unwrap(),
            GuestPlatform::AndroidAmd64
        );
        assert_eq!(
            GuestPlatform::parse("android/aarch64").unwrap(),
            GuestPlatform::AndroidArm64
        );
        assert_eq!(
            GuestPlatform::parse("ohos/arm64").unwrap(),
            GuestPlatform::OpenHarmonyArm64
        );
        assert_eq!(
            GuestPlatform::parse("ios/sim").unwrap(),
            GuestPlatform::IosSimulator
        );
    }

    #[test]
    fn mobile_three_tier_and_external_provider_dispatch() {
        // 1. Same-arch Android & OpenHarmony -> Tier 1 Native HV.
        let and_native = AccelPlan::resolve_with_tier(
            HostPlatform::LinuxAmd64,
            GuestPlatform::AndroidAmd64,
            MacosArm64Policy::Reject,
            TierPolicy::Auto,
            false,
        )
        .unwrap();
        assert_eq!(and_native.backend, AccelBackend::Kvm);
        assert_eq!(and_native.execution_tier(), ExecutionTier::Tier1Native);
        assert_eq!(and_native.effective_guest, GuestPlatform::AndroidAmd64);

        let ohos_native = AccelPlan::resolve_with_tier(
            HostPlatform::DarwinArm64,
            GuestPlatform::OpenHarmonyArm64,
            MacosArm64Policy::Reject,
            TierPolicy::Auto,
            false,
        )
        .unwrap();
        assert_eq!(ohos_native.backend, AccelBackend::Hvf);
        assert_eq!(ohos_native.execution_tier(), ExecutionTier::Tier1Native);
        assert_eq!(ohos_native.effective_guest, GuestPlatform::OpenHarmonyArm64);

        // 2. Cross-arch `android/arm64` on `amd64` host under Auto / Tier2 -> Tier 2 same-arch
        //    `android/amd64` mobile micro-VM (Digitalis NativeBridge route).
        for policy in [TierPolicy::Auto, TierPolicy::Tier2] {
            let plan = AccelPlan::resolve_with_tier(
                HostPlatform::LinuxAmd64,
                GuestPlatform::AndroidArm64,
                MacosArm64Policy::Reject,
                policy,
                false,
            )
            .unwrap();
            assert_eq!(plan.requested_guest, GuestPlatform::AndroidArm64);
            assert_eq!(plan.effective_guest, GuestPlatform::AndroidAmd64);
            assert_eq!(plan.backend, AccelBackend::Kvm);
            assert_eq!(plan.execution_tier(), ExecutionTier::Tier2UserspaceMicroVm);
        }

        // 3. `openharmony/arm64` on `amd64` host -> Tier 2 under Auto (normal) and Tier 3 when
        //    full guest kernel is required or explicit Tier3.
        let ohos_t2 = AccelPlan::resolve_with_tier(
            HostPlatform::LinuxAmd64,
            GuestPlatform::OpenHarmonyArm64,
            MacosArm64Policy::Reject,
            TierPolicy::Auto,
            false,
        )
        .unwrap();
        assert_eq!(ohos_t2.execution_tier(), ExecutionTier::Tier2UserspaceMicroVm);
        assert_eq!(ohos_t2.effective_guest, GuestPlatform::OpenHarmonyAmd64);

        let ohos_t3 = AccelPlan::resolve_with_tier(
            HostPlatform::LinuxAmd64,
            GuestPlatform::OpenHarmonyArm64,
            MacosArm64Policy::Reject,
            TierPolicy::Auto,
            true,
        )
        .unwrap();
        assert_eq!(ohos_t3.execution_tier(), ExecutionTier::Tier3FullSystem);
        assert_eq!(ohos_t3.effective_guest, GuestPlatform::OpenHarmonyArm64);
        assert!(matches!(ohos_t3.backend, AccelBackend::Mttcg { .. }));

        // 4. `ios/arm64` and `ios/simulator` -> ExternalProvider (never QEMU).
        for ios_guest in [GuestPlatform::IosArm64, GuestPlatform::IosSimulator] {
            let plan = AccelPlan::resolve(HostPlatform::DarwinArm64, ios_guest).unwrap();
            assert!(plan.uses_external_provider());
            assert!(!plan.backend.is_qemu());
            assert_eq!(plan.execution_tier(), ExecutionTier::ExternalProvider);

            // Explicit QEMU tiers must be rejected for iOS.
            assert!(
                AccelPlan::resolve_with_tier(
                    HostPlatform::LinuxAmd64,
                    ios_guest,
                    MacosArm64Policy::Reject,
                    TierPolicy::Tier1,
                    false,
                )
                .is_err()
            );
        }
    }
}
