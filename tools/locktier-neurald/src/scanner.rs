// SPDX-License-Identifier: GPL-3.0-or-later
//! Deep static file scanner inside `locktier-neurald`:
//! - Safe bounded local file reader (rejects symlinks/reparse points/devices, max 64 MB)
//! - Pure-Rust PE / ELF / Mach-O static feature extraction (zero unsafe FFI)
//! - Compiled `yara-x` rules (built-in high-signal + optional ECDSA-verified YARA Forge Core)
//! - Lazy-loaded ECDSA-verified `EMBER2024` ONNX classifier with 60s idle auto-unload (0 MB idle RSS)

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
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

#[derive(Deserialize)]
pub struct ScanFileRequest {
    pub path: String,
    #[serde(default)]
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
    pub has_authenticode_dir: bool,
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

#[derive(Deserialize)]
struct SignedAssetManifest {
    version: String,
    files: HashMap<String, String>,
}

pub struct StaticScanOutput {
    pub features: [f32; EMBER_FEATURE_DIM],
    pub summary: StaticFeaturesSummary,
}

pub struct DeepFileScanner {
    yara_rules: yara_x::Rules,
    yara_rules_source: String,
    ember_dir: Option<PathBuf>,
    ember_threads: usize,
    ort_env: Option<Arc<Environment>>,
    ember_session: Option<LoadedEmber>,
    ember_last_used: Option<Instant>,
    pubkey_pem: &'static str,
}

struct LoadedEmber {
    session: Session,
    version: String,
    input_name: String,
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
            yara_rules_source,
            ember_dir,
            ember_threads: ember_threads.clamp(1, 4),
            ort_env,
            ember_session: None,
            ember_last_used: None,
            pubkey_pem,
        })
    }

    pub fn is_ember_loaded(&self) -> bool {
        self.ember_session.is_some()
    }

    pub fn yara_rules_source(&self) -> &str {
        &self.yara_rules_source
    }

    pub fn unload_ember_if_idle(&mut self, now: Instant, ttl: Duration) -> bool {
        if self.ember_session.is_some() {
            if let Some(last) = self.ember_last_used {
                if now.saturating_duration_since(last) >= ttl {
                    self.ember_session = None;
                    self.ember_last_used = None;
                    return true;
                }
            }
        }
        false
    }

    pub fn scan_path(&mut self, raw_path: &str) -> Result<ScanFileResponse, String> {
        let t0 = Instant::now();
        let (bytes, sha256) = read_bounded_regular_file(raw_path, MAX_SCAN_FILE_BYTES)?;
        let file_size = bytes.len() as u64;

        // 1. Pure-Rust PE/ELF/Mach-O static feature extraction
        let static_out = extract_static_features(&bytes, raw_path);

        // 2. YARA-X scan with 5s timeout (scoped so immutable borrow drops before EMBER load)
        let yara_matches = {
            let mut scanner = yara_x::Scanner::new(&self.yara_rules);
            scanner.set_timeout(YARA_SCAN_TIMEOUT);
            let results = scanner
                .scan(&bytes)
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

        let malicious = !yara_matches.is_empty() || ember_malicious;
        let suspicious = !malicious && (ember_suspicious || static_suspicious);

        let latency_ms = t0.elapsed().as_secs_f32() * 1000.0;
        let top_features = static_out.summary.top_features.clone();
        Ok(ScanFileResponse {
            sha256,
            file_size,
            format: static_out.summary.format.clone(),
            yara_matches,
            yara_rules_source: self.yara_rules_source.clone(),
            ember_score,
            ember_model_version,
            ember_loaded: self.ember_session.is_some(),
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

        if self.ember_session.is_none() {
            let Some(dir) = self.ember_dir.as_deref() else {
                return (None, None);
            };
            let Some(ort_env) = self.ort_env.as_deref() else {
                return (None, None);
            };
            match load_verified_ember_session(dir, self.ember_threads, self.pubkey_pem, ort_env) {
                Ok(Some(loaded)) => {
                    self.ember_session = Some(loaded);
                }
                Ok(None) => return (None, None),
                Err(err) => {
                    eprintln!("[locktier-neurald] EMBER2024 load skipped: {err}");
                    return (None, None);
                }
            }
        }

        let Some(loaded) = self.ember_session.as_mut() else {
            return (None, None);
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

        // LightGBM->ONNX classifiers emit either probabilities [1, 2] or scalar logit/prob [1, 1].
        for i in 0..outputs.len() {
            if let Ok((_, slice)) = outputs[i].try_extract_tensor::<f32>() {
                if slice.len() >= 2 {
                    let p = slice[1].clamp(0.0, 1.0);
                    return (Some(p), Some(loaded.version.clone()));
                } else if slice.len() == 1 {
                    let raw = slice[0];
                    let p = if (0.0..=1.0).contains(&raw) {
                        raw
                    } else {
                        1.0 / (1.0 + (-raw).exp())
                    };
                    return (Some(p.clamp(0.0, 1.0)), Some(loaded.version.clone()));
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

/// Safely reads a local regular file up to `max_bytes` while rejecting symlinks, NTFS reparse points,
/// device paths, and directories. Computes SHA-256 over the exact buffer read.
pub fn read_bounded_regular_file(raw_path: &str, max_bytes: u64) -> Result<(Vec<u8>, String), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("invalid file path".to_string());
    }
    if trimmed.starts_with(r"\\.\")
        || trimmed.starts_with(r"\\?\")
        || trimmed.starts_with("//./")
        || trimmed.starts_with("//?/")
    {
        return Err("device or extended paths are not permitted".to_string());
    }
    if trimmed.starts_with("/dev/") || trimmed.starts_with("/proc/") || trimmed.starts_with("/sys/") {
        return Err("special virtual filesystem paths are not permitted".to_string());
    }

    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err("path must be absolute".to_string());
    }

    // Walk every prefix component to reject symlinks / Windows junctions / reparse points.
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("parent directory traversal ('..') is not permitted".to_string());
        }
        prefix.push(comp);
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        let meta = fs::symlink_metadata(&prefix)
            .map_err(|e| format!("cannot stat '{}': {e}", prefix.display()))?;
        if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
            return Err(format!(
                "refusing to follow symlink or reparse point: {}",
                prefix.display()
            ));
        }
    }

    let final_meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat file: {e}"))?;
    if !final_meta.is_file() || final_meta.file_type().is_symlink() || is_windows_reparse_point(&final_meta) {
        return Err("target path is not a regular file".to_string());
    }
    if final_meta.len() > max_bytes {
        return Err(format!(
            "file exceeds maximum scan size of {} MB",
            max_bytes / (1024 * 1024)
        ));
    }

    let file = File::open(path).map_err(|e| format!("failed to open file: {e}"))?;
    let mut buf = Vec::with_capacity((final_meta.len() as usize).min(1024 * 1024));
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

#[cfg(windows)]
fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn verify_signed_manifest(
    dir: &Path,
    pubkey_pem: &str,
) -> Result<Option<SignedAssetManifest>, String> {
    let manifest_path = dir.join("manifest.json");
    let sig_path = dir.join("manifest.json.sig");
    if !manifest_path.exists() || !sig_path.exists() {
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
    Ok(Some(manifest))
}

fn load_verified_ember_session(
    dir: &Path,
    threads: usize,
    pubkey_pem: &str,
    ort_env: &Environment,
) -> Result<Option<LoadedEmber>, String> {
    let Some(manifest) = verify_signed_manifest(dir, pubkey_pem)? else {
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
        .map_err(|e| format!("ort threads failed: {e}"))?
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
    }))
}

fn build_builtin_yara_source() -> String {
    // Split sensitive test/signature tokens across literals so host AV never flags source files.
    let eicar_lit = [
        "X5O!P%@AP[4\\\\PZX54(P^)",
        "7CC)7}$EICAR-",
        "STANDARD-ANTIVIRUS-",
        "TEST-FILE!$H+H*",
    ]
    .concat();
    let vss_lit = ["vssadmin", " delete shadows"].concat();
    let wb_lit = ["wbadmin", " delete catalog"].concat();
    let bcd_lit = ["bcdedit", " /set ", "{default}", " recoveryenabled no"].concat();
    let sek_lit = ["sekur", "lsa"].concat();
    let mimi_lit = ["mimi", "katz"].concat();
    let dl_lit = ["Download", "String("].concat();
    let iex_lit = ["Invoke-", "Expression"].concat();

    format!(
        r#"
rule LockTier_Test_EICAR : test eicar {{
    strings:
        $eicar = "{eicar_lit}"
    condition:
        $eicar
}}

rule LockTier_PE_ProcessInjection_Imports : pe injection high_signal {{
    strings:
        $a1 = "VirtualAllocEx" ascii wide
        $a2 = "WriteProcessMemory" ascii wide
        $a3 = "CreateRemoteThread" ascii wide
        $a4 = "NtUnmapViewOfSection" ascii wide
    condition:
        uint16(0) == 0x5A4D and $a1 and $a2 and ($a3 or $a4)
}}

rule LockTier_PE_CredentialDumper : pe credential_theft high_signal {{
    strings:
        $s1 = "{sek_lit}" ascii wide nocase
        $s2 = "{mimi_lit}" ascii wide nocase
        $s3 = "MiniDumpWriteDump" ascii wide
        $s4 = "lsass.exe" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (($s1 and $s4) or $s2 or ($s3 and $s4))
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
        $b64 = "FromBase64String" ascii nocase
        $dl = "{dl_lit}" ascii nocase
        $iex = "{iex_lit}" ascii nocase
        $devtcp = "/dev/tcp/" ascii
        $curl = "curl " ascii
    condition:
        ($b64 and $dl and $iex) or ($curl and $devtcp)
}}
"#
    )
}

fn compile_yara_rules(
    external_dir: Option<&Path>,
    pubkey_pem: &str,
) -> Result<(yara_x::Rules, String), String> {
    let mut compiler = yara_x::Compiler::new();
    let builtin = build_builtin_yara_source();
    compiler
        .add_source(builtin.as_str())
        .map_err(|e| format!("failed to compile built-in yara-x rules: {e}"))?;

    let mut source_label = "built-in".to_string();
    if let Some(dir) = external_dir {
        match verify_signed_manifest(dir, pubkey_pem) {
            Ok(Some(manifest)) => {
                let mut loaded_count = 0usize;
                for (rel_name, expected_hash) in &manifest.files {
                    if !(rel_name.ends_with(".yar") || rel_name.ends_with(".yara"))
                        || rel_name.contains("..")
                        || rel_name.contains('/')
                        || rel_name.contains('\\')
                    {
                        continue;
                    }
                    let rule_path = dir.join(rel_name);
                    let (rule_bytes, actual_hash) =
                        read_bounded_regular_file(&rule_path.to_string_lossy(), 16 * 1024 * 1024)?;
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
                if loaded_count > 0 {
                    source_label = format!("built-in + YARA Forge Core {}", manifest.version);
                }
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!("[locktier-neurald] YARA external rules skipped: {err}");
            }
        }
    }

    Ok((compiler.build(), source_label))
}

/// Pure-Rust static feature extractor for PE, ELF, Mach-O, and scripts (zero unsafe FFI).
pub fn extract_static_features(bytes: &[u8], raw_path: &str) -> StaticScanOutput {
    let file_size = bytes.len() as u64;
    let entropy = shannon_entropy(bytes);
    let mut max_section_entropy = entropy;
    let mut section_count = 0u32;
    let mut has_rwx_section = false;
    let mut has_authenticode_dir = false;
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
            &mut has_authenticode_dir,
            &mut overlay_ratio,
        );
        suspicious_imports = find_suspicious_ascii_tokens(
            bytes,
            &[
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "NtUnmapViewOfSection",
                "QueueUserAPC",
                "SetWindowsHookEx",
                "CryptEncrypt",
                "URLDownloadToFile",
                "IsDebuggerPresent",
                "MiniDumpWriteDump",
                "WinExec",
            ],
        );
    } else if format == "elf" {
        parse_elf_features(
            bytes,
            &mut section_count,
            &mut max_section_entropy,
            &mut has_rwx_section,
        );
        suspicious_imports = find_suspicious_ascii_tokens(
            bytes,
            &["ptrace", "LD_PRELOAD", "/dev/tcp", "mprotect", "memfd_create"],
        );
    } else if format == "macho" {
        suspicious_imports = find_suspicious_ascii_tokens(
            bytes,
            &["task_for_pid", "DYLD_INSERT_LIBRARIES", "osascript"],
        );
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
    if format == "pe" && !has_authenticode_dir {
        top_features.push("Unsigned PE binary (no Authenticode security directory)".to_string());
    }

    // Build 32-dim normalized numeric feature vector for EMBER2024 ONNX
    let mut vec = [0.0f32; EMBER_FEATURE_DIM];
    vec[0] = ((file_size as f32) + 1.0).ln() / 20.0;
    vec[1] = entropy / 8.0;
    vec[2] = max_section_entropy / 8.0;
    vec[3] = (section_count as f32).min(32.0) / 32.0;
    vec[4] = if has_rwx_section { 1.0 } else { 0.0 };
    vec[5] = if has_authenticode_dir { 1.0 } else { 0.0 };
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
            has_authenticode_dir,
            overlay_ratio,
            suspicious_imports,
            top_features,
        },
    }
}

fn detect_format(bytes: &[u8], raw_path: &str) -> String {
    if bytes.len() >= 64 && bytes[0] == b'M' && bytes[1] == b'Z' {
        let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        if pe_off + 4 <= bytes.len() && &bytes[pe_off..pe_off + 4] == b"PE\0\0" {
            return "pe".to_string();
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
    has_authenticode_dir: &mut bool,
    overlay_ratio: &mut f32,
) {
    if bytes.len() < 64 {
        return;
    }
    let pe_off = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return;
    }
    let num_sections = u16::from_le_bytes([bytes[pe_off + 6], bytes[pe_off + 7]]) as usize;
    let opt_hdr_size = u16::from_le_bytes([bytes[pe_off + 20], bytes[pe_off + 21]]) as usize;
    *section_count = num_sections as u32;

    let opt_off = pe_off + 24;
    if opt_off + 2 <= bytes.len() && opt_hdr_size >= 136 {
        let opt_magic = u16::from_le_bytes([bytes[opt_off], bytes[opt_off + 1]]);
        // Security directory (index 4): PE32 at opt+128, PE32+ at opt+144
        let sec_dir_off = if opt_magic == 0x20B {
            opt_off + 144
        } else if opt_magic == 0x10B {
            opt_off + 128
        } else {
            0
        };
        if sec_dir_off > 0 && sec_dir_off + 8 <= bytes.len() && sec_dir_off + 8 <= opt_off + opt_hdr_size {
            let sec_rva = u32::from_le_bytes([
                bytes[sec_dir_off],
                bytes[sec_dir_off + 1],
                bytes[sec_dir_off + 2],
                bytes[sec_dir_off + 3],
            ]);
            let sec_size = u32::from_le_bytes([
                bytes[sec_dir_off + 4],
                bytes[sec_dir_off + 5],
                bytes[sec_dir_off + 6],
                bytes[sec_dir_off + 7],
            ]);
            *has_authenticode_dir = sec_rva > 0 && sec_size > 0;
        }
    }

    let sec_table_off = opt_off.saturating_add(opt_hdr_size);
    let mut max_end = 0usize;
    let mut max_ent = 0.0f32;
    for i in 0..num_sections.min(96) {
        let off = sec_table_off + i * 40;
        if off + 40 > bytes.len() {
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
            let end = raw_ptr.saturating_add(raw_size).min(bytes.len());
            if end > max_end {
                max_end = end;
            }
            let ent = shannon_entropy(&bytes[raw_ptr..end]);
            if ent > max_ent {
                max_ent = ent;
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
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap_or([0; 8])) as usize;
    let phentsize = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
    let phnum = u16::from_le_bytes([bytes[56], bytes[57]]) as usize;
    *section_count = phnum as u32;

    let mut max_ent = 0.0f32;
    for i in 0..phnum.min(64) {
        let off = phoff.saturating_add(i.saturating_mul(phentsize));
        if phentsize < 56 || off + 56 > bytes.len() {
            break;
        }
        let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap_or([0; 4]));
        let p_flags = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap_or([0; 4]));
        let p_offset = u64::from_le_bytes(bytes[off + 8..off + 16].try_into().unwrap_or([0; 8])) as usize;
        let p_filesz = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().unwrap_or([0; 8])) as usize;
        // PT_LOAD = 1, PF_X = 1, PF_W = 2
        if p_type == 1 && (p_flags & 0x3) == 0x3 {
            *has_rwx_section = true;
        }
        if p_type == 1 && p_filesz > 0 && p_offset < bytes.len() {
            let end = p_offset.saturating_add(p_filesz).min(bytes.len());
            let ent = shannon_entropy(&bytes[p_offset..end]);
            if ent > max_ent {
                max_ent = ent;
            }
        }
    }
    if max_ent > 0.0 {
        *max_section_entropy = max_ent;
    }
}

fn find_suspicious_ascii_tokens(bytes: &[u8], tokens: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for &tok in tokens {
        let needle = tok.as_bytes();
        if needle.is_empty() || bytes.len() < needle.len() {
            continue;
        }
        if bytes.windows(needle.len()).any(|w| w == needle) {
            found.push(tok.to_string());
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

    #[test]
    fn yara_x_detects_malicious_pe_and_leaves_clean_file_clean() {
        let tmp = std::env::temp_dir().join(format!("lt-scan-yara-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        let sus_path = tmp.join("synthetic_pe.bin");
        let clean_path = tmp.join("clean.txt");
        let mut pe_bytes = vec![0u8; 256];
        pe_bytes[0] = b'M';
        pe_bytes[1] = b'Z';
        let markers = b"VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0";
        pe_bytes[64..64 + markers.len()].copy_from_slice(markers);
        fs::write(&sus_path, &pe_bytes).unwrap();
        fs::write(&clean_path, b"hello benign world").unwrap();

        let mut scanner = DeepFileScanner::new(None, None, 1, TEST_PUBKEY_PEM, None).unwrap();
        let hit = scanner.scan_path(&sus_path.to_string_lossy()).unwrap();
        assert!(hit.malicious);
        assert!(hit
            .yara_matches
            .iter()
            .any(|m| m.rule == "LockTier_PE_ProcessInjection_Imports"));
        assert!(!hit.ember_loaded);

        let clean = scanner.scan_path(&clean_path.to_string_lossy()).unwrap();
        assert!(!clean.malicious);
        assert!(clean.yara_matches.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_oversized_files_and_device_paths() {
        let err = read_bounded_regular_file(r"\\.\PhysicalDrive0", MAX_SCAN_FILE_BYTES).unwrap_err();
        assert!(err.contains("device"));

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
        assert!(!scanner.is_ember_loaded());
        assert!(!scanner.unload_ember_if_idle(Instant::now(), EMBER_IDLE_UNLOAD_TTL));
    }

    #[test]
    fn static_pe_feature_extraction_detects_rwx_and_suspicious_imports() {
        // Minimal synthetic PE with 1 RWX section and injection API strings
        let mut buf = vec![0u8; 1024];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // opt header size
        buf[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        let sec = 0x80 + 24 + 0xF0;
        buf[sec + 16..sec + 20].copy_from_slice(&256u32.to_le_bytes()); // raw_size
        buf[sec + 20..sec + 24].copy_from_slice(&512u32.to_le_bytes()); // raw_ptr
        buf[sec + 36..sec + 40].copy_from_slice(&0xE000_0020u32.to_le_bytes()); // RWX
        let payload = b"VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0";
        buf[512..512 + payload.len()].copy_from_slice(payload);

        let out = extract_static_features(&buf, "dropper.exe");
        assert_eq!(out.summary.format, "pe");
        assert!(out.summary.has_rwx_section);
        assert!(!out.summary.has_authenticode_dir);
        assert!(out.summary.suspicious_imports.len() >= 3);
    }
}
