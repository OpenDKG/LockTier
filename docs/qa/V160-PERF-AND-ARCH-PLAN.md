# LockTier v1.6.0 — Performance, UI Virtualization & Architecture Refactor Plan

This backlog captures the structural UI/performance/code-hygiene items identified during the v1.5.7/v1.5.8 deep audit that carry higher UI-layout or cross-module regression risk and are intentionally scheduled for `v1.6.0` (while all 56 security fixes, P1–P6 red-team bypasses, and low-risk leak/hot-path fixes ship in `v1.5.8`).

## 1. UI Startup & Virtualization (High Impact)

### 1.1 Lazy Page ViewModel Initialization (`#9`)
- **Targets:** `ShellViewModel.cs`, `ThreatShieldPageViewModel.cs`, `LockTierNeuralDashboardPageViewModel.cs`, `AiAnalystPageViewModel.cs`, `SecurityPageViewModel.cs`
- **Problem:** All 31 `*PageViewModel` instances are constructed synchronously in `ShellViewModel`'s constructor before the main window renders, triggering disk I/O, `HttpClient` construction, timers, and file watchers even when running in `Nano`/`Mini` mode.
- **Plan:**
  1. Introduce `Lazy<T>` page factories in `ShellViewModel` for non-landing pages.
  2. Move disk I/O, timer startup, and watcher subscriptions out of constructors into `IActivatablePage.ActivateAsync()` or post-first-frame `Dispatcher.UIThread.Post(..., DispatcherPriority.Background)`.
  3. Audit all cross-page event subscriptions in `ShellViewModel` so inactive pages subscribe lazily without `NullReferenceException`.
- **Verification:** Cold startup time benchmark (Nano/Mini/Simple/Advanced) + automated Avalonia headless smoke test clicking every sidebar tab.

### 1.2 UI List Virtualization (`#10`)
- **Targets:** `FirewallView.axaml`, `PrivacyShieldView.axaml`, `SecurityView.axaml`, `ThreatShieldView.axaml`, `MainWindow.axaml`, `LockTierNeuralDashboardView.axaml`, `AgentStatsView.axaml`, `MiniHomeView.axaml` (52 list controls inside outer `<ScrollViewer>`).
- **Problem:** Outer `<ScrollViewer>` gives infinite vertical measure height, disabling virtualization and realizing every row in memory.
- **Plan:**
  1. Replace outer `<ScrollViewer>` around growing lists with `Grid` `RowDefinitions="Auto,*"` (or bounded `MaxHeight`).
  2. Convert growing `<ItemsControl>` lists to `<ListBox>` / `<ItemsRepeater>` backed by `<VirtualizingStackPanel>`.
  3. Pair with `#14` in-place `ObservableCollection<T>` diff/reconcile helper (`FirewallPageViewModel`, `MiniHomePageViewModel`, `AgentsPageViewModel.Activity`) to eliminate `.Clear()` + `.Add()` layout thrashing.
- **Verification:** Visual QA in Nano/Mini/Simple/Advanced at 100%, 125%, 150% DPI + 5,000-row stress test verifying steady RAM and <16ms frame time.

## 2. Structural De-Duplication & Maintainability

### 2.1 Shared Desktop Host Base (`#16a`) & Unified `OpenUrl` (`#17b`)
- **Targets:** `LockTier.Desktop.Avalonia.{Windows,Linux,MacOS}/App.axaml.cs` (2,106 combined LOC); `AboutLockTierPageViewModel.cs`, `EnterprisePageViewModel.cs`, `ThreatShieldPageViewModel.Scanning.cs`.
- **Plan:** Extract shared tray/single-instance/shell lifecycle base class into `LockTier.UI.Avalonia` and route all external link launches through `IUserInteraction.OpenUrl`.

### 2.2 Extract Shared JS/PS/Python Hook Templates to Embedded Resources (`#20`, `#21`)
- **Targets:** `AgentNativeHookScript.cs` (4,372 LOC), `OpenCodeProtection.cs` (3,039 LOC), `AgentCommandGuard.cs` (6,005 LOC).
- **Problem:** 1,555 verbatim duplicate lines (37 blocks) between `AgentNativeHookScript.cs` and `OpenCodeProtection.cs` caused cross-hook drift in v1.5.7/v1.5.8.
- **Plan:**
  1. Move shared JS policy engine (`policy-core.js`) into a single `EmbeddedResource` consumed by both generators.
  2. Add CI syntax-check (`node --check`, `python3 -m py_compile`, PowerShell AST parse) directly on the resource templates.

### 2.3 Split God-Files & Migrate Hot-Path Regexes to `[GeneratedRegex]` (`#17a`, `#21`, `#27`)
- **Targets:** `LockTierNeuralDashboardPageViewModel.cs` (5,017 LOC), `LockTierGatewayEngine.cs` (5,924 LOC), `AgentPaymentGuardEngine.cs` (5,531 LOC); hot-path regexes in `LocalDataProtectionGuard.cs`, `LockTierGatewayEngine.cs`, `SensitiveTextRedactor.cs`, `AiAgentConfigAuditScanner.cs`.
- **Plan:** Split by cohesive domain services (no behavior changes) and convert `new Regex(..., RegexOptions.Compiled)` to source-generated `[GeneratedRegex]` to reduce startup JIT and heap overhead.

## 3. Deferred Wave 6 Security Enhancements (Requires Dedicated Platform / Wordlist QA)

### 3.1 BIP-39 Mnemonic Seed-Phrase DLP Detector
- **Targets:** `LocalDataProtectionGuard.cs`, `SensitiveTextRedactor.cs`, `ClipboardClickFixGuard.cs`
- **Plan:** Embed the canonical 2,048-word English BIP-39 wordlist and implement checksum-verified 12/15/18/21/24-word mnemonic detection (zero false positives on ordinary English prose).

### 3.2 macOS Swift NetworkExtension Code-Signing & `LOCAL_PEERTOKEN` Verification
- **Targets:** `macos/LockTierFilter/RuleTable.swift` (`EncryptedDnsBypassExemption`), `macos/LockTierFilter/EventSink.swift`, `macos/LockTierFilter/RuleStore.swift`, `src/LockTier.Infrastructure.Unix/Filter/FilterEventServer.cs`
- **Plan:**
  1. Validate `audit_token_t` via `SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidity` (pinned Team IDs / designated requirements) for DoT/DoQ VPN exemptions and `filter.sock` peer authentication (`LOCAL_PEERTOKEN`).
  2. Open `/Library/Application Support/LockTier/filter` via `O_DIRECTORY | O_NOFOLLOW` + `fstat` ownership check + `openat(..., O_NOFOLLOW)` for `rules.json`.
  3. Verify on live signed macOS build with SIP enabled.
