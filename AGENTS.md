# LockTier Engineering & CI-Discipline Rules (`AGENTS.md`)

These rules are **mandatory** for all contributors and coding agents working on `OpenDKG/LockTier`.

## 1. Pre-Push Gate (Non-Negotiable)
- **NEVER push** without running `.\scripts\ci\pre-push.ps1` cleanly (exit code `0`).
- Partial `--filter` test runs are useful during iteration, but are **NOT sufficient to push**.
- Install the repository pre-push hook once per clone:
  ```powershell
  git config core.hooksPath .githooks
  ```
- `scripts/ci/pre-push.ps1` enforces in strict order:
  1. `.\scripts\test-verify-action-pins.ps1` and `.\scripts\verify-action-pins.ps1`
  2. `dotnet restore LockTier.Portable.slnx --locked-mode` and `dotnet restore LockTier.sln --locked-mode`
  3. `dotnet build LockTier.sln -c Release --no-restore`
  4. All 16 test projects in `-c Release --no-build --no-restore -m:1` with strict TRX `0 failed / 0 skipped` gate + 2nd repeat of `LockTier.UI.Avalonia.Tests` to catch UI flakes
  5. `cargo test --locked --manifest-path tools/locktier-neurald/Cargo.toml`
  6. Cross-OS & flake static lint on `origin/main..HEAD` / staged diff
  7. Optional `-Linux` switch (runs `dotnet test LockTier.Portable.slnx -c Release` in WSL2 or Docker when available)

## 2. Cross-OS Rules (Windows + Linux + macOS)
- Never assume `Environment.SpecialFolder.*` is non-empty on Linux/macOS; always guard with `!string.IsNullOrWhiteSpace(...)`.
- Never use `Path.GetDirectoryName` or `Path.GetFileNameWithoutExtension` on cross-platform strings that may contain Windows `\` separators on Unix — split on `LastIndexOfAny(['\\', '/'])`.
- Never call `Path.GetFullPath` / `TryResolveRealPath` on Windows drive paths (`C:\...`) when `!OperatingSystem.IsWindows()`.
- Guard Windows-only `LocalAppData`/`ProgramFiles`/`WinVerifyTrust`/registry test assertions with `if (!OperatingSystem.IsWindows()) return;` at the **TOP** of the test, and always pair with cross-OS tests.
- Always create parent directories explicitly (`Directory.CreateDirectory` / `mkdirSync(..., { recursive: true })`) before writing test fixture files on macOS/Linux (never rely on existing host directories).
- On macOS, `HttpListener.Close()` / `Stop()` can throw `ObjectDisposedException` / `HttpListenerException` during teardown — ALWAYS use `TestLoopbackHelpers.SafeCloseHttpListener(...)` or guarded `try/finally` shutdown.

## 3. Zero-Flake Test Rules
- Any test calling `Environment.SetEnvironmentVariable` or mutating shared on-disk files (`LiteModuleRuntime.SetLocalGuardMode`, `~/.local/...`, `%LOCALAPPDATA%`) MUST belong to a dedicated xUnit `[Collection("...")]` and restore state in `finally`.
- Never write ad-hoc TCP mock servers or raw `HttpListener` wrappers in tests; reuse the shared `TestLoopbackHelpers` (`MockNeuraldServer` on a dedicated `Thread` with full `Content-Length` + `100-continue` handling, and `SafeCloseHttpListener`).
- Never block the Avalonia UI thread with `.GetAwaiter().GetResult()` on an incomplete task; pump `Dispatcher.UIThread.RunJobs()` with a generous timeout (`>= 20s`) and `Assert.True(task.IsCompleted, ...)` first.
- In `Process` helpers, always drain `StandardError` asynchronously (`ReadToEndAsync`) before `StandardOutput.ReadToEnd()` to avoid stdout/stderr pipe deadlocks.

## 4. Release & Branch Discipline
- Work on feature/fix branches (`fix/...`, `feat/...`) and verify **ALL 6 CI checks** (Windows + Ubuntu + macOS × `contracts` + `app-and-infra`) are **100% green** BEFORE merging to `main` and BEFORE creating or moving any release tag (`v*`).
- Keep commits granular and atomic (never squash unrelated changes); author strictly without AI/bot trailers.
