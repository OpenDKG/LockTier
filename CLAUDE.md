# LockTier Engineering & CI-Discipline Rules (`CLAUDE.md`)

All contributors and coding agents MUST read and strictly follow [`AGENTS.md`](AGENTS.md) at the repository root.

Key non-negotiable gates:
- Run `.\scripts\ci\pre-push.ps1` (with `git config core.hooksPath .githooks` enabled) before every push.
- Follow all Cross-OS (Windows + Linux + macOS), Zero-Flake Test (`[Collection(...)]`, `TestLoopbackHelpers`, async stderr drain, Avalonia UI pump `>= 20s`), and Release & Branch discipline rules in [`AGENTS.md`](AGENTS.md).
