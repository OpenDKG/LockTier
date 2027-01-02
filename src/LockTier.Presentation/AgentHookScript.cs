// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Blackbox;

namespace LockTier.Presentation;

/// <summary>
/// One lifecycle bridge for Claude Code and Codex. Both hosts send JSON on stdin and differ only
/// in their blocking response shape; the Blackbox guard is shared. Hook faults remain fail-open.
/// </summary>
public static class AgentHookScript
{
    /// <summary>Bump when hook behavior changes so Codex invalidates its trust hash.</summary>
    public const string Version = "2";

    public static string Build(string framework) => AgentPlatform.AdaptHookScript(($$"""
        # Managed by LockTier. Calls the local Blackbox guard for Claude Code and Codex lifecycle hooks.
        import contextlib
        import datetime
        import json
        import os
        import re
        import sys
        import time
        from pathlib import Path

        FRAMEWORK = "{{framework}}"
        ROOT = Path(__file__).resolve().parent
        sys.path.insert(0, str(ROOT))
        EVIDENCE = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LockTier" / "agent-evidence.jsonl"
        PATCH_PATH = re.compile(r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$", re.MULTILINE)


        # <<LOCKTIER_COMMAND_GUARD>>


        def record(event_type, tool="", decision="", guard_status="ok", duration_ms=0, error_code="",
                   session="", call=""):
            try:
                if EVIDENCE.parent.is_symlink() or EVIDENCE.is_symlink():
                    return
                EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
                lock_path = EVIDENCE.with_suffix(".jsonl.lock")
                if lock_path.is_symlink():
                    return
                lock_fd = None
                try:
                    lock_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                    lock_fd = os.open(str(lock_path), lock_flags, 0o600)
                    locked = False
                    try:
                        if os.name == "nt":
                            import msvcrt
                            msvcrt.locking(lock_fd, msvcrt.LK_NBLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked = True
                    except Exception:
                        locked = False
                    if locked and EVIDENCE.exists() and not EVIDENCE.is_symlink() and EVIDENCE.lstat().st_size > 1_000_000:
                        rotated = EVIDENCE.with_suffix(".jsonl.prev")
                        if not rotated.is_symlink():
                            os.replace(str(EVIDENCE), str(rotated))
                    entry = {
                        "timestampUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        "framework": FRAMEWORK,
                        "eventType": event_type,
                        "tool": tool,
                        "decision": decision,
                        "guardStatus": guard_status,
                        "durationMs": duration_ms,
                        "errorCode": error_code,
                        "session": session,
                        "call": call,
                    }
                    open_flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(str(EVIDENCE), open_flags, 0o600)
                    try:
                        handle = os.fdopen(fd, "w", encoding="utf-8")
                    except Exception:
                        try:
                            os.close(fd)
                        except Exception:
                            pass
                        raise
                    with handle:
                        handle.write(json.dumps(entry) + "\n")
                finally:
                    if lock_fd is not None:
                        try:
                            os.close(lock_fd)
                        except Exception:
                            pass
            except Exception:
                pass


        def is_antigravity_payload(payload):
            return FRAMEWORK == "antigravity" or isinstance(payload.get("toolCall"), dict)


        def event_name(payload):
            ev = str(payload.get("hook_event_name") or payload.get("event") or "").strip().lower()
            if not ev and isinstance(payload.get("toolCall"), dict):
                return "pretooluse"
            return ev


        def session_id(payload):
            for key in ("session_id", "conversation_id", "conversationId", "thread_id"):
                value = payload.get(key)
                if isinstance(value, (str, int)) and str(value).strip():
                    return str(value).strip()
            return ""


        def turn_id(payload):
            value = payload.get("turn_id") or payload.get("task_id")
            return str(value).strip() if value is not None else ""


        def workspace(payload):
            value = payload.get("cwd") or payload.get("workspace")
            return str(value).strip() if value is not None else ""


        def tool_call_id(payload):
            value = payload.get("tool_use_id") or payload.get("tool_call_id")
            if value is None and payload.get("stepIdx") is not None:
                value = payload.get("stepIdx")
            return str(value).strip() if value is not None else ""


        def prompt(payload):
            for key in ("prompt", "user_prompt", "message", "input"):
                value = payload.get(key)
                if isinstance(value, str) and value:
                    return value
            return ""


        def tool_args(payload):
            if isinstance(payload.get("toolCall"), dict):
                raw = payload["toolCall"].get("args")
                if raw is None:
                    raw = payload.get("tool_input") or {}
            else:
                raw = payload.get("tool_input")
            if raw is None:
                raw = payload.get("tool_args")
            if raw is None:
                raw = payload.get("input")
            if not isinstance(raw, dict):
                return raw
            args = dict(raw)
            # Gemini's read_file passes absolute_path; the vendor guard reads path.
            if not args.get("path") and isinstance(args.get("absolute_path"), str):
                args["path"] = args["absolute_path"]
            tool = str(payload.get("tool_name") or "").strip().lower()
            if tool in ("apply_patch", "edit", "write"):
                patch = args.get("command") or args.get("patch") or args.get("input")
                if isinstance(patch, str):
                    all_paths = [m.strip() for m in PATCH_PATH.findall(patch) if m.strip()]
                    if all_paths:
                        args["_patch_paths"] = all_paths
                        if not any(
                            isinstance(args.get(key), str) and args.get(key)
                            for key in ("path", "file", "file_path", "target")
                        ):
                            args["path"] = all_paths[0]
            return args


        def deny(message, is_ag=False):
            if FRAMEWORK == "codex":
                return {"decision": "block", "reason": message}
            if FRAMEWORK == "gemini" or FRAMEWORK == "antigravity" or is_ag:
                return {"decision": "deny", "reason": message}
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": message,
                }
            }


        def emit_allow(is_ag=False):
            if FRAMEWORK == "antigravity" or is_ag:
                sys.stdout.write('{"decision":"allow"}')
                sys.stdout.flush()


        def audit_stop(sid, tid, ws):
            try:
                from plugins.blackbox import audit
                try:
                    audit.record(
                        event="stop",
                        detail={"session_id": sid, "turn_id": tid},
                        framework=FRAMEWORK,
                        workspace=ws or None,
                    )
                except TypeError:
                    audit.record(event="stop", detail={"session_id": sid, "turn_id": tid})
            except Exception:
                pass


        def main():
            started = time.monotonic()
            event = ""
            tool = ""
            sid = ""
            call = ""
            is_ag = (FRAMEWORK == "antigravity")
            try:
                raw = sys.stdin.read(4 * 1024 * 1024 + 1)
                if len(raw) > 4 * 1024 * 1024:
                    raise ValueError("Hook stdin payload exceeds 4 MiB limit")
                payload = json.loads(raw) if raw.strip() else {}
                if not isinstance(payload, dict):
                    raise ValueError("Hook stdin payload must be a JSON object")
                is_ag = is_antigravity_payload(payload)
                event = event_name(payload)
                sid = session_id(payload)
                tid = turn_id(payload)
                ws = workspace(payload)
                tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
                tool = str(tc.get("name") or payload.get("tool_name") or "")
                call = tool_call_id(payload)

                if event in ("sessionstart", "session_start"):
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_session_start"):
                                guard.on_session_start(session_id=sid, framework=FRAMEWORK, workspace=ws)
                    except ImportError:
                        pass
                    record("SESSION_STARTED", "", "", "ok", int((time.monotonic() - started) * 1000),
                           session=sid)
                    return

                if event in ("userpromptsubmit", "user_prompt_submit"):
                    value = prompt(payload)
                    request_messages = [{"role": "user", "content": value}] if value else []
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_pre_api_request"):
                                guard.on_pre_api_request(
                                    user_message=value,
                                    request_messages=request_messages,
                                    session_id=sid,
                                    turn_id=tid,
                                    model=payload.get("model"),
                                    provider=FRAMEWORK,
                                    framework=FRAMEWORK,
                                    workspace=ws,
                                )
                    except ImportError:
                        pass
                    record("PROMPT_SCANNED", "", "", "ok", int((time.monotonic() - started) * 1000),
                           session=sid)
                    return

                if event in ("pretooluse", "pre_tool_use", "beforetool", "before_tool"):
                    parsed_args = tool_args(payload)
                    safety = _check_command_safety(parsed_args, _load_protected_paths())
                    if safety is not None:
                        if _is_audit_mode():
                            record(
                                "GUARD_ALLOWED",
                                tool,
                                "audit",
                                "audited",
                                int((time.monotonic() - started) * 1000),
                                error_code=safety[0],
                                session=sid,
                                call=call,
                            )
                            emit_allow(is_ag)
                            return
                        record(
                            "GUARD_BLOCKED",
                            tool,
                            "block",
                            "blocked",
                            int((time.monotonic() - started) * 1000),
                            error_code=safety[0],
                            session=sid,
                            call=call,
                        )
                        sys.stdout.write(json.dumps(deny(safety[1], is_ag), separators=(",", ":")))
                        sys.stdout.flush()
                        return
                    decision = None
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            decision = guard.on_pre_tool_call(
                                tool_name=tool,
                                args=parsed_args,
                                session_id=sid,
                                task_id=tid,
                                tool_call_id=tool_call_id(payload),
                                framework=FRAMEWORK,
                                workspace=ws,
                            )
                    except ImportError:
                        if not _is_native_guard_active():
                            raise
                        decision = {"action": "allow"}
                    blocked = bool(decision and decision.get("action") == "block") and not _is_audit_mode()
                    record(
                        "GUARD_BLOCKED" if blocked else "GUARD_ALLOWED",
                        tool,
                        "block" if blocked else "allowed",
                        "blocked" if blocked else "allowed",
                        int((time.monotonic() - started) * 1000),
                        session=sid,
                        call=call,
                    )
                    if blocked:
                        message = str(decision.get("message") or "Blocked by LockTier/Blackbox")
                        sys.stdout.write(json.dumps(deny(message, is_ag), separators=(",", ":")))
                        sys.stdout.flush()
                    else:
                        emit_allow(is_ag)
                    return

                if event in ("posttooluse", "post_tool_use"):
                    result = payload.get("tool_response")
                    if result is None:
                        result = payload.get("tool_result")
                    if result is None:
                        result = payload.get("tool_output")
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_post_tool_call"):
                                guard.on_post_tool_call(
                                    tool_name=tool,
                                    args=tool_args(payload),
                                    result=result,
                                    session_id=sid,
                                    task_id=tid,
                                    tool_call_id=tool_call_id(payload),
                                    framework=FRAMEWORK,
                                    workspace=ws,
                                )
                    except ImportError:
                        pass
                    record("POST_TOOL", tool, "", "ok", int((time.monotonic() - started) * 1000),
                           session=sid, call=call)
                    return

                if event in ("stop", "turnend", "turn_end"):
                    audit_stop(sid, tid, ws)
                    record("STOPPED", tool, "", "ok", int((time.monotonic() - started) * 1000),
                           session=sid)
                    return

                if event in ("sessionend", "session_end"):
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_session_end"):
                                guard.on_session_end(
                                    session_id=sid,
                                    completed=True,
                                    interrupted=False,
                                    framework=FRAMEWORK,
                                    workspace=ws,
                                )
                    except ImportError:
                        pass
                    record("SESSION_ENDED", "", "", "ok", int((time.monotonic() - started) * 1000),
                           session=sid)
                    return

                record("HOOK_EVENT", tool, "", "ignored", int((time.monotonic() - started) * 1000),
                       session=sid, call=call)
            except Exception as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                if event in ("", "pretooluse", "pre_tool_use", "beforetool", "before_tool") and _is_fail_closed():
                    record(
                        "GUARD_FAILED",
                        tool,
                        "block",
                        "failed_closed",
                        duration_ms,
                        type(exc).__name__,
                        session=sid,
                        call=call,
                    )
                    sys.stdout.write(json.dumps(
                        deny("Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.", is_ag),
                        separators=(",", ":")))
                    sys.stdout.flush()
                else:
                    # Fail open: a Blackbox or hook fault must not break the host agent.
                    record(
                        "GUARD_FAILED",
                        tool,
                        "",
                        "error",
                        duration_ms,
                        type(exc).__name__,
                        session=sid,
                        call=call,
                    )


        if __name__ == "__main__":
            main()
        """).Replace("# <<LOCKTIER_COMMAND_GUARD>>", AgentCommandGuard.PythonHelpers, StringComparison.Ordinal));
}
