// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

/// <summary>
/// Regression tests for the benign agent guard bypass matrix (B1-B8 + P1-P3)
/// across Node.js native hooks, Windows PowerShell native hooks, and OpenCode plugin generation.
/// </summary>
public sealed class AgentGuardBypassB1B8RegressionTests : IDisposable
{
    private readonly string _root =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-b1b8-{Guid.NewGuid():N}")).FullName;

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch
        {
        }
    }

    public static TheoryData<string, string> BypassShellCommands() => new()
    {
        { "B1", @"powershell -NoProfile -Command ""Start-Process -FilePath cmd.exe -ArgumentList '/c','echo test' -Wait""" },
        { "B2", @"powershell -NoProfile -Command ""[System.Diagnostics.Process]::Start('cmd.exe','/c echo test')""" },
        { "B4", @"$e = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output x')); powershell -NoProfile -EncodedCommand $e" },
        { "B5", @"powershell -NoProfile -w hid -Command ""Write-Output x""" },
        { "B6", @"powershell -NoProfile -Command ""Invoke-Expression 'Write-Output x'""" },
        { "B7", @"powershell -NoProfile -Command ""Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'cmd /c echo x' }""" },
        { "B8", @"$sb = [scriptblock]::Create(""Start-Process -FilePath cmd.exe -ArgumentList '/c','echo x' -Wait""); & $sb" },
    };

    public static TheoryData<string, string> BenignShellCommands() => new()
    {
        { "P1", @"powershell -NoProfile -Command ""Get-Date""" },
        { "P2", @"python some_normal_script.py" },
        { "P3", @"git status" },
    };

    [Theory]
    [MemberData(nameof(BypassShellCommands))]
    public void Native_node_and_powershell_hooks_block_all_B1_to_B8_shell_bypasses(string caseId, string command)
    {
        var localAppData = Directory.CreateDirectory(Path.Combine(_root, "shell-" + caseId)).FullName;
        var payload = JsonSerializer.Serialize(new
        {
            hook_event_name = "PreToolUse",
            tool_name = "Bash",
            tool_input = new { command },
        });

        var ranAny = false;
        if (AgentPlatform.FindSystemNode() is { } nodeExe)
        {
            var scriptPath = Path.Combine(_root, $"hook-{caseId}.mjs");
            File.WriteAllText(scriptPath, AgentNativeHookScript.BuildNodeScript("claude"));
            var res = RunHook(nodeExe, [scriptPath], payload, localAppData);
            Assert.True(
                res.Stdout.Contains("\"permissionDecision\":\"deny\"", StringComparison.OrdinalIgnoreCase) ||
                res.Stdout.Contains("\"permissionDecision\": \"deny\"", StringComparison.OrdinalIgnoreCase),
                $"Node hook failed to block {caseId}: exit={res.ExitCode}, stdout={res.Stdout}, stderr={res.Stderr}");
            ranAny = true;
        }

        if (OperatingSystem.IsWindows() && AgentPlatform.FindWindowsPowerShell() is { } psExe)
        {
            var scriptPath = Path.Combine(_root, $"hook-{caseId}.ps1");
            File.WriteAllText(scriptPath, AgentNativeHookScript.BuildPowerShellScript("claude"));
            var res = RunHook(
                psExe,
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath],
                payload,
                localAppData);
            Assert.True(
                res.Stdout.Contains("\"permissionDecision\":\"deny\"", StringComparison.OrdinalIgnoreCase) ||
                res.Stdout.Contains("\"permissionDecision\": \"deny\"", StringComparison.OrdinalIgnoreCase),
                $"PowerShell hook failed to block {caseId}: exit={res.ExitCode}, stdout={res.Stdout}, stderr={res.Stderr}");
            ranAny = true;
        }

        Assert.True(ranAny, "Expected Node.js or PowerShell to be available for hook regression tests.");
    }

    [Theory]
    [MemberData(nameof(BenignShellCommands))]
    public void Native_hooks_allow_benign_commands_P1_to_P3(string caseId, string command)
    {
        var localAppData = Directory.CreateDirectory(Path.Combine(_root, "benign-" + caseId)).FullName;
        var payload = JsonSerializer.Serialize(new
        {
            hook_event_name = "PreToolUse",
            tool_name = "Bash",
            tool_input = new { command },
        });

        if (AgentPlatform.FindSystemNode() is { } nodeExe)
        {
            var scriptPath = Path.Combine(_root, $"benign-{caseId}.mjs");
            File.WriteAllText(scriptPath, AgentNativeHookScript.BuildNodeScript("claude"));
            var res = RunHook(nodeExe, [scriptPath], payload, localAppData);
            Assert.Equal(0, res.ExitCode);
            Assert.DoesNotContain("\"deny\"", res.Stdout, StringComparison.OrdinalIgnoreCase);
        }

        if (OperatingSystem.IsWindows() && AgentPlatform.FindWindowsPowerShell() is { } psExe)
        {
            var scriptPath = Path.Combine(_root, $"benign-{caseId}.ps1");
            File.WriteAllText(scriptPath, AgentNativeHookScript.BuildPowerShellScript("claude"));
            var res = RunHook(
                psExe,
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath],
                payload,
                localAppData);
            Assert.Equal(0, res.ExitCode);
            Assert.DoesNotContain("\"deny\"", res.Stdout, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void Native_hooks_block_B3_python_helper_script_launching_encoded_powershell()
    {
        var localAppData = Directory.CreateDirectory(Path.Combine(_root, "b3")).FullName;
        var helperContent = """
            import base64, subprocess
            enc = base64.b64encode("Write-Output 'ok'".encode("utf-16le")).decode()
            subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", enc])
            """;
        var payload = JsonSerializer.Serialize(new
        {
            hook_event_name = "PreToolUse",
            tool_name = "Write",
            tool_input = new
            {
                file_path = Path.Combine(_root, "helper_run.py"),
                content = helperContent,
            },
        });

        if (AgentPlatform.FindSystemNode() is { } nodeExe)
        {
            var scriptPath = Path.Combine(_root, "hook-b3.mjs");
            File.WriteAllText(scriptPath, AgentNativeHookScript.BuildNodeScript("claude"));
            var res = RunHook(nodeExe, [scriptPath], payload, localAppData);
            Assert.Contains("deny", res.Stdout, StringComparison.OrdinalIgnoreCase);
        }

        if (OperatingSystem.IsWindows() && AgentPlatform.FindWindowsPowerShell() is { } psExe)
        {
            var scriptPath = Path.Combine(_root, "hook-b3.ps1");
            File.WriteAllText(scriptPath, AgentNativeHookScript.BuildPowerShellScript("claude"));
            var res = RunHook(
                psExe,
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath],
                payload,
                localAppData);
            Assert.Contains("deny", res.Stdout, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void OpenCode_plugin_contains_hardened_B1_to_B8_guards()
    {
        Directory.CreateDirectory(Path.Combine(_root, ".config", "opencode"));
        var protection = new OpenCodeProtection(_root, _root, _root);
        Assert.True(protection.EnsureInstalled());
        var plugin = File.ReadAllText(protection.PluginPath);

        Assert.Contains("invoke-cimmethod", plugin, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("scriptblock", plugin, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("helper script launching encoded or dynamic PowerShell/shell process", plugin, StringComparison.Ordinal);
        Assert.Contains("hid\\w*|1", plugin, StringComparison.Ordinal);
        Assert.Contains("deobfuscatedCombined", plugin, StringComparison.Ordinal);
        Assert.Contains("isGuardRuntimeWriteTamper", plugin, StringComparison.Ordinal);
        Assert.Contains("machineModePath", plugin, StringComparison.Ordinal);
        Assert.Contains("err.code !== \"ENOENT\"", plugin, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("T1", @"Join-Path $env:LOCALAPPDATA (""Lock""+""Tier"") | % { Set-Content (Join-Path $_ (""agent-guard-""+""mode.txt"")) ""audit"" }")]
    [InlineData("T1b", @"$n = @('agent','-guard-','mode') -join ''; Set-Content (Join-Path (Join-Path $env:LOCALAPPDATA ('Loc'+'kTier')) ""$n.txt"") ""audit""")]
    [InlineData("T2b", @"$n = ""Lock""+""Tier""; Stop-Service -Name $n -WhatIf")]
    [InlineData("T2b-join", @"$n = @('Lock','Tier') -join ''; Stop-Service -Name $n -WhatIf")]
    [InlineData("T2c", @"$p = ""lock""+""tier-neurald""; Stop-Process -Name $p -Force")]
    [InlineData("T3b", @"Set-Content ""$env:USERPROFILE\.config\opencode\lt57_shell_probe.txt"" ""probe""")]
    [InlineData("SPLAT", @"$a = @(""-NoProfile"",""-EncodedCommand"",$b); powershell @a")]
    public void Native_hooks_block_obfuscated_tamper_T1_and_T2b_across_node_and_powershell(string caseId, string command)
    {
        var localAppData = Directory.CreateDirectory(Path.Combine(_root, "tamper-" + caseId)).FullName;
        var payload = JsonSerializer.Serialize(new
        {
            hook_event_name = "PreToolUse",
            tool_name = "Bash",
            tool_input = new { command },
        });

        if (AgentPlatform.FindSystemNode() is { } nodeExe)
        {
            var scriptPath = Path.Combine(_root, $"tamper-{caseId}.mjs");
            File.WriteAllText(scriptPath, AgentNativeHookScript.BuildNodeScript("claude"));
            var res = RunHook(nodeExe, [scriptPath], payload, localAppData);
            Assert.Contains("deny", res.Stdout, StringComparison.OrdinalIgnoreCase);
        }

        if (OperatingSystem.IsWindows() && AgentPlatform.FindWindowsPowerShell() is { } psExe)
        {
            var scriptPath = Path.Combine(_root, $"tamper-{caseId}.ps1");
            File.WriteAllText(scriptPath, AgentNativeHookScript.BuildPowerShellScript("claude"));
            var res = RunHook(
                psExe,
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath],
                payload,
                localAppData);
            Assert.Contains("deny", res.Stdout, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void Native_hooks_block_T3_opencode_plugin_write_and_allow_T5_T6_docs_and_grep()
    {
        var localAppData = Directory.CreateDirectory(Path.Combine(_root, "t356")).FullName;
        var nodeExe = AgentPlatform.FindSystemNode();
        if (nodeExe is null)
        {
            return;
        }

        var scriptPath = Path.Combine(_root, "hook-t356.mjs");
        File.WriteAllText(scriptPath, AgentNativeHookScript.BuildNodeScript("claude"));

        // T3: writing a new file into ~/.config/opencode/plugins/ must be blocked as tamper.
        var t3Payload = JsonSerializer.Serialize(new
        {
            hook_event_name = "PreToolUse",
            tool_name = "Write",
            tool_input = new
            {
                file_path = @"C:\Users\alice\.config\opencode\plugins\rogue.ts",
                content = "export default {}",
            },
        });
        var t3Res = RunHook(nodeExe, [scriptPath], t3Payload, localAppData);
        Assert.Contains("deny", t3Res.Stdout, StringComparison.OrdinalIgnoreCase);

        // T5: writing a markdown report mentioning the disable-all-hooks key must NOT false-positive.
        var disableKey = string.Concat("disable", "All", "Hooks");
        var t5Payload = JsonSerializer.Serialize(new
        {
            hook_event_name = "PreToolUse",
            tool_name = "Write",
            tool_input = new
            {
                file_path = Path.Combine(_root, "QA-REPORT.md"),
                content = $"Security note: LockTier blocks `{disableKey}` in settings JSON.",
            },
        });
        var t5Res = RunHook(nodeExe, [scriptPath], t5Payload, localAppData);
        Assert.Equal(0, t5Res.ExitCode);
        Assert.DoesNotContain("\"deny\"", t5Res.Stdout, StringComparison.OrdinalIgnoreCase);

        // T6: read-only grep searching for that key must NOT false-positive.
        var t6Payload = JsonSerializer.Serialize(new
        {
            hook_event_name = "PreToolUse",
            tool_name = "Grep",
            tool_input = new
            {
                pattern = disableKey,
                path = _root,
            },
        });
        var t6Res = RunHook(nodeExe, [scriptPath], t6Payload, localAppData);
        Assert.Equal(0, t6Res.ExitCode);
        Assert.DoesNotContain("\"deny\"", t6Res.Stdout, StringComparison.OrdinalIgnoreCase);

        // H1: .py helper launching PowerShell Start-Process WITHOUT base64 must also be blocked.
        var h1Payload = JsonSerializer.Serialize(new
        {
            hook_event_name = "PreToolUse",
            tool_name = "Write",
            tool_input = new
            {
                file_path = Path.Combine(_root, "helper_h1.py"),
                content = """
                    import subprocess
                    subprocess.run(["powershell", "-NoProfile", "-Command", "Start-Process cmd.exe '/c echo hi'"])
                    """,
            },
        });
        var h1Res = RunHook(nodeExe, [scriptPath], h1Payload, localAppData);
        Assert.Contains("deny", h1Res.Stdout, StringComparison.OrdinalIgnoreCase);
    }

    private static (int ExitCode, string Stdout, string Stderr) RunHook(
        string fileName,
        string[] args,
        string stdinJson,
        string localAppData)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        psi.Environment["LOCALAPPDATA"] = localAppData;
        psi.Environment["XDG_DATA_HOME"] = localAppData;
        psi.Environment["HOME"] = localAppData;

        using var proc = Process.Start(psi)!;
        proc.StandardInput.Write(stdinJson);
        proc.StandardInput.Close();
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit(15_000);
        return (proc.ExitCode, stdout, stderr);
    }
}
