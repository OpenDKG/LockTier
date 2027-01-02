// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Channels;
using LockTier.Contracts;
using LockTier.Contracts.Neural;

namespace LockTier.Presentation;

/// <summary>
/// Manages the opt-in <c>locktier-neurald</c> local CPU ONNX sidecar over strict loopback
/// (<c>127.0.0.1</c>) authenticated by a per-session random 256-bit token.
/// Dispatches background telemetry through a non-blocking bounded channel (512 DropOldest)
/// so UI and firewall protection are never delayed.
/// </summary>
public sealed class NeuralGuardClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private const int MaxEdgeResponseBytes = 16384;
    private static readonly TimeSpan EdgeJudgeTimeout = TimeSpan.FromMilliseconds(2500);
    private static readonly TimeSpan ScanFileTimeout = TimeSpan.FromSeconds(15);
    private const int MaxScanFileResponseBytes = 256 * 1024;
    private static readonly HttpClient WarmSidecarHttpClient = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectTimeout = TimeSpan.FromMilliseconds(500),
    })
    {
        Timeout = Timeout.InfiniteTimeSpan,
    };

    private readonly object _sync = new();
    private readonly NeuralGuardSettingsStore _settingsStore;
    private readonly HttpClient _http;
    private readonly Channel<NormalizedBehaviorEvent> _queue;
    private readonly HashSet<string> _benignAllowlist = new(StringComparer.OrdinalIgnoreCase);

    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private Process? _sidecar;
    private int? _ownedEndpointPid;
    private nint _windowsJobHandle;
    private int _port;
    private string _sessionToken = string.Empty;
    private string _adminToken = string.Empty;
    private CancellationTokenSource? _workerCts;
    private bool _disposed;

    private volatile string? _activeModelVersion;
    private volatile string _activeSchemaVersion = "1";
    private volatile bool _textAgentEnabled = true;
    private volatile bool _endpointNetEnabled = true;

    public string ActiveSchemaVersion => _activeSchemaVersion;

    public bool TextAgentEnabled
    {
        get => _textAgentEnabled;
        set => _textAgentEnabled = value;
    }

    public bool EndpointNetEnabled
    {
        get => _endpointNetEnabled;
        set => _endpointNetEnabled = value;
    }

    public static bool IsTextAgentSurface(string? surface) =>
        surface is not null &&
        (surface.Equals("mcp_agent_tool", StringComparison.OrdinalIgnoreCase) ||
         surface.Equals("clipboard_event", StringComparison.OrdinalIgnoreCase) ||
         surface.Equals("gateway_dlp", StringComparison.OrdinalIgnoreCase) ||
         surface.Equals("agent_command", StringComparison.OrdinalIgnoreCase));

    public bool IsSurfaceEnabled(string? surface)
    {
        if (NeuralGuardSettingsStore.IsMdmForceOnActive())
        {
            return true;
        }

        return IsTextAgentSurface(surface) ? _textAgentEnabled : _endpointNetEnabled;
    }

    internal string? SidecarPathOverrideForTests { get; set; }

    public NeuralGuardClient(NeuralGuardSettingsStore? settingsStore = null)
    {
        _settingsStore = settingsStore ?? new NeuralGuardSettingsStore();
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(2),
        };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(3) };
        _queue = Channel.CreateBounded<NormalizedBehaviorEvent>(new BoundedChannelOptions(512)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });

        var saved = _settingsStore.Load();
        _textAgentEnabled = saved.TextAgentEnabled;
        _endpointNetEnabled = saved.EndpointNetEnabled;
        if (saved.AllowlistedAppFamilies is not null)
        {
            foreach (var app in saved.AllowlistedAppFamilies.Where(a => !string.IsNullOrWhiteSpace(a)))
            {
                _benignAllowlist.Add(app.Trim());
            }
        }
    }

    public event Action<NormalizedBehaviorEvent, NeuralScoreResult>? FindingRaised;

    public event Action<NormalizedBehaviorEvent, NeuralScoreResult>? EventScored;

    public bool IsRunning
    {
        get
        {
            lock (_sync)
            {
                return _sidecar is not null && !_sidecar.HasExited && _port > 0;
            }
        }
    }

    public string ResolveModelDirectory(NeuralGuardSettings? settings = null)
    {
        static bool HasManifest(string? dir) =>
            !string.IsNullOrWhiteSpace(dir) &&
            Directory.Exists(dir) &&
            File.Exists(Path.Combine(dir, "manifest.json"));

        var s = settings ?? _settingsStore.Load();
        if (HasManifest(s.ModelDirectory))
        {
            return s.ModelDirectory!;
        }

        var defaultDir = NeuralGuardSettingsStore.DefaultModelDirectory();
        if (HasManifest(defaultDir))
        {
            return defaultDir;
        }

#if DEBUG
        var envDir = Environment.GetEnvironmentVariable("LOCKTIER_NEURAL_BUNDLE_DIR");
        if (HasManifest(envDir))
        {
            return envDir!;
        }
#endif

        if (!string.IsNullOrWhiteSpace(s.ModelDirectory) && Directory.Exists(s.ModelDirectory))
        {
            return s.ModelDirectory;
        }

        return defaultDir;
    }

    public string? ResolveSidecarBinary(NeuralGuardSettings? settings = null)
    {
        _ = settings;
        var exeName = OperatingSystem.IsWindows() ? "locktier-neurald.exe" : "locktier-neurald";
        var candidates = new List<string?>();
        if (!string.IsNullOrWhiteSpace(SidecarPathOverrideForTests))
        {
            candidates.Add(SidecarPathOverrideForTests);
        }
#if DEBUG
        candidates.Add(Environment.GetEnvironmentVariable("LOCKTIER_NEURALD_PATH"));
#endif
        candidates.Add(Path.Combine(AppContext.BaseDirectory, exeName));

        foreach (var candidate in candidates)
        {
            if (!string.IsNullOrWhiteSpace(candidate) &&
                File.Exists(candidate) &&
                !StorageSafety.IsReparsePointInPath(candidate))
            {
                return Path.GetFullPath(candidate);
            }
        }

        return null;
    }

    private static readonly string[] BlockedSidecarEnvVars =
    [
        "ORT_DYLIB_PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
    ];

    internal static void ScrubSidecarEnvironment(IDictionary<string, string?> env)
    {
        var keysToRemove = env.Keys
            .Where(k => BlockedSidecarEnvVars.Contains(k, StringComparer.OrdinalIgnoreCase))
            .ToList();
        foreach (var key in keysToRemove)
        {
            env.Remove(key);
        }
    }

    public async Task<(bool Started, string Message)> StartAsync(CancellationToken ct = default)
    {
        if (_disposed)
        {
            return (false, "Neural Guard client is disposed.");
        }

        if (IsRunning)
        {
            return (true, "Local AI Behavioral Guard is already running.");
        }

        await _lifecycleGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return (false, "Neural Guard client is disposed.");
            }

            if (IsRunning)
            {
                return (true, "Local AI Behavioral Guard is already running.");
            }

            return await StartCoreAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    private async Task<(bool Started, string Message)> StartCoreAsync(CancellationToken ct)
    {

        var settings = _settingsStore.Load();
        var modelDir = ResolveModelDirectory(settings);
        var verification = NeuralModelVerifier.VerifyBundle(modelDir);
        if (!verification.IsValid)
        {
            return (false, verification.Summary);
        }

        _activeModelVersion = string.IsNullOrWhiteSpace(verification.ModelVersion) ? null : verification.ModelVersion;

        var sidecarPath = ResolveSidecarBinary(settings);
        if (sidecarPath is null)
        {
            return (false, "locktier-neurald sidecar binary was not found alongside LockTier or the model bundle.");
        }

        // Remove any stale endpoint descriptor left behind by a previous boot or crash before starting.
        TryDeleteStaleEndpointDescriptor();

        const int maxPortAttempts = 3;
        var lastFailureMessage = "locktier-neurald did not become ready in time.";

        for (var attempt = 0; attempt < maxPortAttempts; attempt++)
        {
            var port = AllocateLoopbackPort();
            var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            var adminToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

            var psi = new ProcessStartInfo
            {
                FileName = sidecarPath,
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            psi.ArgumentList.Add("--bundle");
            psi.ArgumentList.Add(modelDir);
            psi.ArgumentList.Add("--port");
            psi.ArgumentList.Add(port.ToString(System.Globalization.CultureInfo.InvariantCulture));
            psi.ArgumentList.Add("--threads");
            psi.ArgumentList.Add("2");
            ScrubSidecarEnvironment(psi.Environment);
            psi.Environment["LOCKTIER_NEURAL_TOKEN"] = token;
            psi.Environment["LOCKTIER_NEURAL_ADMIN_TOKEN"] = adminToken;

            Process? proc;
            nint jobHandle = 0;
            var startupStderr = new StringBuilder();
            try
            {
                proc = Process.Start(psi);
                if (proc is null)
                {
                    return (false, "Failed to start locktier-neurald process.");
                }

                try
                {
                    proc.PriorityClass = ProcessPriorityClass.BelowNormal;
                }
                catch
                {
                }

                // Drain stdout/stderr asynchronously from launch so OS pipe buffers (~4 KB on Windows)
                // can never stall locktier-neurald while keeping the last stderr lines for startup diagnostics.
                proc.OutputDataReceived += (_, _) => { };
                proc.ErrorDataReceived += (_, e) =>
                {
                    if (e.Data is not null)
                    {
                        lock (startupStderr)
                        {
                            if (startupStderr.Length < 2048)
                            {
                                startupStderr.AppendLine(e.Data);
                            }
                        }
                    }
                };
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();

                jobHandle = TryBindWindowsKillOnCloseJob(proc);
            }
            catch (Exception ex)
            {
                return (false, $"Could not start locktier-neurald: {ex.Message}");
            }

            lock (_sync)
            {
                CloseWindowsJobHandle(_windowsJobHandle);
                _windowsJobHandle = jobHandle;
                _sidecar = proc;
                _port = port;
                _sessionToken = token;
                _adminToken = adminToken;
                _workerCts?.Cancel();
                _workerCts?.Dispose();
                _workerCts = new CancellationTokenSource();
            }

            // Wait up to 20s for loopback /health readiness (cold boot + AV scan of onnxruntime.dll can exceed 4s).
            var exitedEarly = false;
            var exitCode = -1;
            for (var i = 0; i < 100; i++)
            {
                if (proc.HasExited)
                {
                    exitedEarly = true;
                    try
                    {
                        exitCode = proc.ExitCode;
                    }
                    catch
                    {
                    }

                    break;
                }

                var health = await GetHealthAsync(ct).ConfigureAwait(false);
                if (health.Running)
                {
                    _activeSchemaVersion = string.Equals(health.SchemaVersion, "2", StringComparison.Ordinal) ? "2" : "1";
                    if (TryWriteEndpointDescriptor(port, token, proc.Id, _activeSchemaVersion))
                    {
                        lock (_sync)
                        {
                            _ownedEndpointPid = proc.Id;
                        }
                    }
                    _ = Task.Run(() => DrainQueueAsync(_workerCts!.Token), CancellationToken.None);
                    var edgeLabel = settings.EdgeJudgeEnabled
                        ? "local CPU + opt-in zero-PII Edge Judge"
                        : "100% local CPU · Edge Judge OFF";
                    return (true, $"LockTier Neural running (model v{health.ModelVersion}, {edgeLabel}).");
                }

                await Task.Delay(200, ct).ConfigureAwait(false);
            }

            if (exitedEarly)
            {
                try
                {
                    proc.WaitForExit();
                }
                catch
                {
                }
            }

            var stderrSnippet = FormatTruncatedStartupStderr(startupStderr);
            Stop();

            if (exitedEarly)
            {
                lastFailureMessage = string.IsNullOrEmpty(stderrSnippet)
                    ? $"locktier-neurald exited ({exitCode})."
                    : $"locktier-neurald exited ({exitCode}): {stderrSnippet}";

                if (attempt + 1 < maxPortAttempts && IsBindCollisionStderr(stderrSnippet))
                {
                    continue;
                }

                return (false, lastFailureMessage);
            }

            lastFailureMessage = string.IsNullOrEmpty(stderrSnippet)
                ? "locktier-neurald did not become ready in time."
                : $"locktier-neurald did not become ready in time: {stderrSnippet}";
            return (false, lastFailureMessage);
        }

        return (false, lastFailureMessage);
    }

    private static string FormatTruncatedStartupStderr(StringBuilder startupStderr)
    {
        string raw;
        lock (startupStderr)
        {
            raw = startupStderr.ToString();
        }

        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var singleLine = raw.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return singleLine.Length <= 320 ? singleLine : singleLine[..320] + "...";
    }

    private static bool IsBindCollisionStderr(string stderrSnippet)
    {
        if (string.IsNullOrWhiteSpace(stderrSnippet))
        {
            return false;
        }

        return stderrSnippet.Contains("address already in use", StringComparison.OrdinalIgnoreCase) ||
               stderrSnippet.Contains("EADDRINUSE", StringComparison.OrdinalIgnoreCase) ||
               stderrSnippet.Contains("only one usage of each socket address", StringComparison.OrdinalIgnoreCase) ||
               stderrSnippet.Contains("10048", StringComparison.OrdinalIgnoreCase) ||
               (stderrSnippet.Contains("bind", StringComparison.OrdinalIgnoreCase) &&
                (stderrSnippet.Contains("port", StringComparison.OrdinalIgnoreCase) ||
                 stderrSnippet.Contains("127.0.0.1", StringComparison.OrdinalIgnoreCase)));
    }

    public void Stop()
    {
        Process? proc;
        int? ownedEndpointPid;
        CancellationTokenSource? cts;
        nint jobHandle;
        lock (_sync)
        {
            proc = _sidecar;
            _sidecar = null;
            ownedEndpointPid = _ownedEndpointPid;
            _ownedEndpointPid = null;
            jobHandle = _windowsJobHandle;
            _windowsJobHandle = 0;
            _port = 0;
            _sessionToken = string.Empty;
            _adminToken = string.Empty;
            cts = _workerCts;
            _workerCts = null;
        }

        try { cts?.Cancel(); } catch { }
        try { cts?.Dispose(); } catch { }
        if (ownedEndpointPid.HasValue)
        {
            TryDeleteEndpointDescriptor(ownedEndpointPid.Value);
        }
        CloseWindowsJobHandle(jobHandle);
        if (proc is not null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(1500);
                }
            }
            catch
            {
            }
            finally
            {
                proc.Dispose();
            }
        }
    }

    public bool TryEnqueue(NormalizedBehaviorEvent ev)
    {
        if (_disposed || !IsRunning || ev is null)
        {
            return false;
        }

        if (!IsSurfaceEnabled(ev.Surface))
        {
            return false;
        }

        if (!NeuralGuardSettingsStore.IsMdmForceOnActive())
        {
            lock (_sync)
            {
                if (_benignAllowlist.Contains(ev.AppFamily))
                {
                    return false;
                }
            }
        }

        return _queue.Writer.TryWrite(ev);
    }

    public bool IsAllowlisted(string appFamily)
    {
        if (string.IsNullOrWhiteSpace(appFamily) || NeuralGuardSettingsStore.IsMdmForceOnActive()) return false;
        lock (_sync)
        {
            return _benignAllowlist.Contains(appFamily.Trim());
        }
    }

    private static readonly string[] DisallowedBenignHelperTokens =
    [
        "http://",
        "https://",
        "invoke-webrequest",
        "invoke-restmethod",
        "invoke-expression",
        "downloadstring",
        "downloadfile",
        "encodedcommand",
        " -enc ",
        " -ec ",
        "iex ",
        "iex(",
        "lsass",
        "sekurlsa",
        "mimikatz",
        "cryptunprotectdata",
        "credential",
        "webclient",
        "start-bitstransfer",
    ];

    /// <summary>
    /// Suppresses well-known benign IDE/dev-tool helper invocations (such as T3 Code's
    /// <c>SetThreadExecutionState</c> keep-awake PowerShell helper) that otherwise trigger
    /// a high-confidence <c>credential_theft</c> false positive on P/Invoke <c>Add-Type</c>.
    /// </summary>
    internal static bool IsKnownBenignHelperEvent(NormalizedBehaviorEvent ev)
    {
        if (ev is null ||
            !string.Equals(ev.Surface, "process_spawn", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var family = ev.AppFamily?.Trim();
        if (!string.Equals(family, "powershell", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(family, "pwsh", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var text = ev.Text;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var isT3KeepAwake =
            text.Contains("Add-Type", StringComparison.OrdinalIgnoreCase) &&
            text.Contains("-Namespace T3", StringComparison.OrdinalIgnoreCase) &&
            (text.Contains("-Name Power", StringComparison.OrdinalIgnoreCase) ||
             text.Contains("SetThreadExecutionState", StringComparison.OrdinalIgnoreCase)) &&
            text.Contains("DllImport", StringComparison.OrdinalIgnoreCase);

        if (!isT3KeepAwake)
        {
            return false;
        }

        foreach (var token in DisallowedBenignHelperTokens)
        {
            if (text.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public async Task MarkBenignAsync(string appFamily, string? entityId = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(appFamily) || NeuralGuardSettingsStore.IsMdmForceOnActive()) return;
        var clean = appFamily.Trim();
        lock (_sync)
        {
            _benignAllowlist.Add(clean);
        }

        var current = _settingsStore.Load();
        var updatedList = (current.AllowlistedAppFamilies ?? Array.Empty<string>())
            .Append(clean)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        _settingsStore.Save(current with { AllowlistedAppFamilies = updatedList });

        if (!string.IsNullOrWhiteSpace(entityId) && IsRunning)
        {
            try
            {
                using var req = CreateRequest(HttpMethod.Post, "/reset-entity", BuildResetEntityPayloadJson(entityId), includeAdminToken: true);
                using var _ = await _http.SendAsync(req, ct).ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    public IReadOnlyList<string> GetAllowlistedApps()
    {
        lock (_sync)
        {
            return _benignAllowlist.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray();
        }
    }

    public void RemoveAllowlistEntry(string appFamily)
    {
        if (string.IsNullOrWhiteSpace(appFamily)) return;
        var clean = appFamily.Trim();
        lock (_sync)
        {
            _benignAllowlist.Remove(clean);
        }

        var current = _settingsStore.Load();
        var updatedList = (current.AllowlistedAppFamilies ?? Array.Empty<string>())
            .Where(s => !string.Equals(s, clean, StringComparison.OrdinalIgnoreCase))
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        _settingsStore.Save(current with { AllowlistedAppFamilies = updatedList });
    }

    public bool LastEmberLoaded { get; private set; }
    public string LastYaraRulesSource { get; private set; } = "built-in";

    /// <summary>
    /// Calls <c>POST /scan-file</c> on the local <c>locktier-neurald</c> sidecar to run compiled
    /// YARA-X rules, pure-Rust PE/ELF/Mach-O static feature extraction, and optional lazy-loaded
    /// EMBER2024 ONNX scoring (with 60s idle auto-unload and automatic CrossSurfaceTaintCache injection).
    /// </summary>
    public async Task<LockTier.Presentation.Scanning.NeuralStaticScanResult?> ScanFileAsync(
        string filePath,
        string? entityId = null,
        CancellationToken ct = default)
    {
        if (!IsRunning || string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        int port;
        string token;
        lock (_sync)
        {
            port = _port;
            token = _sessionToken;
        }

        if (port <= 0)
        {
            return null;
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(ScanFileTimeout);

        try
        {
            var result = await ScanFileAgainstEndpointAsync(
                WarmSidecarHttpClient,
                new Uri($"http://127.0.0.1:{port}"),
                token,
                filePath,
                entityId,
                LastYaraRulesSource,
                LastEmberLoaded,
                timeoutCts.Token).ConfigureAwait(false);
            if (result is not null && result.Available)
            {
                LastEmberLoaded = result.EmberLoaded;
                LastYaraRulesSource = result.YaraRulesSource;
            }

            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException or InvalidDataException)
        {
            return null;
        }
    }

    /// <summary>
    /// Connects to an already-warm <c>locktier-neurald</c> loopback sidecar discovered via
    /// <c>neurald-endpoint.json</c> and runs <c>POST /scan-file</c> with a bounded per-request timeout.
    /// </summary>
    public static async Task<LockTier.Presentation.Scanning.NeuralStaticScanResult?> TryScanFileViaRunningSidecarAsync(
        string filePath,
        string? entityId = null,
        int timeoutMs = 15000,
        string? descriptorPath = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return null;
        }

        ct.ThrowIfCancellationRequested();

        string path;
        try
        {
            path = string.IsNullOrWhiteSpace(descriptorPath)
                ? DefaultEndpointDescriptorPath()
                : Path.GetFullPath(descriptorPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
        {
            return null;
        }

        if (!TryReadBoundedUtf8File(path, EndpointDescriptorMaxBytes, out var rawDescriptor) ||
            !TryParseEndpointDescriptor(rawDescriptor, out var desc) ||
            desc is null)
        {
            return null;
        }

        if (!TryValidateEndpointProcess(desc.ProcessId, desc.StartedUtc, DateTimeOffset.UtcNow))
        {
            return null;
        }

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(Math.Clamp(timeoutMs, 1000, 30000));

        try
        {
            return await ScanFileAgainstEndpointAsync(
                WarmSidecarHttpClient,
                new Uri($"http://127.0.0.1:{desc.Port}"),
                desc.Token,
                filePath,
                entityId,
                fallbackYaraRulesSource: "built-in",
                fallbackEmberLoaded: false,
                linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException or IOException or InvalidDataException)
        {
            return null;
        }
    }

    internal static async Task<LockTier.Presentation.Scanning.NeuralStaticScanResult?> ScanFileAgainstEndpointAsync(
        HttpClient http,
        Uri baseUri,
        string token,
        string filePath,
        string? entityId,
        string fallbackYaraRulesSource,
        bool fallbackEmberLoaded,
        CancellationToken ct)
    {
        var payload = JsonSerializer.Serialize(new { path = filePath, entity_id = entityId });
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(baseUri, "/scan-file"))
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json"),
        };
        if (!string.IsNullOrEmpty(token))
        {
            req.Headers.TryAddWithoutValidation("X-LockTier-Neural-Token", token);
        }

        using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        var json = await ReadBoundedResponseStringAsync(resp.Content, MaxScanFileResponseBytes, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            string? err = null;
            try
            {
                using var errDoc = JsonDocument.Parse(json);
                if (errDoc.RootElement.TryGetProperty("error", out var eEl))
                {
                    err = eEl.GetString();
                }
            }
            catch
            {
            }

            return new LockTier.Presentation.Scanning.NeuralStaticScanResult(
                Available: false,
                Sha256: null,
                FileSize: 0,
                Format: "unknown",
                YaraMatches: Array.Empty<LockTier.Presentation.Scanning.YaraMatchInfo>(),
                YaraRulesSource: fallbackYaraRulesSource,
                EmberScore: null,
                EmberModelVersion: null,
                EmberLoaded: fallbackEmberLoaded,
                Entropy: 0f,
                MaxSectionEntropy: 0f,
                HasRwxSection: false,
                TopFeatures: Array.Empty<string>(),
                Malicious: false,
                Suspicious: false,
                TaintInjected: false,
                Error: err ?? $"HTTP {(int)resp.StatusCode}");
        }

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        var yaraMatches = new List<LockTier.Presentation.Scanning.YaraMatchInfo>();
        if (root.TryGetProperty("yaraMatches", out var ymArr) && ymArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in ymArr.EnumerateArray())
            {
                var rule = item.TryGetProperty("rule", out var rEl) ? (rEl.GetString() ?? "unknown") : "unknown";
                var ns = item.TryGetProperty("namespace", out var nEl) ? (nEl.GetString() ?? "default") : "default";
                var tags = new List<string>();
                if (item.TryGetProperty("tags", out var tArr) && tArr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var t in tArr.EnumerateArray())
                    {
                        var ts = t.GetString();
                        if (!string.IsNullOrWhiteSpace(ts))
                        {
                            tags.Add(ts);
                        }
                    }
                }

                yaraMatches.Add(new LockTier.Presentation.Scanning.YaraMatchInfo(rule, ns, tags));
            }
        }

        var topFeatures = new List<string>();
        if (root.TryGetProperty("topFeatures", out var tfArr) && tfArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var f in tfArr.EnumerateArray())
            {
                var fs = f.GetString();
                if (!string.IsNullOrWhiteSpace(fs))
                {
                    topFeatures.Add(fs);
                }
            }
        }

        float? emberScore = root.TryGetProperty("emberScore", out var esEl) && esEl.ValueKind == JsonValueKind.Number
            ? esEl.GetSingle()
            : null;
        var emberModelVersion = root.TryGetProperty("emberModelVersion", out var emvEl) && emvEl.ValueKind == JsonValueKind.String
            ? emvEl.GetString()
            : null;
        var emberLoaded = root.TryGetProperty("emberLoaded", out var elEl) && elEl.ValueKind == JsonValueKind.True;
        var yaraSource = root.TryGetProperty("yaraRulesSource", out var yrsEl) && yrsEl.ValueKind == JsonValueKind.String
            ? (yrsEl.GetString() ?? "built-in")
            : "built-in";

        var entropy = 0f;
        var maxSectionEntropy = 0f;
        var hasRwx = false;
        if (root.TryGetProperty("staticFeatures", out var sfEl) && sfEl.ValueKind == JsonValueKind.Object)
        {
            if (sfEl.TryGetProperty("entropy", out var eVal) && eVal.ValueKind == JsonValueKind.Number)
            {
                entropy = eVal.GetSingle();
            }
            if (sfEl.TryGetProperty("maxSectionEntropy", out var mseVal) && mseVal.ValueKind == JsonValueKind.Number)
            {
                maxSectionEntropy = mseVal.GetSingle();
            }
            if (sfEl.TryGetProperty("hasRwxSection", out var rwxVal) && rwxVal.ValueKind == JsonValueKind.True)
            {
                hasRwx = true;
            }
        }

        return new LockTier.Presentation.Scanning.NeuralStaticScanResult(
            Available: true,
            Sha256: root.TryGetProperty("sha256", out var shaEl) ? shaEl.GetString() : null,
            FileSize: root.TryGetProperty("fileSize", out var fsEl) && fsEl.ValueKind == JsonValueKind.Number ? fsEl.GetInt64() : 0,
            Format: root.TryGetProperty("format", out var fmtEl) ? (fmtEl.GetString() ?? "other") : "other",
            YaraMatches: yaraMatches,
            YaraRulesSource: yaraSource,
            EmberScore: emberScore,
            EmberModelVersion: emberModelVersion,
            EmberLoaded: emberLoaded,
            Entropy: entropy,
            MaxSectionEntropy: maxSectionEntropy,
            HasRwxSection: hasRwx,
            TopFeatures: topFeatures,
            Malicious: root.TryGetProperty("malicious", out var malEl) && malEl.ValueKind == JsonValueKind.True,
            Suspicious: root.TryGetProperty("suspicious", out var susEl) && susEl.ValueKind == JsonValueKind.True,
            TaintInjected: root.TryGetProperty("taintInjected", out var tntEl) && tntEl.ValueKind == JsonValueKind.True);
    }

    private static async Task<string> ReadBoundedResponseStringAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength is long len && len > maxBytes)
        {
            throw new InvalidDataException($"Sidecar response exceeded {maxBytes} byte limit.");
        }

        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        var total = 0;
        while (true)
        {
            var toRead = Math.Min(buffer.Length, (maxBytes - total) + 1);
            var read = await stream.ReadAsync(buffer.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                throw new InvalidDataException($"Sidecar response exceeded {maxBytes} byte limit.");
            }

            ms.Write(buffer, 0, read);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    public async Task<NeuralGuardHealth> GetHealthAsync(CancellationToken ct = default)
    {
        if (!IsRunning)
        {
            return new NeuralGuardHealth(false, "", 0, 0, 0f, "Stopped");
        }

        try
        {
            using var req = CreateRequest(HttpMethod.Get, "/health", null);
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new NeuralGuardHealth(false, "", 0, 0, 0f, $"HTTP {(int)resp.StatusCode}");
            }

            var json = await ReadBoundedResponseStringAsync(resp.Content, 64 * 1024, ct).ConfigureAwait(false);
            if (json is null)
            {
                return new NeuralGuardHealth(false, "", 0, 0, 0f, "Oversized /health response");
            }
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var schemaVersion = root.TryGetProperty("schemaVersion", out var sv) &&
                                string.Equals(sv.GetString(), "2", StringComparison.Ordinal)
                ? "2"
                : "1";
            _activeSchemaVersion = schemaVersion;
            LastEmberLoaded = root.TryGetProperty("emberLoaded", out var embEl) && embEl.ValueKind == JsonValueKind.True;
            LastYaraRulesSource = root.TryGetProperty("yaraRulesSource", out var yrEl) && yrEl.ValueKind == JsonValueKind.String
                ? (yrEl.GetString() ?? "built-in")
                : "built-in";
            return new NeuralGuardHealth(
                Running: true,
                ModelVersion: root.TryGetProperty("modelVersion", out var mv) ? (mv.GetString() ?? "1.0.0") : "1.0.0",
                EventsScored: root.TryGetProperty("eventsScored", out var es) ? es.GetInt64() : 0,
                TrackedEntities: root.TryGetProperty("trackedEntities", out var te) ? te.GetInt32() : 0,
                P50LatencyMs: root.TryGetProperty("p50LatencyMs", out var lat) ? lat.GetSingle() : 0f,
                StatusMessage: schemaVersion == "2"
                    ? "Running (100% local CPU ONNX · Dual-Specialist v2)"
                    : "Running (100% local CPU ONNX)",
                SchemaVersion: schemaVersion);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new NeuralGuardHealth(false, "", 0, 0, 0f, ex.Message);
        }
    }

    public async Task<NeuralScoreResult?> ScoreAsync(NormalizedBehaviorEvent ev, CancellationToken ct = default)
    {
        if (!IsRunning) return null;
        if (!ev.EntityId.StartsWith("neural-self-test-", StringComparison.OrdinalIgnoreCase) &&
            !IsSurfaceEnabled(ev.Surface))
        {
            return null;
        }
        if (IsAllowlisted(ev.AppFamily) || IsKnownBenignHelperEvent(ev)) return null;

        int port;
        string token;
        lock (_sync)
        {
            port = _port;
            token = _sessionToken;
        }
        if (port <= 0 || string.IsNullOrEmpty(token)) return null;

        try
        {
            var localScore = await ScoreAgainstEndpointAsync(
                _http,
                new Uri($"http://127.0.0.1:{port}"),
                token,
                _activeSchemaVersion,
                ev,
                ct).ConfigureAwait(false);
            if (localScore is null) return null;

            // Stage-2 Hybrid Bridge: only ~0.1% suspicious events include an anonymized numeric EscalationPayload.
            // Escalates strictly anonymized quantized behavioral signals (0 text, 0 paths, 0 PII) to
            // guard.opendkg.org/v1/neural/judge when enabled and not in Strict Offline Mode.
            var finalScore = localScore.EscalationPayload is not null
                ? await TryEscalateToEdgeJudgeAsync(localScore, ct: ct).ConfigureAwait(false)
                : localScore;
            finalScore = ApplyDeterministicClickFixFalsePositiveGate(ev, finalScore);

            EventScored?.Invoke(ev, finalScore);
            if ((finalScore.Advisory || finalScore.HighConfidence) &&
                !string.Equals(ev.EntityId, "neural-self-test-clickfix", StringComparison.OrdinalIgnoreCase))
            {
                FindingRaised?.Invoke(ev, finalScore);
            }
            return finalScore;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return null;
        }
    }

    internal static async Task<NeuralScoreResult?> ScoreAgainstEndpointAsync(
        HttpClient httpClient,
        Uri baseUri,
        string token,
        string? schemaVersion,
        NormalizedBehaviorEvent ev,
        CancellationToken ct = default)
    {
        var preferV2 = string.Equals(schemaVersion, "2", StringComparison.Ordinal);
        if (preferV2)
        {
            var v2Payload = BuildScoreV2PayloadJson(ev);
            using var v2Req = new HttpRequestMessage(HttpMethod.Post, new Uri(baseUri, "/score-v2"))
            {
                Content = new StringContent(v2Payload, Encoding.UTF8, "application/json"),
            };
            v2Req.Headers.Add("X-LockTier-Neural-Token", token);
            using var v2Resp = await httpClient.SendAsync(v2Req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (v2Resp.IsSuccessStatusCode)
            {
                if (v2Resp.Content.Headers.ContentLength is > EndpointScoreResponseMaxBytes) return null;
                var v2Body = await ReadBoundedResponseTextAsync(v2Resp.Content, EndpointScoreResponseMaxBytes, ct).ConfigureAwait(false);
                return v2Body is not null && TryParseLocalScoreResult(v2Body, out var v2Score) && v2Score is not null
                    ? ApplyDeterministicClickFixFalsePositiveGate(ev, v2Score)
                    : null;
            }

            if (v2Resp.StatusCode != HttpStatusCode.NotFound)
            {
                return null;
            }
            // 404 on /score-v2 -> clean automatic fallback to legacy v1 /score endpoint.
        }

        var payload = BuildScorePayloadJson(ev);
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(baseUri, "/score"))
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json"),
        };
        req.Headers.Add("X-LockTier-Neural-Token", token);
        using var resp = await httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode) return null;
        if (resp.Content.Headers.ContentLength is > EndpointScoreResponseMaxBytes) return null;

        var body = await ReadBoundedResponseTextAsync(resp.Content, EndpointScoreResponseMaxBytes, ct).ConfigureAwait(false);
        return body is not null && TryParseLocalScoreResult(body, out var localScore) && localScore is not null
            ? ApplyDeterministicClickFixFalsePositiveGate(ev, localScore)
            : null;
    }

    /// <summary>
    /// Deterministic false-positive gate for <c>clickfix_lure</c> classifications on benign local
    /// Node.js CLI commands (e.g. <c>node marketing-cli.mjs record-publish --platform x --url https://...</c>).
    /// The ONNX family head can associate a local script + URL flags with ClickFix; when the event text
    /// has zero factual ClickFix indicators, neutralize the score so it can never raise or block.
    /// Real ClickFix payloads keep their score and family verbatim.
    /// </summary>
    internal static NeuralScoreResult ApplyDeterministicClickFixFalsePositiveGate(
        NormalizedBehaviorEvent? ev,
        NeuralScoreResult score)
    {
        ArgumentNullException.ThrowIfNull(score);
        if (ev is null ||
            !string.Equals(score.Family, "clickfix_lure", StringComparison.OrdinalIgnoreCase) ||
            !NeuralBehaviorFeatureExtractor.IsBenignLocalNodeCliInvocation(ev.Text))
        {
            return score;
        }

        return score with
        {
            RiskScore = 0.0f,
            Advisory = false,
            HighConfidence = false,
            Family = "benign",
            Concepts = [],
            EscalationPayload = null,
            EdgeVerified = false,
            EdgeJudgeVersion = null,
            EdgeTier = null,
        };
    }

    /// <summary>
    /// Fast bounded pre-execution scoring helper (~2 ms local + optional ~2 ms Edge Judge)
    /// used by Layer 10 Grey-Zone ClickFix escalation and in-process agent guards.
    /// Returns <c>null</c> cleanly on timeout or if the sidecar is not running.
    /// </summary>
    public async Task<NeuralScoreResult?> ScorePreExecutionAsync(
        NormalizedBehaviorEvent ev,
        int timeoutMs = 45,
        CancellationToken ct = default)
    {
        if (!IsRunning || ev is null) return null;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(Math.Clamp(timeoutMs, 10, 2000));
        try
        {
            return await ScoreAsync(ev, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
    }

    public static string DefaultEndpointDescriptorPath()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        return Path.Combine(baseDir, "LockTier", "neurald-endpoint.json");
    }

    private static readonly NeuralGuardSettingsStore DefaultSidecarSettingsStore = new();
    private static long _sidecarSettingsLoadedAtMs = -1;
    private static bool _cachedSidecarTextAgentEnabled = true;
    private static bool _cachedSidecarEndpointNetEnabled = true;

    internal static bool IsSidecarSurfaceEnabled(string? surface, NeuralGuardSettingsStore? settingsStore = null)
    {
        if (NeuralGuardSettingsStore.IsMdmForceOnActive())
        {
            return true;
        }

        if (settingsStore is not null)
        {
            var settings = settingsStore.Load();
            return IsTextAgentSurface(surface) ? settings.TextAgentEnabled : settings.EndpointNetEnabled;
        }

        var nowMs = Environment.TickCount64;
        var loadedAt = Volatile.Read(ref _sidecarSettingsLoadedAtMs);
        if (loadedAt < 0 || nowMs - loadedAt >= 5000)
        {
            var settings = DefaultSidecarSettingsStore.Load();
            Volatile.Write(ref _cachedSidecarTextAgentEnabled, settings.TextAgentEnabled);
            Volatile.Write(ref _cachedSidecarEndpointNetEnabled, settings.EndpointNetEnabled);
            Volatile.Write(ref _sidecarSettingsLoadedAtMs, nowMs);
        }

        return IsTextAgentSurface(surface)
            ? Volatile.Read(ref _cachedSidecarTextAgentEnabled)
            : Volatile.Read(ref _cachedSidecarEndpointNetEnabled);
    }

    /// <summary>
    /// Connects to an already-warm <c>locktier-neurald</c> loopback sidecar discovered via
    /// <c>neurald-endpoint.json</c> (verifying symlink safety and live PID) so headless
    /// <c>locktier mcp-wrap</c> and agent hooks share one warm ONNX runtime in ~2 ms.
    /// </summary>
    public static Task<NeuralScoreResult?> TryScoreViaRunningSidecarAsync(
        NormalizedBehaviorEvent ev,
        int timeoutMs = 45,
        string? descriptorPath = null,
        CancellationToken ct = default) =>
        TryScoreViaRunningSidecarAsync(ev, timeoutMs, descriptorPath, settingsStore: null, ct);

    public static async Task<NeuralScoreResult?> TryScoreViaRunningSidecarAsync(
        NormalizedBehaviorEvent ev,
        int timeoutMs,
        string? descriptorPath,
        NeuralGuardSettingsStore? settingsStore,
        CancellationToken ct = default)
    {
        if (ev is null) return null;
        if (!IsSidecarSurfaceEnabled(ev.Surface, settingsStore))
        {
            return null;
        }
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(Math.Clamp(timeoutMs, 10, 2000));
        if (linked.IsCancellationRequested)
        {
            return null;
        }

        string path;
        try
        {
            path = string.IsNullOrWhiteSpace(descriptorPath)
                ? DefaultEndpointDescriptorPath()
                : Path.GetFullPath(descriptorPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
        {
            return null;
        }

        if (!TryReadBoundedUtf8File(path, EndpointDescriptorMaxBytes, out var rawDescriptor) ||
            !TryParseEndpointDescriptor(rawDescriptor, out var desc) ||
            desc is null)
        {
            return null;
        }

        if (!TryValidateEndpointProcess(desc.ProcessId, desc.StartedUtc, DateTimeOffset.UtcNow))
        {
            return null;
        }

        if (linked.IsCancellationRequested)
        {
            return null;
        }

        try
        {
            var localScore = await ScoreAgainstEndpointAsync(
                WarmSidecarHttpClient,
                new Uri($"http://127.0.0.1:{desc.Port}"),
                desc.Token,
                desc.SchemaVersion,
                ev,
                linked.Token).ConfigureAwait(false);
            if (localScore is null) return null;

            // In a tight local pre-execution budget (<= 150ms), return localScore directly rather than
            // blocking on a remote TLS handshake to guard.opendkg.org.
            if (localScore.EscalationPayload is not null && timeoutMs >= 300)
            {
                return await TryEscalateToEdgeJudgeCoreAsync(
                    localScore,
                    settingsStore ?? new NeuralGuardSettingsStore(),
                    handlerFactoryForTests: null,
                    endpointOverride: null,
                    licenseKeyOverride: null,
                    ct: linked.Token).ConfigureAwait(false);
            }

            return localScore;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException or JsonException or IOException)
        {
            return null;
        }
    }

    private const int MaxEntityIdRunes = 96;
    private const int MaxSurfaceRunes = 32;
    private const int MaxScoreConcepts = 32;
    private const int MaxScoreFamilyLength = 64;
    private const int MaxScoreConceptLength = 128;

    internal const int EndpointMinimumPort = 1024;
    internal const int EndpointMaximumPort = 65535;
    internal const int EndpointTokenHexLength = 64;
    internal const int EndpointDescriptorMaxBytes = 2048;
    internal const int EndpointScoreResponseMaxBytes = 16384;
    internal static readonly TimeSpan EndpointDescriptorMaxAge = TimeSpan.FromHours(24);
    private static readonly Regex EndpointTokenRegex = new(
        "^[0-9a-fA-F]{64}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    internal static bool IsValidEndpointToken(string? token) =>
        token is not null && EndpointTokenRegex.IsMatch(token);
    private static readonly TimeSpan EndpointFutureSkewTolerance = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan EndpointProcessStartTolerance = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan EndpointProcessStartMaxLag = TimeSpan.FromSeconds(30);

    internal static string BuildOpaqueEntityId(string? entityId)
    {
        var raw = (entityId ?? string.Empty).Trim();
        if (raw.Length == 0)
        {
            raw = "anonymous";
        }

        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return "e:" + Convert.ToHexStringLower(digest.AsSpan(0, 16));
    }

    internal static string BuildResetEntityPayloadJson(string entityId) =>
        JsonSerializer.Serialize(new { entityId = BuildOpaqueEntityId(entityId) }, JsonOptions);

    internal static string BuildScoreV2PayloadJson(NormalizedBehaviorEvent ev)
    {
        var safeEntityId = BuildOpaqueEntityId(ev.EntityId);
        var safeSurface = NeuralBehaviorFeatureExtractor.RedactText(ev.Surface, MaxSurfaceRunes);
        var boundedText = string.IsNullOrEmpty(ev.Text)
            ? string.Empty
            : (ev.Text.Length > 4096 ? ev.Text[..4096] : ev.Text);
        var boundedDomain = string.IsNullOrEmpty(ev.Domain)
            ? string.Empty
            : (ev.Domain.Length > 128 ? ev.Domain[..128] : ev.Domain);

        var parentLower = (ev.ParentClass ?? string.Empty).Trim().ToLowerInvariant();
        var appLower = (ev.AppFamily ?? string.Empty).Trim().ToLowerInvariant();
        var appCategory = ClassifyAppCategory(appLower, parentLower);

        var signatureChecked = ev.IsSignedBinary || ev.IsSystemDir || ev.SignatureChecked;
        var signatureTier = !signatureChecked
            ? "unchecked"
            : ev.IsSignedBinary
                ? (ev.IsSystemDir ? "os_trusted" : "signed")
                : (ev.UserTrustedApp ? "adhoc" : "unsigned");

        var pathTrustTier = ev.IsTempOrDownloads
            ? "temp"
            : (ev.IsSystemDir ? "system_dir" : (ev.UserTrustedApp ? "user_app" : "unknown"));

        var hostResolutionSource = !string.IsNullOrWhiteSpace(boundedDomain)
            ? "dns"
            : (ev.DestIsPublic ? "raw_ip" : "none");

        var isMcp = string.Equals(safeSurface, "mcp_agent_tool", StringComparison.OrdinalIgnoreCase);
        var toolCapabilityTier = ev.PaymentIntentFlag
            ? "admin"
            : (isMcp && !ev.SuppressPipeChains ? "exec" : (isMcp ? "write" : "read_only"));

        float? deltaTMs = double.IsFinite(ev.DeltaTMs) && ev.DeltaTMs >= 0 ? (float)ev.DeltaTMs : null;

        return JsonSerializer.Serialize(new
        {
            entityId = safeEntityId,
            surface = safeSurface,
            text = boundedText,
            domain = boundedDomain,
            appCategory,
            signatureTier,
            signatureChecked,
            pathTrustTier,
            isTempStaging = ev.IsTempOrDownloads,
            realParentRisk = string.IsNullOrWhiteSpace(parentLower) ? "unknown" : parentLower,
            isLolbin = ev.IsLolbin,
            isElevated = ev.ElevatedFlag,
            destIsPublic = ev.DestIsPublic,
            hostResolutionSource,
            destIsNewForApp = ev.DestIsNewEndpoint,
            destPort = ev.DestPort,
            isProtectedInfra = ev.IsProtectedInfraDomain,
            dnsNxdomainOrTunnelRatio = 0.0f,
            toolCapabilityTier,
            isToolOutputUntrusted = string.Equals(safeSurface, "gateway_dlp", StringComparison.OrdinalIgnoreCase),
            touchesSensitivePath = ev.TouchesSensitivePath,
            dlpSecretHitCount = Math.Max(0, ev.DlpHitCount),
            paymentIntentFlag = ev.PaymentIntentFlag,
            mcpSchemaAnomaly = isMcp && !ev.McpSchemaPinned,
            deltaTMs,
            stateless = false,
            suppressPipeChains = ev.SuppressPipeChains,
        }, JsonOptions);
    }

    internal static string ClassifyAppCategory(string appLower, string parentLower)
    {
        if (appLower.Contains("locktier", StringComparison.Ordinal)) return "security_tool";
        if (appLower is "chrome" or "msedge" or "firefox" or "brave" or "vivaldi" or "opera" or "arc" or "zen" or "safari") return "browser";
        if (appLower is "code" or "cursor" or "windsurf" or "devin" or "rider" or "devenv" or "idea64" or "antigravity" or "language_server") return "ide";
        if (appLower is "claude" or "codex" or "opencode" or "gemini" or "aider" or "openclaw") return "ai_agent";
        if (appLower is "powershell" or "pwsh" or "cmd" or "bash" or "zsh" or "sh" or "wt") return "shell";
        if (appLower is "discord" or "spotify" or "steam" or "telegram" or "zoom" or "teams" or "slack" or "obs64") return "comms_media";
        if (appLower is "svchost" or "systemd" or "launchd" or "explorer" or "lsass") return "system";
        return parentLower switch
        {
            "system" => "system",
            "ide" => "ide",
            "browser" => "browser",
            "ai_agent" => "ai_agent",
            "shell" => "shell",
            "web_server" => "web_server",
            _ => "unknown",
        };
    }

    private static string BuildScorePayloadJson(NormalizedBehaviorEvent ev)
    {
        // Sidecar entity IDs are opaque state-table keys: send a stable keyed digest instead of
        // raw caller/session identifiers, and bound the surface tag before feature extraction.
        var safeEvent = ev with
        {
            EntityId = BuildOpaqueEntityId(ev.EntityId),
            Surface = NeuralBehaviorFeatureExtractor.RedactText(ev.Surface, MaxSurfaceRunes),
        };
        var (canonical, features, deltaTNorm) = NeuralBehaviorFeatureExtractor.Extract(safeEvent);
        return JsonSerializer.Serialize(new
        {
            entityId = safeEvent.EntityId,
            canonicalText = canonical,
            features,
            deltaT = deltaTNorm,
        }, JsonOptions);
    }

    private static bool TryParseLocalScoreResult(string body, out NeuralScoreResult? score)
    {
        score = null;
        if (string.IsNullOrWhiteSpace(body) || body.Length > EndpointScoreResponseMaxBytes)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(body, new JsonDocumentOptions
            {
                MaxDepth = 8,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
            });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (!TryGetRequiredNumber(root, "riskScore", out var riskScore) ||
                !double.IsFinite(riskScore) || riskScore < 0.0 || riskScore > 1.0 ||
                !TryGetRequiredBool(root, "advisory", out var advisory) ||
                !TryGetRequiredBool(root, "highConfidence", out var highConfidence) ||
                !TryGetRequiredString(root, "family", MaxScoreFamilyLength, out var family) ||
                family.Length == 0 ||
                !root.TryGetProperty("concepts", out var conceptsElement) ||
                conceptsElement.ValueKind != JsonValueKind.Array)
            {
                return false;
            }

            var concepts = new List<string>();
            foreach (var conceptElement in conceptsElement.EnumerateArray())
            {
                if (concepts.Count >= MaxScoreConcepts || conceptElement.ValueKind != JsonValueKind.String)
                {
                    return false;
                }

                var concept = conceptElement.GetString();
                if (concept is null || concept.Length > MaxScoreConceptLength)
                {
                    return false;
                }

                concepts.Add(concept);
            }

            if (!TryGetRequiredNumber(root, "latencyMs", out var latency) ||
                !double.IsFinite(latency) || latency < 0.0 || latency > 60000.0)
            {
                return false;
            }

            NeuralEscalationPayload? escalation = null;
            if (root.TryGetProperty("escalationPayload", out var escalationElement) &&
                escalationElement.ValueKind != JsonValueKind.Null)
            {
                if (escalationElement.ValueKind != JsonValueKind.Object ||
                    !TryGetRequiredString(escalationElement, "encoderVersion", 32, out var encoderVersion) ||
                    encoderVersion.Length == 0 ||
                    !TryGetRequiredString(escalationElement, "embeddingsBase64", 8192, out var embeddingsBase64) ||
                    embeddingsBase64.Length == 0 ||
                    !TryGetFloatArray(escalationElement, "scales", 1, 64, out var scales) ||
                    !TryGetFloatArray(escalationElement, "dts", scales.Count, scales.Count, out var dts))
                {
                    return false;
                }

                escalation = new NeuralEscalationPayload(encoderVersion, embeddingsBase64, scales, dts);
            }

            score = new NeuralScoreResult(
                RiskScore: (float)riskScore,
                Advisory: advisory,
                HighConfidence: highConfidence,
                Family: family,
                Concepts: concepts,
                LatencyMs: (float)latency,
                EscalationPayload: escalation);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryGetRequiredNumber(JsonElement element, string name, out double value)
    {
        value = 0;
        return element.TryGetProperty(name, out var property) &&
               property.ValueKind == JsonValueKind.Number &&
               property.TryGetDouble(out value);
    }

    private static bool TryGetRequiredBool(JsonElement element, string name, out bool value)
    {
        value = false;
        if (!element.TryGetProperty(name, out var property) ||
            property.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            return false;
        }

        value = property.GetBoolean();
        return true;
    }

    private static bool TryGetRequiredString(JsonElement element, string name, int maxLength, out string value)
    {
        value = string.Empty;
        if (!element.TryGetProperty(name, out var property) || property.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var text = property.GetString();
        if (text is null || text.Length > maxLength)
        {
            return false;
        }

        value = text;
        return true;
    }

    private static bool TryGetFloatArray(JsonElement element, string name, int minCount, int maxCount, out List<float> values)
    {
        values = new List<float>();
        if (!element.TryGetProperty(name, out var property) ||
            property.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var count = property.GetArrayLength();
        if (count < minCount || count > maxCount)
        {
            return false;
        }

        foreach (var item in property.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Number ||
                !item.TryGetSingle(out var value) ||
                !float.IsFinite(value))
            {
                values.Clear();
                return false;
            }

            values.Add(value);
        }

        return true;
    }

    private static bool TryReadBoundedUtf8File(string path, int maxBytes, out string text)
    {
        text = string.Empty;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length <= 0 || info.Length > maxBytes)
            {
                return false;
            }

            if (StorageSafety.IsReparsePointInPath(path) || !AreEndpointPermissionsStrict(path))
            {
                return false;
            }

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.SequentialScan);
            if (stream.Length <= 0 || stream.Length > maxBytes)
            {
                return false;
            }

            if (StorageSafety.IsReparsePointInPath(path))
            {
                return false;
            }

            var length = (int)stream.Length;
            var buffer = new byte[length];
            stream.ReadExactly(buffer, 0, length);
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(buffer);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or DecoderFallbackException or PathTooLongException)
        {
            return false;
        }
    }

    internal static bool IsStrictUnixEndpointFileMode(UnixFileMode mode) =>
        (mode & UnixFileMode.UserRead) != 0 &&
        (mode & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                 UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) == 0;

    internal static bool IsStrictUnixEndpointDirectoryMode(UnixFileMode mode) =>
        (mode & UnixFileMode.UserExecute) != 0 &&
        (mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0;

    internal static bool AreEndpointPermissionsStrict(string filePath)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return AreWindowsEndpointPermissionsStrict(filePath);
            }

            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
            {
                var fileMode = File.GetUnixFileMode(filePath);
                if (!IsStrictUnixEndpointFileMode(fileMode))
                {
                    return false;
                }

                var directory = Path.GetDirectoryName(Path.GetFullPath(filePath));
                if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
                {
                    return false;
                }

                return IsStrictUnixEndpointDirectoryMode(File.GetUnixFileMode(directory));
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool AreWindowsEndpointPermissionsStrict(string filePath)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var currentUser = identity.User;
        if (currentUser is null)
        {
            return false;
        }

        var fileInfo = new FileInfo(filePath);
        var fileSecurity = fileInfo.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var owner = fileSecurity.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (!IsTrustedEndpointSid(owner, currentUser))
        {
            return false;
        }

        if (!AreEndpointAccessRulesRestricted(
                fileSecurity.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)),
                currentUser,
                denyAnyOtherPrincipal: true))
        {
            return false;
        }

        var directory = Path.GetDirectoryName(Path.GetFullPath(filePath));
        if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
        {
            return false;
        }

        var directorySecurity = new DirectoryInfo(directory).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var directoryOwner = directorySecurity.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (!IsTrustedEndpointSid(directoryOwner, currentUser))
        {
            return false;
        }

        return AreEndpointAccessRulesRestricted(
            directorySecurity.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)),
            currentUser,
            denyAnyOtherPrincipal: false);
    }

    [SupportedOSPlatform("windows")]
    private static bool IsTrustedEndpointSid(SecurityIdentifier? sid, SecurityIdentifier currentUser)
    {
        if (sid is null)
        {
            return false;
        }

        return sid.Equals(currentUser) ||
               sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
               sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
    }

    [SupportedOSPlatform("windows")]
    private static bool AreEndpointAccessRulesRestricted(
        AuthorizationRuleCollection rules,
        SecurityIdentifier currentUser,
        bool denyAnyOtherPrincipal)
    {
        const FileSystemRights directoryMutationRights =
            FileSystemRights.WriteData |
            FileSystemRights.AppendData |
            FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.WriteAttributes |
            FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership |
            FileSystemRights.Modify |
            FileSystemRights.FullControl;

        foreach (AuthorizationRule rule in rules)
        {
            if (rule is not FileSystemAccessRule fileRule ||
                fileRule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            var sid = fileRule.IdentityReference as SecurityIdentifier;
            if (IsTrustedEndpointSid(sid, currentUser))
            {
                continue;
            }

            if (denyAnyOtherPrincipal)
            {
                return false;
            }

            if ((fileRule.FileSystemRights & directoryMutationRights) != 0)
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryParseEndpointDescriptor(string raw, out NeuralEndpointDescriptor? descriptor)
    {
        descriptor = null;
        if (string.IsNullOrEmpty(raw) || raw.Length > EndpointDescriptorMaxBytes)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(raw, new JsonDocumentOptions
            {
                MaxDepth = 8,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
            });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int? port = null;
            string? token = null;
            int? processId = null;
            string? startedUtc = null;
            string? schemaVersion = null;
            foreach (var property in root.EnumerateObject())
            {
                if (!seen.Add(property.Name))
                {
                    return false;
                }

                var value = property.Value;
                if (string.Equals(property.Name, "port", StringComparison.OrdinalIgnoreCase))
                {
                    if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var parsedPort))
                    {
                        return false;
                    }

                    port = parsedPort;
                }
                else if (string.Equals(property.Name, "token", StringComparison.OrdinalIgnoreCase))
                {
                    if (value.ValueKind != JsonValueKind.String)
                    {
                        return false;
                    }

                    token = value.GetString();
                }
                else if (string.Equals(property.Name, "processId", StringComparison.OrdinalIgnoreCase))
                {
                    if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var parsedPid))
                    {
                        return false;
                    }

                    processId = parsedPid;
                }
                else if (string.Equals(property.Name, "startedUtc", StringComparison.OrdinalIgnoreCase))
                {
                    if (value.ValueKind != JsonValueKind.String)
                    {
                        return false;
                    }

                    startedUtc = value.GetString();
                }
                else if (string.Equals(property.Name, "schemaVersion", StringComparison.OrdinalIgnoreCase))
                {
                    if (value.ValueKind != JsonValueKind.String)
                    {
                        return false;
                    }

                    var sv = value.GetString();
                    if (!string.Equals(sv, "1", StringComparison.Ordinal) &&
                        !string.Equals(sv, "2", StringComparison.Ordinal))
                    {
                        return false;
                    }

                    schemaVersion = sv;
                }
                else
                {
                    return false;
                }
            }

            if (port is null || port < EndpointMinimumPort || port > EndpointMaximumPort ||
                !IsValidEndpointToken(token) ||
                processId is null || processId <= 0 ||
                string.IsNullOrWhiteSpace(startedUtc))
            {
                return false;
            }

            descriptor = new NeuralEndpointDescriptor(port.Value, token!, processId.Value, startedUtc!, schemaVersion);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static async Task<string?> ReadBoundedResponseTextAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        try
        {
            await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var buffer = new byte[Math.Min(maxBytes + 1, 8192)];
            using var ms = new MemoryStream();
            while (true)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct).ConfigureAwait(false);
                if (read <= 0)
                {
                    break;
                }

                if (ms.Length + read > maxBytes)
                {
                    return null;
                }

                ms.Write(buffer, 0, read);
            }

            return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException or ObjectDisposedException)
        {
            return null;
        }
    }

    /// <summary>
    /// Test-only seam for resolving the executable image name of a process ID without spawning
    /// the real sidecar binary. Production always reads the live OS process image.
    /// </summary>
    internal static Func<int, string?>? EndpointProcessImageResolverForTests { get; set; }

    private static bool TryValidateEndpointProcess(int processId, string? startedUtcRaw, DateTimeOffset nowUtc)
    {
        if (processId <= 0)
        {
            return false;
        }

        if (!DateTimeOffset.TryParse(
                startedUtcRaw,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var startedUtc))
        {
            return false;
        }

        // Reject future-dated descriptors; live process StartTime binding below prevents PID reuse
        // without artificially expiring long-running desktop sessions after 24 hours.
        var age = nowUtc - startedUtc;
        if (age < -EndpointFutureSkewTolerance)
        {
            return false;
        }

        try
        {
            using var process = Process.GetProcessById(processId);
            if (process.HasExited)
            {
                return false;
            }

            DateTime processStartUtc;
            try
            {
                processStartUtc = process.StartTime.ToUniversalTime();
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
            {
                return false;
            }

            // Bind the descriptor timestamp to this exact process instance so a stale PID reused
            // by an unrelated process cannot be adopted as the warm sidecar.
            var startedInstanceUtc = startedUtc.UtcDateTime;
            if (startedInstanceUtc < processStartUtc - EndpointProcessStartTolerance ||
                startedInstanceUtc > processStartUtc + EndpointProcessStartMaxLag)
            {
                return false;
            }

            var imageName = ResolveEndpointProcessImage(processId, process);
            return IsNeuraldProcessImageName(imageName);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return false;
        }
    }

    private static string? ResolveEndpointProcessImage(int processId, Process process)
    {
        var resolver = EndpointProcessImageResolverForTests;
        if (resolver is not null)
        {
            return resolver(processId);
        }

        try
        {
            var mainModule = process.MainModule?.FileName;
            if (!string.IsNullOrWhiteSpace(mainModule))
            {
                return mainModule;
            }
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
        }

        try
        {
            return process.ProcessName;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return null;
        }
    }

    internal static bool IsNeuraldProcessImageName(string? imageNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(imageNameOrPath))
        {
            return false;
        }

        var name = imageNameOrPath.Trim();
        var separator = name.LastIndexOfAny(['\\', '/']);
        if (separator >= 0)
        {
            name = name[(separator + 1)..];
        }

        if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            name = name[..^4];
        }

        // Linux /proc/<pid>/stat comm and .NET ProcessName truncate to 15 characters ("locktier-neural").
        return string.Equals(name, "locktier-neurald", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(name, "locktier-neural", StringComparison.OrdinalIgnoreCase);
    }

    private bool TryWriteEndpointDescriptor(int port, string token, int pid, string schemaVersion = "1")
    {
        string? tmp = null;
        try
        {
            var path = DefaultEndpointDescriptorPath();
            var dir = Path.GetDirectoryName(path);
            if (string.IsNullOrWhiteSpace(dir) || StorageSafety.IsReparsePointInPath(dir))
            {
                return false;
            }

            Directory.CreateDirectory(dir);
            if (StorageSafety.IsReparsePointInPath(path))
            {
                return false;
            }

            var json = string.Equals(schemaVersion, "2", StringComparison.Ordinal)
                ? JsonSerializer.Serialize(
                    new NeuralEndpointDescriptor(port, token, pid, DateTimeOffset.UtcNow.ToString("O"), "2"),
                    JsonOptions)
                : JsonSerializer.Serialize(
                    new
                    {
                        port,
                        token,
                        processId = pid,
                        startedUtc = DateTimeOffset.UtcNow.ToString("O"),
                    },
                    JsonOptions);
            var jsonBytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(json);
            var tmpFile = $"{path}.{Guid.NewGuid():N}.tmp";
            tmp = tmpFile;
            if (OperatingSystem.IsWindows())
            {
                if (!TryWriteWindowsOwnerOnlyFile(tmpFile, jsonBytes))
                {
                    return false;
                }
            }
            else
            {
                var options = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                };
                using var fs = new FileStream(tmpFile, options);
                fs.Write(jsonBytes, 0, jsonBytes.Length);
                fs.Flush(flushToDisk: true);
            }

            for (var attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    File.Move(tmpFile, path, overwrite: true);
                    tmp = null;
                    return true;
                }
                catch (Exception ex) when (attempt < 4 && (ex is IOException or UnauthorizedAccessException))
                {
                    Thread.Sleep(20 * (attempt + 1));
                }
            }

            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (tmp is not null)
            {
                try
                {
                    if (File.Exists(tmp))
                    {
                        File.Delete(tmp);
                    }
                }
                catch
                {
                }
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool TryWriteWindowsOwnerOnlyFile(string filePath, byte[] bytes)
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var ownerSid = identity.User;
            if (ownerSid is null)
            {
                return false;
            }

            var security = new FileSecurity();
            security.SetOwner(ownerSid);
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.SetAccessRule(new FileSystemAccessRule(
                ownerSid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            using var fs = FileSystemAclExtensions.Create(
                new FileInfo(filePath),
                FileMode.CreateNew,
                FileSystemRights.Read | FileSystemRights.Write,
                FileShare.None,
                bufferSize: 4096,
                FileOptions.None,
                security);
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal static void TryDeleteEndpointDescriptor(int expectedPid, string? descriptorPath = null)
    {
        try
        {
            var path = string.IsNullOrWhiteSpace(descriptorPath)
                ? DefaultEndpointDescriptorPath()
                : Path.GetFullPath(descriptorPath);
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return;
            }

            if (!TryReadBoundedUtf8File(path, EndpointDescriptorMaxBytes, out var raw) ||
                !TryParseEndpointDescriptor(raw, out var desc) ||
                desc is null ||
                desc.ProcessId != expectedPid)
            {
                return;
            }

            File.Delete(path);
        }
        catch
        {
        }
    }

    internal static void TryDeleteStaleEndpointDescriptor(string? descriptorPath = null)
    {
        try
        {
            var path = string.IsNullOrWhiteSpace(descriptorPath)
                ? DefaultEndpointDescriptorPath()
                : Path.GetFullPath(descriptorPath);
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return;
            }

            if (!TryReadBoundedUtf8File(path, EndpointDescriptorMaxBytes, out var raw) ||
                !TryParseEndpointDescriptor(raw, out var desc) ||
                desc is null ||
                desc.ProcessId <= 0)
            {
                File.Delete(path);
                return;
            }

            var alive = false;
            try
            {
                using var existing = Process.GetProcessById(desc.ProcessId);
                alive = !existing.HasExited && IsNeuraldProcessImageName(existing.ProcessName);
            }
            catch
            {
                alive = false;
            }

            if (!alive)
            {
                File.Delete(path);
            }
        }
        catch
        {
        }
    }

    /// <summary>
    /// Stops any running <c>locktier-neurald</c> process referenced by the loopback endpoint descriptor
    /// and removes the descriptor file so <c>locktier neural disable</c> frees sidecar RAM immediately.
    /// </summary>
    public static bool TryStopRunningSidecarByDescriptor(string? descriptorPath = null)
    {
        var stoppedProcess = false;
        try
        {
            var path = string.IsNullOrWhiteSpace(descriptorPath)
                ? DefaultEndpointDescriptorPath()
                : Path.GetFullPath(descriptorPath);
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return false;
            }

            if (TryReadBoundedUtf8File(path, EndpointDescriptorMaxBytes, out var strictRaw))
            {
                var raw = strictRaw.TrimStart('\uFEFF');

                if (!string.IsNullOrWhiteSpace(raw) &&
                    TryParseEndpointDescriptor(raw, out var desc) &&
                    desc is not null &&
                    desc.ProcessId > 0)
                {
                    try
                    {
                        using var currentProc = Process.GetCurrentProcess();
                        using var existing = Process.GetProcessById(desc.ProcessId);
                        var startMatches = true;
                        if (!string.IsNullOrWhiteSpace(desc.StartedUtc) &&
                            DateTimeOffset.TryParse(desc.StartedUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var expectedStarted))
                        {
                            var actualStarted = new DateTimeOffset(existing.StartTime.ToUniversalTime(), TimeSpan.Zero);
                            startMatches = Math.Abs((actualStarted - expectedStarted.ToUniversalTime()).TotalSeconds) <= 10.0;
                        }

                        if (!existing.HasExited &&
                            existing.SessionId == currentProc.SessionId &&
                            startMatches &&
                            IsNeuraldProcessImageName(existing.ProcessName))
                        {
                            existing.Kill(entireProcessTree: false);
                            existing.WaitForExit(2000);
                            stoppedProcess = true;
                        }
                    }
                    catch
                    {
                    }
                }
            }

            try
            {
                if (File.Exists(path) && !StorageSafety.IsReparsePointInPath(path))
                {
                    File.Delete(path);
                }
            }
            catch
            {
            }
        }
        catch
        {
        }

        return stoppedProcess;
    }

    public const string DefaultSignedBundleBaseUrl = "https://guard.opendkg.org/v1/neural/v1.1.0";
    public const string DefaultLatestV2CatalogUrl = "https://guard.opendkg.org/v1/neural/v2/latest.json";
    public const string DefaultLatestCatalogUrl = "https://guard.opendkg.org/v1/neural/latest.json";
    public const string DefaultTelemetryEndpointUrl = "https://guard.opendkg.org/v1/neural/telemetry";
    public const string DefaultEdgeJudgeEndpointUrl = "https://guard.opendkg.org/v1/neural/judge";
    public const string DefaultObservatoryNeuralUrl = "https://guard.opendkg.org/?focus=neural";

    /// <summary>
    /// Open-source catalog provider abstraction for signed Neural Guard model bundles.
    /// The default implementation always returns the free Community v2 catalog with
    /// automatic fallback to the legacy v1 catalog.
    /// </summary>
    public interface INeuralBundleCatalogProvider
    {
        IReadOnlyList<string> GetCatalogUrls();
    }

    public sealed class CommunityNeuralBundleCatalogProvider : INeuralBundleCatalogProvider
    {
        public static readonly CommunityNeuralBundleCatalogProvider Instance = new();

        public IReadOnlyList<string> GetCatalogUrls() =>
            [DefaultLatestV2CatalogUrl, DefaultLatestCatalogUrl];
    }

    public INeuralBundleCatalogProvider CatalogProvider { get; set; } = CommunityNeuralBundleCatalogProvider.Instance;

    internal Func<HttpMessageHandler>? EdgeJudgeHandlerFactoryForTests { get; set; }

    public static bool CanUseEdgeJudge(NeuralGuardSettings? settings, out string reason)
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            reason = "Strict Offline Mode is active; Edge Neural Judge escalation is blocked (local Stage-1 only).";
            return false;
        }

        if (settings is not null && !settings.EdgeJudgeEnabled)
        {
            reason = "Edge Neural Judge is turned OFF; scoring remains 100% local Stage-1.";
            return false;
        }

        reason = "Hybrid 2-Stage Bridge active: 99.9% stays local; ~0.1% suspicious sequences verify via zero-PII embeddings on guard.opendkg.org.";
        return true;
    }

    /// <summary>
    /// Stage-2 Hybrid Bridge escalation: sends ONLY anonymized quantized behavioral signals
    /// (zero file paths, zero commands, zero user data) to the stateless Edge Neural Judge.
    /// Fails safe to the local Stage-1 verdict on offline mode, rate-limit (429), timeout, or error.
    /// </summary>
    private static readonly HttpClient SharedEdgeJudgeHttpClient = CreateSharedExternalClient(
        connectTimeout: TimeSpan.FromMilliseconds(1500),
        requestTimeout: EdgeJudgeTimeout,
        useProxy: false);

    private static readonly HttpClient SharedCatalogHttpClient = CreateSharedExternalClient(
        connectTimeout: TimeSpan.FromSeconds(5),
        requestTimeout: TimeSpan.FromSeconds(8),
        useProxy: true);

    private static readonly HttpClient SharedTelemetryHttpClient = CreateSharedExternalClient(
        connectTimeout: TimeSpan.FromSeconds(4),
        requestTimeout: TimeSpan.FromSeconds(5),
        useProxy: true);

    private static readonly HttpClient SharedBundleDownloadHttpClient = CreateSharedExternalClient(
        connectTimeout: TimeSpan.FromSeconds(10),
        requestTimeout: TimeSpan.FromSeconds(60),
        useProxy: true);

    private static HttpClient CreateSharedExternalClient(TimeSpan connectTimeout, TimeSpan requestTimeout, bool useProxy)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = useProxy,
            ConnectTimeout = connectTimeout,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        };
        var client = new HttpClient(handler, disposeHandler: true) { Timeout = requestTimeout };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(
            $"LockTier-NeuralGuard/{typeof(NeuralGuardClient).Assembly.GetName().Version?.ToString(3) ?? "1.4.0"}");
        return client;
    }

    public Task<NeuralScoreResult> TryEscalateToEdgeJudgeAsync(
        NeuralScoreResult localScore,
        string? endpointOverride = null,
        string? licenseKeyOverride = null,
        CancellationToken ct = default) =>
        TryEscalateToEdgeJudgeCoreAsync(localScore, _settingsStore, EdgeJudgeHandlerFactoryForTests, endpointOverride, licenseKeyOverride, ct);

    private static async Task<NeuralScoreResult> TryEscalateToEdgeJudgeCoreAsync(
        NeuralScoreResult localScore,
        NeuralGuardSettingsStore settingsStore,
        Func<HttpMessageHandler>? handlerFactoryForTests = null,
        string? endpointOverride = null,
        string? licenseKeyOverride = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(localScore);
        var esc = localScore.EscalationPayload;
        if (esc is null ||
            string.IsNullOrWhiteSpace(esc.EmbeddingsBase64) ||
            esc.Scales is null || esc.Scales.Count == 0 ||
            esc.Dts is null || esc.Dts.Count != esc.Scales.Count)
        {
            return localScore with { EscalationPayload = null };
        }

        var settings = settingsStore.Load();
        if (!CanUseEdgeJudge(settings, out _))
        {
            return localScore with { EscalationPayload = null };
        }

        string targetUrl;
        if (!string.IsNullOrWhiteSpace(endpointOverride))
        {
            targetUrl = endpointOverride.Trim();
        }
        else
        {
#if DEBUG
            targetUrl = Environment.GetEnvironmentVariable("LOCKTIER_NEURAL_EDGE_URL") ?? DefaultEdgeJudgeEndpointUrl;
#else
            targetUrl = DefaultEdgeJudgeEndpointUrl;
#endif
        }

        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out var uri) ||
            !(string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
              (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback)))
        {
            return localScore with { EscalationPayload = null };
        }

        try
        {
            var customHandler = handlerFactoryForTests?.Invoke();
            HttpClient? ephemeralClient = null;
            HttpClient client;
            if (customHandler is not null)
            {
                ephemeralClient = new HttpClient(customHandler, disposeHandler: true)
                {
                    Timeout = EdgeJudgeTimeout,
                };
                ephemeralClient.DefaultRequestHeaders.UserAgent.ParseAdd(
                    $"LockTier-NeuralGuard/{typeof(NeuralGuardClient).Assembly.GetName().Version?.ToString(3) ?? "1.4.0"}");
                client = ephemeralClient;
            }
            else
            {
                client = SharedEdgeJudgeHttpClient;
            }

            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(EdgeJudgeTimeout);

                var rawLicense = !string.IsNullOrWhiteSpace(licenseKeyOverride)
                    ? licenseKeyOverride.Trim()
                    : TryLoadRawEnterpriseLicenseKey();

                var payloadJson = JsonSerializer.Serialize(new
                {
                    encoderVersion = string.IsNullOrWhiteSpace(esc.EncoderVersion) ? "1.1.0" : esc.EncoderVersion.Trim(),
                    embeddingsBase64 = esc.EmbeddingsBase64,
                    scales = esc.Scales,
                    dts = esc.Dts,
                }, JsonOptions);

                using var content = new StringContent(payloadJson, Encoding.UTF8, "application/json");
                using var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = content };
                if (!string.IsNullOrWhiteSpace(rawLicense) &&
                    rawLicense.StartsWith("islic1.", StringComparison.Ordinal) &&
                    rawLicense.Length <= 8192 &&
                    IsAllowedEdgeLicenseHost(uri))
                {
                    request.Headers.TryAddWithoutValidation("X-LockTier-License", rawLicense);
                }

                using var resp = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return localScore with { EscalationPayload = null };
            }

            // Bound response reads to 16 KiB: an oversized or stalled edge response must never
            // buffer unbounded memory or hold the queue worker past the timeout.
            if (resp.Content.Headers.ContentLength is > MaxEdgeResponseBytes)
            {
                return localScore with { EscalationPayload = null };
            }

            var rawBytes = new byte[MaxEdgeResponseBytes + 1];
            var totalBytes = 0;
            await using (var responseStream = await resp.Content.ReadAsStreamAsync(timeoutCts.Token).ConfigureAwait(false))
            {
                while (totalBytes < rawBytes.Length)
                {
                    var read = await responseStream.ReadAsync(
                        rawBytes.AsMemory(totalBytes, rawBytes.Length - totalBytes),
                        timeoutCts.Token).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    totalBytes += read;
                }
            }

            if (totalBytes > MaxEdgeResponseBytes)
            {
                return localScore with { EscalationPayload = null };
            }

            var rawResp = Encoding.UTF8.GetString(rawBytes, 0, totalBytes);
            using var doc = JsonDocument.Parse(rawResp, new JsonDocumentOptions { MaxDepth = 16 });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("riskScore", out var riskEl) ||
                riskEl.ValueKind != JsonValueKind.Number ||
                !riskEl.TryGetDouble(out var riskDouble) ||
                !double.IsFinite(riskDouble) ||
                riskDouble < 0.0 ||
                riskDouble > 1.0)
            {
                return localScore with { EscalationPayload = null };
            }

            var edgeRisk = (float)riskDouble;
            var edgeAdv = root.TryGetProperty("advisory", out var advEl) && advEl.ValueKind == JsonValueKind.True;
            var edgeHigh = root.TryGetProperty("highConfidence", out var highEl) && highEl.ValueKind == JsonValueKind.True;
            var edgeFamily = root.TryGetProperty("family", out var famEl) && famEl.ValueKind == JsonValueKind.String
                ? (famEl.GetString() ?? localScore.Family)
                : localScore.Family;
            var edgeVer = root.TryGetProperty("judgeVersion", out var verEl) && verEl.ValueKind == JsonValueKind.String
                ? verEl.GetString()
                : "edge";
            var edgeTier = root.TryGetProperty("tier", out var tierEl) && tierEl.ValueKind == JsonValueKind.String
                ? tierEl.GetString()
                : "community";

            var edgeConcepts = new List<string>();
            if (root.TryGetProperty("concepts", out var concEl) && concEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in concEl.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        var val = item.GetString();
                        if (!string.IsNullOrWhiteSpace(val))
                        {
                            edgeConcepts.Add(val);
                            if (edgeConcepts.Count >= 12) break;
                        }
                    }
                }
            }

                return new NeuralScoreResult(
                    RiskScore: edgeRisk,
                    Advisory: edgeAdv,
                    HighConfidence: edgeHigh,
                    Family: edgeFamily,
                    Concepts: edgeConcepts.Count > 0 ? edgeConcepts : localScore.Concepts,
                    LatencyMs: localScore.LatencyMs,
                    EscalationPayload: null,
                    EdgeVerified: true,
                    EdgeJudgeVersion: edgeVer,
                    EdgeTier: edgeTier);
            }
            finally
            {
                ephemeralClient?.Dispose();
            }
        }
        catch
        {
            return localScore with { EscalationPayload = null };
        }
    }

    private static string? TryLoadRawEnterpriseLicenseKey()
    {
        try
        {
            var machinePath = OperatingSystem.IsWindows()
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LockTier", "license.key")
                : "/etc/locktier/license.key";
            if (File.Exists(machinePath) && !StorageSafety.IsReparsePointInPath(machinePath))
            {
                var txt = File.ReadAllText(machinePath, Encoding.UTF8).Trim();
                if (txt.StartsWith("islic1.", StringComparison.Ordinal)) return txt;
            }

            var envKey = Environment.GetEnvironmentVariable("LOCKTIER_LICENSE_KEY")?.Trim();
            if (!string.IsNullOrWhiteSpace(envKey) && envKey.StartsWith("islic1.", StringComparison.Ordinal))
            {
                return envKey;
            }

            var localDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localDir))
            {
                var userPath = Path.Combine(localDir, "LockTier", "license.key");
                if (File.Exists(userPath) && !StorageSafety.IsReparsePointInPath(userPath))
                {
                    var txt = File.ReadAllText(userPath, Encoding.UTF8).Trim();
                    if (txt.StartsWith("islic1.", StringComparison.Ordinal)) return txt;
                }
            }
        }
        catch
        {
        }

        return null;
    }

    /// <summary>
    /// Checks <c>guard.opendkg.org/v1/neural/latest.json</c> (300 B) for a newer ECDSA P-256
    /// signed model bundle when Auto-Sync is enabled. Respects Strict Offline Mode and MDM policy.
    /// </summary>
    public async Task<(bool UpdateAvailable, string? LatestVersion, string? BaseUrl)> CheckForModelUpdateAsync(
        string? currentVersion,
        string? catalogUrlOverride = null,
        CancellationToken ct = default)
    {
        if (!CanDownloadModelBundle(out _))
        {
            return (false, null, null);
        }

        var candidateUrls = string.IsNullOrWhiteSpace(catalogUrlOverride)
            ? (CatalogProvider ?? CommunityNeuralBundleCatalogProvider.Instance).GetCatalogUrls()
            : [catalogUrlOverride.Trim()];

        try
        {
            var client = SharedCatalogHttpClient;

            foreach (var candidateUrl in candidateUrls)
            {
                if (string.IsNullOrWhiteSpace(candidateUrl))
                {
                    continue;
                }

                var url = candidateUrl.Trim();
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
                    !(string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                      (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback)))
                {
                    continue;
                }

                try
                {
                    using var resp = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                    if (!resp.IsSuccessStatusCode)
                    {
                        continue;
                    }

                    var raw = await ReadBoundedResponseStringAsync(resp.Content, 8192, ct).ConfigureAwait(false);
                    if (raw is null)
                    {
                        continue;
                    }

                    if (!TryParseLatestCatalogPayload(raw, uri, out var latest, out var baseUrl))
                    {
                        continue;
                    }

                    var curClean = (currentVersion ?? string.Empty).Trim().Split('-', '+')[0];
                    var latClean = latest.Split('-', '+')[0];
                    var isNewer = Version.TryParse(latClean, out var latVer) && Version.TryParse(curClean, out var curVer)
                        ? latVer > curVer
                        : !string.Equals(latest, (currentVersion ?? string.Empty).Trim(), StringComparison.OrdinalIgnoreCase);
                    return (isNewer, latest, baseUrl);
                }
                catch when (!ct.IsCancellationRequested)
                {
                    // Fall through to the next catalog URL (e.g. v2 -> legacy v1 fallback).
                }
            }

            return (false, null, null);
        }
        catch
        {
            return (false, null, null);
        }
    }

    internal static bool TryParseLatestCatalogPayload(
        string raw,
        Uri catalogUri,
        out string latestVersion,
        out string baseUrl)
    {
        latestVersion = string.Empty;
        baseUrl = string.Empty;
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 8192 || catalogUri is null)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(raw);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var root = doc.RootElement;
            var latest = TryReadNonEmptyString(root, "latestVersion")
                         ?? TryReadNonEmptyString(root, "version");
            if (string.IsNullOrWhiteSpace(latest))
            {
                return false;
            }

            var candidateBase = TryReadNonEmptyString(root, "baseUrl");
            if (string.IsNullOrWhiteSpace(candidateBase))
            {
                var manifestUrl = TryReadNonEmptyString(root, "manifestUrl");
                if (string.IsNullOrWhiteSpace(manifestUrl))
                {
                    return false;
                }

                candidateBase = DeriveBaseUrlFromManifestUrl(manifestUrl, catalogUri);
                if (string.IsNullOrWhiteSpace(candidateBase))
                {
                    return false;
                }
            }

            if (!Uri.TryCreate(candidateBase, UriKind.Absolute, out var baseUri) ||
                !IsTrustedBundleBaseUri(baseUri, catalogUri))
            {
                return false;
            }

            latestVersion = latest;
            baseUrl = candidateBase.TrimEnd('/');
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static string? TryReadNonEmptyString(JsonElement root, string propertyName)
    {
        if (root.TryGetProperty(propertyName, out var prop) && prop.ValueKind == JsonValueKind.String)
        {
            var value = prop.GetString()?.Trim();
            if (!string.IsNullOrWhiteSpace(value))
            {
                return value;
            }
        }

        return null;
    }

    private static string? DeriveBaseUrlFromManifestUrl(string manifestUrl, Uri catalogUri)
    {
        if (!Uri.TryCreate(manifestUrl, UriKind.Absolute, out var manifestUri))
        {
            if (!Uri.TryCreate(catalogUri, manifestUrl, out manifestUri))
            {
                return null;
            }
        }

        var builder = new UriBuilder(manifestUri) { Query = string.Empty, Fragment = string.Empty };
        var path = builder.Path.TrimEnd('/');
        var lastSlash = path.LastIndexOf('/');
        if (lastSlash < 0)
        {
            return null;
        }

        var lastSegment = path[(lastSlash + 1)..];
        if (lastSegment.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
        {
            path = path[..lastSlash];
        }

        builder.Path = path;
        return builder.Uri.GetLeftPart(UriPartial.Path).TrimEnd('/');
    }

    private static bool IsTrustedBundleBaseUri(Uri baseUri, Uri catalogUri)
    {
        if (IsAllowedEdgeLicenseHost(baseUri))
        {
            return true;
        }

        // Allow loopback HTTP/HTTPS bundle servers only when the catalog itself was loaded from the
        // same loopback host (used by local integration/unit tests).
        return catalogUri.IsLoopback &&
               baseUri.IsLoopback &&
               (string.Equals(baseUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) &&
               string.Equals(baseUri.Host, catalogUri.Host, StringComparison.OrdinalIgnoreCase);
    }

    public static bool CanShareAnonymousTelemetry(NeuralGuardSettings? settings, out string reason)
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            reason = "Strict Offline Mode is active; anonymous Neural pattern sharing is blocked.";
            return false;
        }

        if (settings is null || !settings.CommunitySharingEnabled)
        {
            reason = "Anonymous Neural pattern sharing is OFF (default).";
            return false;
        }

        reason = "Opt-in anonymous pattern sharing is active (enum family & concept counts only; 0 user data).";
        return true;
    }

    /// <summary>
    /// Sends a strict enum-only anonymous behavioral signal to guard.opendkg.org ONLY when
    /// the user has explicitly enabled Neural Community Sharing and Strict Offline is inactive.
    /// Zero paths, domains, IPs, commands, app names, secrets, or device IDs are ever transmitted.
    /// </summary>
    public async Task<bool> TryShareAnonymousFindingAsync(
        NormalizedBehaviorEvent ev,
        NeuralScoreResult score,
        string modelVersion,
        string? endpointOverride = null,
        CancellationToken ct = default)
    {
        if (ev is null || score is null || !score.HighConfidence)
        {
            return false;
        }

        var settings = _settingsStore.Load();
        if (!CanShareAnonymousTelemetry(settings, out _))
        {
            return false;
        }

        var signal = NeuralTelemetrySanitizer.TryCreateSanitized(
            score.Family,
            score.Concepts,
            ev.Surface,
            modelVersion,
            score.HighConfidence);
        if (signal is null)
        {
            return false;
        }

        var targetUrl = string.IsNullOrWhiteSpace(endpointOverride)
#if DEBUG
            ? (Environment.GetEnvironmentVariable("LOCKTIER_NEURAL_TELEMETRY_URL") ?? DefaultTelemetryEndpointUrl)
#else
            ? DefaultTelemetryEndpointUrl
#endif
            : endpointOverride.Trim();
        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out var uri) ||
            !(string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
              (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback)))
        {
            return false;
        }

        try
        {
            var client = SharedTelemetryHttpClient;
            var json = JsonSerializer.Serialize(new
            {
                family = signal.Family,
                concepts = signal.Concepts,
                surface = signal.Surface,
                model_version = signal.ModelVersion,
                confidence_bucket = signal.ConfidenceBucket,
            });
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var resp = await client.PostAsync(uri, content, ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private static readonly string[] SignedBundleArtifacts =
    [
        "manifest.json",
        "event_encoder_int8.onnx",
        "entity_state_int8.onnx",
        "tokenizer.json",
        "calibration.json",
    ];

    public static bool CanDownloadModelBundle(out string reason)
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            reason = "Strict Offline Mode is active; model bundle download is blocked. Load a signed local bundle folder instead.";
            return false;
        }

        reason = "Ready to download the latest ECDSA P-256 signed Neural Guard bundle from guard.opendkg.org.";
        return true;
    }

    /// <summary>
    /// Downloads the ECDSA P-256 signed Neural Guard model bundle from guard.opendkg.org
    /// into a staging directory, verifies the cryptographic signature + expiry + SHA-256 of every file
    /// BEFORE promoting into the local bundle directory (fail-closed; respects Strict Offline Mode).
    /// </summary>
    public async Task<(bool Ok, string Message, string? BundleDirectory)> DownloadSignedBundleAsync(
        string? baseUrlOverride = null,
        string? destinationDirectory = null,
        CancellationToken ct = default)
    {
        if (!CanDownloadModelBundle(out var offlineReason))
        {
            return (false, offlineReason, null);
        }

        var rawBase = string.IsNullOrWhiteSpace(baseUrlOverride)
#if DEBUG
            ? (Environment.GetEnvironmentVariable("LOCKTIER_NEURAL_CDN_URL") ?? DefaultSignedBundleBaseUrl)
#else
            ? DefaultSignedBundleBaseUrl
#endif
            : baseUrlOverride;
        rawBase = rawBase.Trim().TrimEnd('/');

        if (!Uri.TryCreate(rawBase, UriKind.Absolute, out var baseUri) ||
            !(string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
              (string.Equals(baseUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && baseUri.IsLoopback)))
        {
            return (false, "Neural Guard bundle download URL must use HTTPS.", null);
        }

        var targetDir = string.IsNullOrWhiteSpace(destinationDirectory)
            ? NeuralGuardSettingsStore.DefaultModelDirectory()
            : Path.GetFullPath(destinationDirectory);
        var stagingDir = Path.Combine(
            Path.GetDirectoryName(targetDir) ?? Path.GetTempPath(),
            $"neural-stage-{Guid.NewGuid():N}");

        Directory.CreateDirectory(stagingDir);
        try
        {
            var dlHttp = SharedBundleDownloadHttpClient;

            const long maxArtifactBytes = 16 * 1024 * 1024;
            async Task<(bool Ok, string? Error)> DownloadArtifactAsync(string fileName)
            {
                var url = $"{rawBase}/{fileName}";
                using var resp = await dlHttp.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    return (false, $"Failed to download {fileName} (HTTP {(int)resp.StatusCode}).");
                }

                if (resp.Content.Headers.ContentLength is > maxArtifactBytes)
                {
                    return (false, $"Refused oversized artifact {fileName}.");
                }

                var outPath = Path.Combine(stagingDir, fileName);
                await using var netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using var fs = new FileStream(outPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                var buffer = new byte[65536];
                long written = 0;
                int read;
                while ((read = await netStream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    written += read;
                    if (written > maxArtifactBytes)
                    {
                        return (false, $"Artifact {fileName} exceeded maximum size limit.");
                    }

                    await fs.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                }

                return (true, null);
            }

            // Manifest-first download & ECDSA P-256 verification BEFORE fetching ONNX binaries.
            var (manifestOk, manifestErr) = await DownloadArtifactAsync("manifest.json").ConfigureAwait(false);
            if (!manifestOk)
            {
                return (false, manifestErr!, null);
            }

            var manifestPath = Path.Combine(stagingDir, "manifest.json");
            var manifestVerify = NeuralModelVerifier.VerifyManifestFile(manifestPath, out var requiredArtifacts);
            if (!manifestVerify.IsValid || requiredArtifacts.Count == 0)
            {
                return (false, $"Downloaded manifest rejected: {manifestVerify.Summary}", null);
            }

            foreach (var fileName in requiredArtifacts)
            {
                var (ok, err) = await DownloadArtifactAsync(fileName).ConfigureAwait(false);
                if (!ok)
                {
                    return (false, err!, null);
                }
            }

            // Fail-closed ECDSA P-256 + expiresUtc + SHA-256 verification BEFORE touching targetDir.
            var verify = NeuralModelVerifier.VerifyBundle(stagingDir);
            if (!verify.IsValid)
            {
                return (false, $"Downloaded bundle rejected: {verify.Summary}", null);
            }

            Directory.CreateDirectory(targetDir);
            if (StorageSafety.IsReparsePointInPath(targetDir))
            {
                return (false, "Refused symlinked or junctioned model destination directory.", null);
            }

            // Anti-downgrade: refuse installing an older verified model over a newer verified bundle.
            if (File.Exists(Path.Combine(targetDir, "manifest.json")))
            {
                var existing = NeuralModelVerifier.VerifyBundle(targetDir);
                if (existing.IsValid &&
                    Version.TryParse((verify.ModelVersion ?? string.Empty).TrimStart('v', 'V'), out var newVer) &&
                    Version.TryParse((existing.ModelVersion ?? string.Empty).TrimStart('v', 'V'), out var curVer) &&
                    newVer < curVer)
                {
                    return (false, $"Refused model downgrade from {existing.ModelVersion} to {verify.ModelVersion}.", null);
                }
            }

            // Stop the live sidecar before promoting verified artifacts so Windows mmap/file locks
            // on onnx/weights files never abort the update mid-copy.
            var wasRunning = IsRunning;
            if (wasRunning)
            {
                Stop();
            }

            var filesToPromote = new List<string>(requiredArtifacts.Count + 1) { "manifest.json" };
            filesToPromote.AddRange(requiredArtifacts);

            var promotedTemps = new List<(string TempPath, string DestPath)>(filesToPromote.Count);
            try
            {
                foreach (var fileName in filesToPromote)
                {
                    var destPath = Path.Combine(targetDir, fileName);
                    var tmpPath = destPath + $".{Guid.NewGuid():N}.stage.tmp";
                    using (var src = new FileStream(Path.Combine(stagingDir, fileName), FileMode.Open, FileAccess.Read, FileShare.Read))
                    using (var dst = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        src.CopyTo(dst);
                    }
                    promotedTemps.Add((tmpPath, destPath));
                }

                foreach (var (tmpPath, destPath) in promotedTemps)
                {
                    File.Move(tmpPath, destPath, overwrite: true);
                }

                // Clean up obsolete schema v1 ONNX files when upgrading to schema v2.
                if (string.Equals(verify.SchemaVersion, "2", StringComparison.Ordinal))
                {
                    foreach (var obsolete in NeuralModelVerifier.ObsoleteV1OnnxFiles)
                    {
                        var obsoletePath = Path.Combine(targetDir, obsolete);
                        try
                        {
                            if (File.Exists(obsoletePath))
                            {
                                File.Delete(obsoletePath);
                            }
                        }
                        catch
                        {
                        }
                    }
                }
            }
            finally
            {
                foreach (var (tmpPath, _) in promotedTemps)
                {
                    try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
                }
            }

            if (!string.IsNullOrWhiteSpace(verify.ModelVersion))
            {
                _activeModelVersion = verify.ModelVersion;
            }

            var current = _settingsStore.Load();
            _settingsStore.Save(current with { ModelDirectory = targetDir });
            return (true, $"Downloaded & verified {verify.Summary}", targetDir);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or UnauthorizedAccessException)
        {
            return (false, $"Neural Guard bundle download failed: {ex.Message}", null);
        }
        finally
        {
            try
            {
                if (Directory.Exists(stagingDir))
                {
                    Directory.Delete(stagingDir, recursive: true);
                }
            }
            catch
            {
            }
        }
    }

    private async Task DrainQueueAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var ev in _queue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    var score = await ScoreAsync(ev, ct).ConfigureAwait(false);
                    if (score is not null && score.HighConfidence)
                    {
                        var activeVer = _activeModelVersion;
                        _ = TryShareAnonymousFindingAsync(
                            ev,
                            score,
                            string.IsNullOrWhiteSpace(activeVer) ? "1.3.7" : activeVer,
                            ct: CancellationToken.None);
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    // Keep the background reader alive on transient per-event scoring or handler errors.
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    internal static bool IsAllowedEdgeLicenseHost(Uri uri)
    {
        if (uri is null || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (string.Equals(uri.Host, "guard.opendkg.org", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var managed = LockTier.Core.StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        if (managed.IsEnforced &&
            !string.IsNullOrWhiteSpace(managed.AllowedRelayHost) &&
            string.Equals(uri.Host, managed.AllowedRelayHost.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string path, string? jsonBody, bool includeAdminToken = false)
    {
        int port;
        string token;
        string adminToken;
        lock (_sync)
        {
            port = _port;
            token = _sessionToken;
            adminToken = _adminToken;
        }

        var req = new HttpRequestMessage(method, $"http://127.0.0.1:{port}{path}");
        req.Headers.TryAddWithoutValidation("X-LockTier-Neural-Token", token);
        if (includeAdminToken && !string.IsNullOrEmpty(adminToken))
        {
            req.Headers.TryAddWithoutValidation("X-LockTier-Neural-Admin-Token", adminToken);
        }

        if (jsonBody is not null)
        {
            req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        }

        return req;
    }

    private static int AllocateLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static nint TryBindWindowsKillOnCloseJob(Process proc)
    {
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        nint job = 0;
        try
        {
            job = WindowsJobNative.CreateJobObjectW(0, null);
            if (job == 0) return 0;

            var info = new WindowsJobNative.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = WindowsJobNative.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            var len = Marshal.SizeOf<WindowsJobNative.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
            var ptr = Marshal.AllocHGlobal(len);
            try
            {
                Marshal.StructureToPtr(info, ptr, fDeleteOld: false);
                if (!WindowsJobNative.SetInformationJobObject(job, WindowsJobNative.JobObjectExtendedLimitInformation, ptr, (uint)len))
                {
                    WindowsJobNative.CloseHandle(job);
                    return 0;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }

            if (!WindowsJobNative.AssignProcessToJobObject(job, proc.Handle))
            {
                WindowsJobNative.CloseHandle(job);
                return 0;
            }

            return job;
        }
        catch
        {
            if (job != 0)
            {
                try { WindowsJobNative.CloseHandle(job); } catch { }
            }

            return 0;
        }
    }

    private static void CloseWindowsJobHandle(nint job)
    {
        if (job == 0 || !OperatingSystem.IsWindows()) return;
        try { WindowsJobNative.CloseHandle(job); } catch { }
    }

    private static class WindowsJobNative
    {
        public const int JobObjectExtendedLimitInformation = 9;
        public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

        [StructLayout(LayoutKind.Sequential)]
        public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public nuint MinimumWorkingSetSize;
            public nuint MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public nint Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public nuint ProcessMemoryLimit;
            public nuint JobMemoryLimit;
            public nuint PeakProcessMemoryUsed;
            public nuint PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern nint CreateJobObjectW(nint lpJobAttributes, string? lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetInformationJobObject(nint hJob, int infoType, nint lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AssignProcessToJobObject(nint hJob, nint hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(nint hObject);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _queue.Writer.TryComplete();
        Stop();
        _http.Dispose();
        var acquired = false;
        try
        {
            acquired = _lifecycleGate.Wait(TimeSpan.FromSeconds(1));
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        finally
        {
            if (acquired)
            {
                try { _lifecycleGate.Release(); } catch { }
            }

            try { _lifecycleGate.Dispose(); } catch { }
        }
    }
}
