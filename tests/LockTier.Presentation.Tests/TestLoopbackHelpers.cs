// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation.Tests;

/// <summary>
/// Shared zero-flake loopback helpers for presentation/gateway/hook tests:
/// - <see cref="MockNeuraldServer"/> runs on a dedicated background Thread (immune to ThreadPool
///   starvation on 2-vCPU CI runners) with full Content-Length + HTTP 100-continue handling.
/// - <see cref="SafeCloseHttpListener"/> guards macOS HttpListener teardown exceptions.
/// </summary>
internal static class TestLoopbackHelpers
{
    public static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public static void SafeCloseHttpListener(HttpListener? listener)
    {
        if (listener is null)
        {
            return;
        }

        try { listener.Stop(); } catch (HttpListenerException) { } catch (ObjectDisposedException) { }
        try { listener.Close(); } catch (HttpListenerException) { } catch (ObjectDisposedException) { }
    }

    public sealed record CapturedNeuralRequest(string CanonicalText, double[] Features);

    public sealed class MockNeuraldServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Thread _acceptThread;
        private readonly string _family;
        private readonly double _riskScore;
        private int _requestCount;
        private readonly List<CapturedNeuralRequest> _captured = [];

        public int Port { get; }
        public string Token { get; } = new string('a', 64);
        public int RequestCount => Volatile.Read(ref _requestCount);
        public CapturedNeuralRequest[] CapturedRequests
        {
            get { lock (_captured) { return _captured.ToArray(); } }
        }

        public MockNeuraldServer(string family = "webshell_aof", double riskScore = 0.96)
        {
            _family = family;
            _riskScore = riskScore;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptThread = new Thread(ServeLoop) { IsBackground = true, Name = "TestMockNeuraldServer" };
            _acceptThread.Start();
        }

        private void ServeLoop()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = _listener.AcceptTcpClient(); }
                catch { break; }

                try { HandleClient(client); }
                catch { }
            }
        }

        private void HandleClient(TcpClient client)
        {
            using (client)
            using (var stream = client.GetStream())
            {
                stream.ReadTimeout = 5000;
                stream.WriteTimeout = 5000;
                var ms = new MemoryStream();
                var buffer = new byte[4096];
                int headerEnd = -1;
                int contentLength = 0;
                while (!_cts.IsCancellationRequested)
                {
                    var read = stream.Read(buffer, 0, buffer.Length);
                    if (read <= 0) break;

                    ms.Write(buffer, 0, read);
                    if (headerEnd < 0)
                    {
                        var current = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
                        headerEnd = current.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                        if (headerEnd >= 0)
                        {
                            var expectContinue = false;
                            foreach (var line in current[..headerEnd].Split("\r\n"))
                            {
                                if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase) &&
                                    int.TryParse(line["Content-Length:".Length..].Trim(), out var parsed))
                                {
                                    contentLength = parsed;
                                }
                                else if (line.StartsWith("Expect:", StringComparison.OrdinalIgnoreCase) &&
                                         line.Contains("100-continue", StringComparison.OrdinalIgnoreCase))
                                {
                                    expectContinue = true;
                                }
                            }

                            if (expectContinue && ms.Length < headerEnd + 4 + contentLength)
                            {
                                var cont = "HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray();
                                stream.Write(cont, 0, cont.Length);
                                stream.Flush();
                            }
                        }
                    }

                    if (headerEnd >= 0 && ms.Length >= headerEnd + 4 + contentLength)
                    {
                        break;
                    }
                }

                var raw = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
                var body = headerEnd >= 0 ? raw[(headerEnd + 4)..] : "";
                try
                {
                    using var doc = JsonDocument.Parse(body);
                    var cText = doc.RootElement.GetProperty("canonicalText").GetString() ?? "";
                    var feats = doc.RootElement.GetProperty("features").EnumerateArray().Select(e => e.GetDouble()).ToArray();
                    lock (_captured) { _captured.Add(new CapturedNeuralRequest(cText, feats)); }
                }
                catch
                {
                }

                Interlocked.Increment(ref _requestCount);
                var respBody = JsonSerializer.Serialize(new
                {
                    highConfidence = true,
                    riskScore = _riskScore,
                    family = _family,
                });
                var resp =
                    "HTTP/1.1 200 OK\r\n" +
                    "Content-Type: application/json\r\n" +
                    $"Content-Length: {Encoding.UTF8.GetByteCount(respBody)}\r\n" +
                    "Connection: close\r\n\r\n" +
                    respBody;
                var bytes = Encoding.UTF8.GetBytes(resp);
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush();
                try { client.Client.Shutdown(SocketShutdown.Send); } catch { }
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            try { _listener.Stop(); } catch { }
            try { _acceptThread.Join(1000); } catch { }
            _cts.Dispose();
        }
    }
}
