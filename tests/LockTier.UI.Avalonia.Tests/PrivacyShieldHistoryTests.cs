// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Privacy;
using LockTier.Presentation;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("R95StrictOfflineUi")]
public sealed class PrivacyShieldHistoryTests
{
    [Fact]
    public async Task Expanded_history_app_stays_open_across_refreshes()
    {
        var client = new PrivacyShieldClient(Status(secondApp: false));
        var page = CreatePage(client);
        try
        {
            await page.RefreshCommand.ExecuteAsync(null);

            var group = Assert.Single(page.BlockedHistoryGroups);
            group.IsExpanded = true;

            await page.RefreshCommand.ExecuteAsync(null);

            Assert.Same(group, page.BlockedHistoryGroups[0]);
            Assert.True(page.BlockedHistoryGroups[0].IsExpanded);
        }
        finally
        {
            page.Dispose();
        }
    }

    [Fact]
    public async Task Expanded_history_app_stays_open_when_new_blocks_arrive()
    {
        var client = new PrivacyShieldClient(Status(secondApp: false));
        var page = CreatePage(client);
        try
        {
            await page.RefreshCommand.ExecuteAsync(null);

            var browser = page.BlockedHistoryGroups.First(group => group.AppDisplay == "browser.exe");
            browser.IsExpanded = true;

            client.Status = Status(secondApp: true);
            await page.RefreshCommand.ExecuteAsync(null);

            var refreshed = page.BlockedHistoryGroups.First(group => group.AppDisplay == "browser.exe");
            Assert.True(refreshed.IsExpanded);
            Assert.False(page.BlockedHistoryGroups.First(group => group.AppDisplay == "Second.exe").IsExpanded);
        }
        finally
        {
            page.Dispose();
        }
    }

    [Fact]
    public async Task Collapsed_history_app_stays_collapsed()
    {
        var client = new PrivacyShieldClient(Status(secondApp: false));
        var page = CreatePage(client);
        try
        {
            await page.RefreshCommand.ExecuteAsync(null);

            var group = Assert.Single(page.BlockedHistoryGroups);
            group.IsExpanded = true;
            group.IsExpanded = false;

            await page.RefreshCommand.ExecuteAsync(null);

            Assert.False(page.BlockedHistoryGroups[0].IsExpanded);
        }
        finally
        {
            page.Dispose();
        }
    }

    private static PrivacyShieldPageViewModel CreatePage(IServiceRequestClient client) =>
        new(client, new NullUserInteraction(), new UnsupportedDnsAdapterHelper(), new NoOpTimerFactory());

    private static PrivacyShieldStatus Status(bool secondApp)
    {
        var now = DateTimeOffset.UtcNow;
        var history = new List<PrivacyShieldBlockedEvent>
        {
            new("doubleclick.net", PrivacyCategory.Ads, now) { AppName = "browser.exe", AppPath = @"C:\browser.exe" },
            new("google-analytics.com", PrivacyCategory.Analytics, now.AddMinutes(-1))
            {
                AppName = "browser.exe",
                AppPath = @"C:\browser.exe",
            },
        };

        if (secondApp)
        {
            history.Insert(0, new PrivacyShieldBlockedEvent("ads.example", PrivacyCategory.Ads, now)
            {
                AppName = "Second.exe",
                AppPath = @"C:\Second.exe",
            });
        }

        return new PrivacyShieldStatus
        {
            State = "Active",
            Enabled = true,
            Running = true,
            Port = 53,
            BindAddress = "127.0.0.1, ::1",
            Upstream = "192.168.0.1:53",
            Queries = 10,
            Allowed = 7,
            Blocked = 3,
            Errors = 0,
            RuleCount = 120,
            Settings = new PrivacyShieldSettings { Enabled = true },
            BlockedHistory = history,
        };
    }

    [Fact]
    public async Task Apply_sends_phishing_category_and_all_eight_sources()
    {
        var client = new ConfiguringPrivacyShieldClient(dropLastTwoSources: false);
        var page = CreatePage(client);
        try
        {
            page.Phishing = true;
            foreach (var source in page.Sources)
            {
                source.Enabled = true;
            }

            await page.ApplyCommand.ExecuteAsync(null);

            Assert.NotNull(client.LastConfiguredSettings);
            Assert.True(client.LastConfiguredSettings!.Categories.HasFlag(PrivacyCategory.Phishing));
            Assert.Equal(8, client.LastConfiguredSettings.EnabledSourceIds.Count);
            Assert.Contains("hagezi-tif", client.LastConfiguredSettings.EnabledSourceIds);
            Assert.Contains("phishing-filter", client.LastConfiguredSettings.EnabledSourceIds);
            Assert.True(page.Sources.All(source => source.Enabled));
            Assert.True(string.IsNullOrEmpty(page.LastErrorText));
        }
        finally
        {
            page.Dispose();
        }
    }

    [Fact]
    public async Task Apply_warns_when_service_drops_newly_enabled_sources()
    {
        var client = new ConfiguringPrivacyShieldClient(dropLastTwoSources: true);
        var page = CreatePage(client);
        try
        {
            foreach (var source in page.Sources)
            {
                source.Enabled = true;
            }

            await page.ApplyCommand.ExecuteAsync(null);

            Assert.Contains("hagezi-tif", page.LastErrorText, StringComparison.Ordinal);
            Assert.Contains("phishing-filter", page.LastErrorText, StringComparison.Ordinal);
        }
        finally
        {
            page.Dispose();
        }
    }

    [Fact]
    public async Task Switching_to_Strict_selects_all_sources_and_triggers_configure_and_update()
    {
        var client = new ConfiguringPrivacyShieldClient(dropLastTwoSources: false);
        var page = CreatePage(client);
        try
        {
            await page.RefreshCommand.ExecuteAsync(null);
            // Start from Balanced with only a subset enabled
            page.SelectedProfile = page.Profiles.First(p => p.Value == PrivacyShieldProfile.Balanced);
            foreach (var source in page.Sources)
            {
                source.Enabled = source.Id == "oisd-big";
            }

            client.ResetRecordedCalls();

            // Switching to Strict must check ALL sources (including hagezi-native-winoffice),
            // enable all categories, and automatically configure + update sources.
            page.SelectedProfile = page.Profiles.First(p => p.Value == PrivacyShieldProfile.Strict);
            await page.PendingSelectionSyncTask;

            Assert.All(page.Sources, source => Assert.True(source.Enabled, $"Expected {source.Id} to be enabled under Strict"));
            Assert.True(page.Telemetry && page.Ads && page.Tracking && page.Analytics && page.Malware && page.Phishing);
            Assert.NotNull(client.LastConfiguredSettings);
            Assert.Equal(PrivacyShieldSourceCatalog.All.Count, client.LastConfiguredSettings!.EnabledSourceIds.Count);
            Assert.Contains("hagezi-native-winoffice", client.LastConfiguredSettings.EnabledSourceIds);
            Assert.Equal(1, client.ConfigureCallCount);
            Assert.Equal(1, client.SourcesUpdateCallCount);
        }
        finally
        {
            page.Dispose();
        }
    }

    [Fact]
    public async Task SelectAllSources_checks_all_sources_and_triggers_configure_and_update()
    {
        var client = new ConfiguringPrivacyShieldClient(dropLastTwoSources: false);
        var page = CreatePage(client);
        try
        {
            await page.RefreshCommand.ExecuteAsync(null);
            foreach (var source in page.Sources)
            {
                source.Enabled = false;
            }

            client.ResetRecordedCalls();

            await page.SelectAllSourcesCommand.ExecuteAsync(null);

            Assert.All(page.Sources, source => Assert.True(source.Enabled, $"Expected {source.Id} to be enabled by SelectAllSources"));
            Assert.NotNull(client.LastConfiguredSettings);
            Assert.Equal(PrivacyShieldSourceCatalog.All.Count, client.LastConfiguredSettings!.EnabledSourceIds.Count);
            Assert.Equal(1, client.ConfigureCallCount);
            Assert.Equal(1, client.SourcesUpdateCallCount);
        }
        finally
        {
            page.Dispose();
        }
    }

    private sealed class ConfiguringPrivacyShieldClient(bool dropLastTwoSources) : IServiceRequestClient
    {
        private PrivacyShieldStatus _currentStatus = Status(secondApp: false);

        public PrivacyShieldSettings? LastConfiguredSettings { get; private set; }

        public int ConfigureCallCount { get; private set; }

        public int SourcesUpdateCallCount { get; private set; }

        public void ResetRecordedCalls()
        {
            LastConfiguredSettings = null;
            ConfigureCallCount = 0;
            SourcesUpdateCallCount = 0;
        }

        public Task<T> SendAsync<T>(string command, object? payload, CancellationToken cancellationToken)
        {
            if (command == IpcCommandTypes.PrivacyConfigure && payload is PrivacyShieldSettings settings)
            {
                ConfigureCallCount++;
                LastConfiguredSettings = settings;
                var keptSources = dropLastTwoSources
                    ? settings.EnabledSourceIds
                        .Where(id => id is not ("hagezi-tif" or "phishing-filter"))
                        .ToArray()
                    : settings.EnabledSourceIds;
                var effective = settings with { EnabledSourceIds = keptSources };
                _currentStatus = new PrivacyShieldStatus
                {
                    State = "Active",
                    Enabled = effective.Enabled,
                    Running = effective.Enabled,
                    Port = effective.Port,
                    BindAddress = "127.0.0.1",
                    Upstream = effective.UpstreamDns,
                    Queries = 0,
                    Allowed = 0,
                    Blocked = 0,
                    Errors = 0,
                    RuleCount = effective.EnabledSourceIds.Count * 100_000,
                    Settings = effective,
                };
                return Task.FromResult((T)(object)_currentStatus);
            }

            if (command == IpcCommandTypes.PrivacySourcesUpdate)
            {
                SourcesUpdateCallCount++;
                return Task.FromResult((T)(object)_currentStatus);
            }

            if (command == IpcCommandTypes.PrivacyStatus)
            {
                return Task.FromResult((T)(object)_currentStatus);
            }

            throw new ServiceUnavailableException(IpcErrorCodes.NotSupported, "not supported");
        }
    }

    private sealed class PrivacyShieldClient(PrivacyShieldStatus status) : IServiceRequestClient
    {
        public PrivacyShieldStatus Status { get; set; } = status;

        public Task<T> SendAsync<T>(string command, object? payload, CancellationToken cancellationToken)
        {
            if (command != IpcCommandTypes.PrivacyStatus)
            {
                throw new ServiceUnavailableException(IpcErrorCodes.NotSupported, "not supported");
            }

            return Task.FromResult((T)(object)Status);
        }
    }

    private sealed class NoOpTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new NoOpTimer();

        private sealed class NoOpTimer : IUiTimer
        {
            public TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(2);

            public bool IsEnabled { get; private set; }

            public event EventHandler? Tick
            {
                add { }
                remove { }
            }

            public void Start() => IsEnabled = true;

            public void StopTimer() => IsEnabled = false;

            public void Dispose()
            {
            }
        }
    }
}
