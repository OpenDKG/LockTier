// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Firewall;
using LockTier.Infrastructure.Linux.Nft;
using Xunit;

namespace LockTier.Infrastructure.Linux.Nft.Tests;

public sealed class Wave3LinuxFirewallTests
{
    [Fact]
    public void Unshare_mount_namespace_without_container_cgroup_or_netns_is_still_herded_tp_retention()
    {
        var fs = new FakeCgroupFs();
        fs.AddBinary("/usr/bin/curl");
        fs.AddProcess(101, "/usr/bin/curl", "user.slice/user-1000.slice/session-1.scope");

        var manager = new AppCgroupManager(
            fs,
            readMountNamespace: _ => "mnt:[4026532999]",
            readSelfMountNamespace: () => "mnt:[4026531840]",
            readNetNamespace: _ => "net:[4026531992]",
            readSelfNetNamespace: () => "net:[4026531992]");

        Assert.True(manager.TryResolve("/usr/bin/curl", out var target, out _));
        var report = manager.Attribute();

        var placement = Assert.Single(report.Placements);
        Assert.Equal(101, placement.Pid);
        Assert.True(placement.Moved);
        Assert.Equal(target, placement.TargetCgroup);
    }

    [Fact]
    public void Genuine_rootless_flatpak_and_different_netns_containers_are_exempted_fp_fix()
    {
        var fs = new FakeCgroupFs();
        const string flatpakFirefox = "/var/lib/flatpak/app/org.mozilla.firefox/current/active/files/bin/firefox";
        fs.AddBinary(flatpakFirefox);
        fs.AddBinary("/usr/bin/curl");
        // 1. Genuine rootless Flatpak in user.slice with different mount ns and Flatpak exe path
        fs.AddProcess(201, flatpakFirefox, "user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-1.scope");
        // 2. Rootless container with different mount ns AND different net ns
        fs.AddProcess(202, "/usr/bin/curl", "user.slice/user-1000.slice/session-2.scope");

        var manager = new AppCgroupManager(
            fs,
            readMountNamespace: _ => "mnt:[4026532999]",
            readSelfMountNamespace: () => "mnt:[4026531840]",
            readNetNamespace: pid => pid == 202 ? "net:[4026539999]" : "net:[4026531992]",
            readSelfNetNamespace: () => "net:[4026531992]");

        Assert.True(manager.TryResolve(flatpakFirefox, out _, out _));
        Assert.True(manager.TryResolve("/usr/bin/curl", out _, out _));
        var report = manager.Attribute();

        Assert.Empty(report.Placements);
    }

    [Fact]
    public void Unshare_with_spoofed_flatpak_or_container_user_scope_still_herds_host_binary()
    {
        var fs = new FakeCgroupFs();
        fs.AddBinary("/usr/bin/curl");
        fs.AddProcess(211, "/usr/bin/curl", "user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-bypass-1.scope");
        fs.AddProcess(212, "/usr/bin/curl", "user.slice/user-1000.slice/user@1000.service/app.slice/libpod-bypass-1.scope");
        fs.AddProcess(213, "/usr/bin/curl", "user.slice/user-1000.slice/user@1000.service/app.slice/docker-bypass-1.scope");

        var manager = new AppCgroupManager(
            fs,
            readMountNamespace: _ => "mnt:[4026532999]",
            readSelfMountNamespace: () => "mnt:[4026531840]",
            readNetNamespace: _ => "net:[4026531992]",
            readSelfNetNamespace: () => "net:[4026531992]");

        Assert.True(manager.TryResolve("/usr/bin/curl", out var target, out _));
        var report = manager.Attribute();

        Assert.Equal([211, 212, 213], report.Placements.Select(p => p.Pid).Order());
        Assert.All(report.Placements, p =>
        {
            Assert.True(p.Moved);
            Assert.Equal(target, p.TargetCgroup);
        });
    }

    [Fact]
    public void Snap_bin_symlinks_resolve_to_distinct_snap_prefixes_instead_of_usr_bin_snap()
    {
        var fs = new FakeCgroupFs();
        fs.AddSymlink("/snap/bin/firefox", "/usr/bin/snap");
        fs.AddSymlink("/snap/bin/code", "/usr/bin/snap");
        fs.AddBinary("/snap/firefox");
        fs.AddBinary("/snap/code");

        var manager = new AppCgroupManager(fs);

        Assert.True(manager.TryResolve("/snap/bin/firefox", out var firefoxCg, out _));
        Assert.True(manager.TryResolve("/snap/bin/code", out var codeCg, out _));
        Assert.NotEqual(firefoxCg, codeCg);
        Assert.Equal("/snap/firefox", AppCgroupManager.MatchApp("/snap/firefox/4173/usr/lib/firefox/firefox", manager.Apps.Keys));
        Assert.Null(AppCgroupManager.MatchApp("/usr/bin/snap", manager.Apps.Keys));
    }

    [Fact]
    public void Unshare_with_spoofed_snap_user_scope_still_herds_host_binary_and_explicit_snap_rule_herds_snap()
    {
        var fs = new FakeCgroupFs();
        fs.AddBinary("/usr/bin/curl");
        fs.AddSymlink("/var/lib/snapd/snap/bin/firefox", "/usr/bin/snap");
        fs.AddBinary("/var/lib/snapd/snap/firefox");

        // 1. Attacker runs `systemd-run --user --scope --unit=snap.bypass unshare -U -m -r /usr/bin/curl`
        fs.AddProcess(301, "/usr/bin/curl", "user.slice/user-1000.slice/user@1000.service/app.slice/snap.bypass.scope");
        // 2. Genuine Snap process under /var/lib/snapd/snap/firefox sharing host netns
        fs.AddProcess(302, "/var/lib/snapd/snap/firefox/4173/usr/lib/firefox/firefox", "user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-1.scope");

        var manager = new AppCgroupManager(
            fs,
            readMountNamespace: _ => "mnt:[4026532999]",
            readSelfMountNamespace: () => "mnt:[4026531840]",
            readNetNamespace: _ => "net:[4026531992]",
            readSelfNetNamespace: () => "net:[4026531992]");

        Assert.True(manager.TryResolve("/usr/bin/curl", out var curlCg, out _));
        Assert.True(manager.TryResolve("/var/lib/snapd/snap/bin/firefox", out var snapCg, out _));

        var report = manager.Attribute();

        Assert.Contains(report.Placements, p => p.Pid == 301 && p.Moved && p.TargetCgroup == curlCg);
        Assert.Contains(report.Placements, p => p.Pid == 302 && p.Moved && p.TargetCgroup == snapCg);
        Assert.Equal(
            SourceCgroupKind.AppScope,
            manager.Classify("user.slice/user-1000.slice/user@1000.service/snap.firefox.firefox-1.scope"));
    }

    [Fact]
    public void NftRuleCompiler_coalesces_overlapping_cidrs_and_ranges_while_preserving_disjoint_entries()
    {
        Assert.True(NftRuleCompiler.NftAddressSet.TryParse(
            ["10.0.0.0/8", "10.1.0.0/16", "10.2.3.4", "192.168.1.1-192.168.1.10", "192.168.1.5-192.168.1.20"],
            out var set,
            out var error));
        Assert.Equal(string.Empty, error);
        Assert.Equal(["10.0.0.0/8", "192.168.1.1-192.168.1.20"], set.V4);

        Assert.True(NftRuleCompiler.NftAddressSet.TryParse(
            ["2001:db8::/32", "2001:db8:1::/48", "2001:db9::/32"],
            out var v6Set,
            out var v6Error));
        Assert.Equal(string.Empty, v6Error);
        Assert.Equal(["2001:db8::/32", "2001:db9::/32"], v6Set.V6);
    }

    private sealed class FakeCgroupFs : ICgroupFs
    {
        private readonly Dictionary<string, string> _resolvedPaths = new(StringComparer.Ordinal);
        private readonly HashSet<string> _cgroups = new(StringComparer.Ordinal);
        private readonly Dictionary<int, (string Exe, string Cgroup)> _procs = [];

        public void AddBinary(string path) => _resolvedPaths[path] = path;
        public void AddSymlink(string link, string target) => _resolvedPaths[link] = target;
        public void AddProcess(int pid, string exe, string cgroup) => _procs[pid] = (exe, cgroup);

        public bool CgroupExists(string cgroupPath) => _cgroups.Contains(cgroupPath);
        public void CreateCgroup(string cgroupPath) => _cgroups.Add(cgroupPath);
        public bool TryRemoveCgroup(string cgroupPath) => _cgroups.Remove(cgroupPath);
        public IReadOnlyList<string> ListChildCgroups(string parentCgroup) =>
            _cgroups.Where(c => c.StartsWith(parentCgroup + "/", StringComparison.Ordinal)).ToList();
        public IReadOnlyList<int> ReadProcs(string cgroupPath) =>
            _procs.Where(p => string.Equals(p.Value.Cgroup, cgroupPath, StringComparison.Ordinal)).Select(p => p.Key).ToList();
        public void MoveProcess(int pid, string targetCgroup) => _procs[pid] = (_procs[pid].Exe, targetCgroup);
        public IReadOnlyList<int> ListPids() => _procs.Keys.ToList();
        public string? ReadProcessExe(int pid) => _procs.TryGetValue(pid, out var p) ? p.Exe : null;
        public string? ReadProcessCgroup(int pid) => _procs.TryGetValue(pid, out var p) ? p.Cgroup : null;
        public int? ReadParentPid(int pid) => null;
        public string? ResolveAppPath(string appPath) => _resolvedPaths.TryGetValue(appPath, out var r) ? r : null;
    }
}
