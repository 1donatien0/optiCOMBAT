using System.Net;
using System.Net.Sockets;
using System.Text;
using optiCombat.Localization;
using optiCombat.Models;
using optiCombat.Services;
using optiCombat.Tests.TestSupport;

namespace optiCombat.Tests;

/// <summary>Faux démon clamd (TCP local) : PING, nSCAN, nCONTSCAN.</summary>
internal sealed class FakeClamdServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;

    public FakeClamdServer(Func<string, string> respond)
    {
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _loop = Task.Run(async () =>
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false); }
                catch { return; }
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        var stream = client.GetStream();
                        using var reader = new StreamReader(stream, Encoding.UTF8, false, 1024, leaveOpen: true);
                        var cmd = await reader.ReadLineAsync().ConfigureAwait(false) ?? string.Empty;
                        lock (Commands)
                            Commands.Add(cmd);
                        var reply = Encoding.UTF8.GetBytes(respond(cmd));
                        await stream.WriteAsync(reply).ConfigureAwait(false);
                        await stream.FlushAsync().ConfigureAwait(false);
                    }
                });
            }
        });
    }

    public int Port { get; }

    public List<string> Commands { get; } = new();

    public ClamdClient Client() => new("127.0.0.1", Port);

    public void Dispose()
    {
        _cts.Cancel();
        _listener.Stop();
        try { _loop.Wait(2000); } catch { }
        _cts.Dispose();
    }
}

[Collection("OpticombatPrefs")]
public sealed class ClamdTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "oc_clamd_" + Guid.NewGuid().ToString("N"));
    private readonly string _samples;
    private readonly FixedPreferencesAccessor _prefs = new(new UserPreferences { UseClamdEngine = true });
    private readonly FixedExclusionsAccessor _exclusions = new(new ExclusionSettings());

    public ClamdTests()
    {
        LocalizationService.ApplyCulture("fr-FR");
        OpticombatDataRoots.TestRootOverride = _root;
        _samples = Path.Combine(_root, "samples");
        Directory.CreateDirectory(_samples);
    }

    public void Dispose()
    {
        OpticombatDataRoots.TestRootOverride = TestDataRoot.Session;
        try { Directory.Delete(_root, true); } catch { }
    }

    private string Sample(string name)
    {
        var p = Path.Combine(_samples, name);
        File.WriteAllText(p, "x");
        return p;
    }

    private ClamdEngine Engine(FakeClamdServer server, bool ready = true) =>
        new(_prefs, _exclusions, _ => Task.FromResult(ready), server.Client, new ClamAvEngine(Path.Combine(_root, "none"), _exclusions));

    [Fact]
    public async Task Client_ping_scan_and_contscan()
    {
        using var server = new FakeClamdServer(cmd => cmd switch
        {
            "PING" => "PONG\n",
            _ when cmd.StartsWith("nSCAN ", StringComparison.Ordinal) => cmd[6..] + ": OK\n",
            _ => "a: OK\nb: Win.Test FOUND\n",
        });
        using var client = server.Client();

        Assert.True(await client.PingAsync());
        var file = Sample("one.txt");
        var single = await client.ScanFileAsync(file);
        Assert.True(single.Completed);
        Assert.Equal(file + ": OK", single.Text);
        var multi = await client.ScanRecursiveAsync(_samples);
        Assert.True(multi.Completed);
        Assert.Contains("Win.Test FOUND", multi.Text, StringComparison.Ordinal);
        Assert.Equal(2, multi.Text.Split('\n').Length);
        Assert.Contains(server.Commands, c => c.StartsWith("nCONTSCAN ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Engine_file_and_folder_scans_parse_clamd_output()
    {
        var bad = Sample("bad.bin");
        var ok = Sample("ok.txt");
        using var server = new FakeClamdServer(cmd => cmd.StartsWith("nSCAN ", StringComparison.Ordinal)
            ? $"{bad}: Win.Test.Clamd FOUND\n"
            : $"{ok}: OK\n{bad}: Win.Test.Clamd FOUND\n");
        var engine = Engine(server);

        var file = await engine.ScanFileAsync(bad);
        Assert.Equal(ScanStatus.Completed, file.Status);
        Assert.Equal("Win.Test.Clamd", Assert.Single(file.Threats).VirusName);
        Assert.Equal(1, file.FilesScanned);
        Assert.Equal("clamd", ClamdEngine.LastMode);

        var folder = await engine.ScanFolderAsync(_samples);
        Assert.Single(folder.Threats);
        Assert.Equal(2, folder.FilesScanned);

        var list = await engine.ScanFileListAsync(new[] { bad, ok, Path.Combine(_samples, "absent") }, _samples);
        Assert.Equal(2, list.Threats.Count); // un SCAN par fichier existant
        Assert.Equal(2, list.FilesScanned);

        var empty = await engine.ScanFileListAsync(Array.Empty<string>(), _samples);
        Assert.Equal(0, empty.FilesScanned);
    }

    [Fact]
    public async Task Engine_not_ready_or_disabled_throws_and_missing_targets_are_rejected()
    {
        using var server = new FakeClamdServer(_ => "PONG\n");
        var notReady = Engine(server, ready: false);
        await Assert.ThrowsAsync<InvalidOperationException>(() => notReady.ScanFileAsync(Sample("n.txt")));
        await Assert.ThrowsAsync<InvalidOperationException>(() => notReady.ScanFileListAsync(new[] { Sample("m.txt") }, _samples));
        await Assert.ThrowsAsync<FileNotFoundException>(() => notReady.ScanFileAsync(Path.Combine(_samples, "absent")));
        await Assert.ThrowsAsync<DirectoryNotFoundException>(() => notReady.ScanFolderAsync(Path.Combine(_samples, "absent")));

        _prefs.Current.UseClamdEngine = false;
        Assert.False(await Engine(server).TryEnsureReadyAsync());
        Assert.False(Engine(server).IsClamAvInstalled());
    }

    [Fact]
    public async Task Unreachable_daemon_throws_so_the_composite_falls_back_to_clamscan()
    {
        int port;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            port = ((IPEndPoint)probe.LocalEndpoint).Port;
        }
        var engine = new ClamdEngine(_prefs, _exclusions, _ => Task.FromResult(true),
            () => new ClamdClient("127.0.0.1", port), new ClamAvEngine(Path.Combine(_root, "none"), _exclusions));

        // Plus de ScanStatus.Error : l'exception remonte au backend composite (repli clamscan).
        await Assert.ThrowsAnyAsync<Exception>(() => engine.ScanFileAsync(Sample("e.txt")));
    }

    [Fact]
    public async Task Error_lines_only_throw_instead_of_reporting_a_clean_scan()
    {
        var locked = Sample("locked.sys");
        using var server = new FakeClamdServer(_ => $"{locked}: Can't open file or directory ERROR\n");
        var engine = Engine(server);

        await Assert.ThrowsAsync<IOException>(() => engine.ScanFileAsync(locked));
        await Assert.ThrowsAsync<IOException>(() => engine.ScanFolderAsync(_samples));
    }

    [Fact]
    public async Task Error_lines_mixed_with_verdicts_keep_the_scanned_results()
    {
        var bad = Sample("bad.bin");
        var locked = Sample("locked.sys");
        using var server = new FakeClamdServer(_ =>
            $"{locked}: Can't open file or directory ERROR\n{bad}: Win.Test.Clamd FOUND\n");
        var engine = Engine(server);

        var folder = await engine.ScanFolderAsync(_samples);

        Assert.Equal(ScanStatus.Completed, folder.Status);
        Assert.Equal("Win.Test.Clamd", Assert.Single(folder.Threats).VirusName);
    }

    [Fact]
    public async Task Truncated_reply_throws_instead_of_reporting_a_clean_scan()
    {
        var file = Sample("t.txt");
        using var server = new FakeClamdServer(_ => $"{file}: O");
        var engine = Engine(server);

        await Assert.ThrowsAnyAsync<IOException>(() => engine.ScanFileAsync(file));
        await Assert.ThrowsAnyAsync<IOException>(() => engine.ScanFolderAsync(_samples));
    }

    [Fact]
    public async Task Host_starts_clamd_then_waits_for_pong_and_stops_it()
    {
        var bin = Path.Combine(_root, "clamav");
        var clamd = FakeTools.Install(bin, "clamd.exe");
        FakeTools.Script(clamd, delayMs: 30_000); // reste actif comme un démon
        var pings = 0;
        using var host = new ClamdHost(bin, Path.Combine(_root, "db"),
            _ => Task.FromResult(Interlocked.Increment(ref pings) > 2), TimeSpan.FromSeconds(10));

        Assert.True(host.IsBinaryPresent);
        Assert.True(await host.EnsureRunningAsync());
        Assert.True(host.IsProcessRunning);
        Assert.True(File.Exists(ClamdConfSupport.GetConfPath()));
        Assert.StartsWith(_root, ClamdConfSupport.GetConfPath(), StringComparison.Ordinal);
        var call = Assert.Single(FakeTools.Calls(clamd));
        Assert.StartsWith("--config-file=", call[0], StringComparison.Ordinal);

        Assert.True(await host.EnsureRunningAsync()); // déjà joignable : pas de relance
        Assert.Single(FakeTools.Calls(clamd));

        host.Stop();
        Assert.False(host.IsProcessRunning);
    }

    [Fact]
    public async Task Host_without_binary_or_pong_gives_up()
    {
        using var missing = new ClamdHost(Path.Combine(_root, "none"), _root, _ => Task.FromResult(false), TimeSpan.FromSeconds(1));
        Assert.False(missing.IsBinaryPresent);
        Assert.False(await missing.EnsureRunningAsync());

        var bin = Path.Combine(_root, "clamav2");
        var clamd = FakeTools.Install(bin, "clamd.exe");
        FakeTools.Script(clamd, delayMs: 30_000);
        using var silent = new ClamdHost(bin, _root, _ => Task.FromResult(false), TimeSpan.FromMilliseconds(900));
        Assert.False(await silent.EnsureRunningAsync());
        silent.Dispose();
        silent.Dispose(); // idempotent
        Assert.False(silent.IsProcessRunning);
    }

    [Theory]
    [InlineData("Jean Pierre")]
    [InlineData("JeanPierre")]
    public async Task Host_passes_the_config_path_as_one_argument(string profile)
    {
        OpticombatDataRoots.TestRootOverride = Path.Combine(_root, profile);
        var conf = ClamdConfSupport.GetConfPath();
        var expected = "--config-file=" + conf;

        var bin = Path.Combine(_root, "clamav3");
        var clamd = FakeTools.Install(bin, "clamd.exe");
        FakeTools.Script(clamd, delayMs: 30_000);

        // Le faux démon ne répond que s'il a reçu le chemin complet de la configuration.
        using var host = new ClamdHost(bin, Path.Combine(_root, "db"), _ =>
        {
            try
            {
                var calls = FakeTools.Calls(clamd);
                return Task.FromResult(calls.Count == 1 && calls[0].SequenceEqual(new[] { expected }));
            }
            catch (IOException)
            {
                return Task.FromResult(false);
            }
        }, TimeSpan.FromSeconds(10));

        Assert.True(await host.EnsureRunningAsync());
        Assert.True(host.IsProcessRunning);
        Assert.True(File.Exists(conf));
        Assert.Equal(expected, Assert.Single(Assert.Single(FakeTools.Calls(clamd))));
    }

    [Fact]
    public async Task Host_gives_up_early_when_clamd_exits_and_backs_off()
    {
        var bin = Path.Combine(_root, "clamav4");
        var clamd = FakeTools.Install(bin, "clamd.exe");
        FakeTools.Script(clamd, exit: 1);
        using var host = new ClamdHost(bin, _root, _ => Task.FromResult(false), TimeSpan.FromSeconds(30),
            TimeSpan.FromMinutes(5));

        var watch = System.Diagnostics.Stopwatch.StartNew();
        Assert.False(await host.EnsureRunningAsync());
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(15), $"Attente trop longue : {watch.Elapsed}");
        Assert.False(host.IsProcessRunning);
        Assert.Single(FakeTools.Calls(clamd));

        Assert.False(await host.EnsureRunningAsync()); // délai avant relance : pas de nouveau processus
        Assert.Single(FakeTools.Calls(clamd));

        host.Stop(); // un arrêt explicite lève le délai
        Assert.False(await host.EnsureRunningAsync());
        Assert.Equal(2, FakeTools.Calls(clamd).Count);
    }

    [Fact]
    public async Task Host_retries_once_the_backoff_has_elapsed()
    {
        var bin = Path.Combine(_root, "clamav5");
        var clamd = FakeTools.Install(bin, "clamd.exe");
        FakeTools.Script(clamd, when: "1", exit: 1);
        FakeTools.Script(clamd, delayMs: 30_000);
        var backoff = TimeSpan.FromMilliseconds(200);
        using var host = new ClamdHost(bin, _root, _ =>
        {
            try { return Task.FromResult(FakeTools.Calls(clamd).Count >= 2); }
            catch (IOException) { return Task.FromResult(false); }
        }, TimeSpan.FromSeconds(10), backoff);

        Assert.False(await host.EnsureRunningAsync());
        await Task.Delay(backoff + TimeSpan.FromMilliseconds(100));
        Assert.True(await host.EnsureRunningAsync());
        Assert.Equal(2, FakeTools.Calls(clamd).Count);
    }

    [Fact]
    public async Task Host_backs_off_when_clamd_cannot_be_launched()
    {
        var bin = Path.Combine(_root, "clamav6");
        Directory.CreateDirectory(bin);
        File.WriteAllText(Path.Combine(bin, "clamd.exe"), "not an executable");
        using var host = new ClamdHost(bin, _root, _ => Task.FromResult(false), TimeSpan.FromSeconds(10),
            TimeSpan.FromMinutes(5));

        Assert.False(await host.EnsureRunningAsync());
        var conf = ClamdConfSupport.GetConfPath();
        File.Delete(conf);

        Assert.False(await host.EnsureRunningAsync());
        Assert.False(File.Exists(conf)); // aucune nouvelle tentative de démarrage
    }

    [Fact]
    public async Task Host_stops_waiting_when_stopped_during_startup()
    {
        var bin = Path.Combine(_root, "clamav7");
        var clamd = FakeTools.Install(bin, "clamd.exe");
        FakeTools.Script(clamd, delayMs: 30_000);
        var pings = 0;
        ClamdHost? host = null;
        host = new ClamdHost(bin, _root, _ =>
        {
            if (Interlocked.Increment(ref pings) == 3)
                host!.Stop();
            return Task.FromResult(false);
        }, TimeSpan.FromSeconds(30));

        using (host)
        {
            var watch = System.Diagnostics.Stopwatch.StartNew();
            Assert.False(await host.EnsureRunningAsync());
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(15), $"Attente trop longue : {watch.Elapsed}");
            Assert.False(host.IsProcessRunning);
        }
    }

    [Fact]
    public void Conf_is_written_with_excludes_under_the_redirected_root()
    {
        var db = Path.Combine(_root, "db");
        Directory.CreateDirectory(db);
        ClamdConfSupport.EnsureConf(db, new[] { "skip", " ", "also" });
        var conf = ClamdConfSupport.GetConfPath();
        Assert.StartsWith(_root, conf, StringComparison.Ordinal);
        var text = File.ReadAllText(conf);
        Assert.Contains("TCPSocket " + ClamdConfSupport.DefaultTcpPort, text);
        Assert.Contains("ExcludePath skip", text);
        Assert.DoesNotContain("ExcludePath  ", text);
        Assert.StartsWith(_root, ClamdConfSupport.GetPidPath(), StringComparison.Ordinal);
        Assert.StartsWith(_root, ClamdConfSupport.GetLogPath(), StringComparison.Ordinal);
        ClamdConfSupport.EnsureConf(db);
    }
}
