using System.Diagnostics;
using System.IO;
using System.Runtime.Versioning;

namespace optiCombat.Services
{
    /// <summary>Démarre et arrête clamd.exe avec une configuration gérée par optiCombat.</summary>
    [SupportedOSPlatform("windows")]
    internal sealed class ClamdHost : IDisposable
    {
        private static readonly object Gate = new();
        private static readonly SemaphoreSlim StartGate = new(1, 1);
        private static ClamdHost? _shared;

        private readonly string _clamdExe;
        private readonly string _databaseDir;
        private readonly Func<CancellationToken, Task<bool>> _ping;
        private static readonly TimeSpan DefaultRetryBackoff = TimeSpan.FromMinutes(1);

        private readonly TimeSpan _startTimeout;
        private readonly TimeSpan _retryBackoff;
        private Process? _process;
        private DateTime _retryAfterUtc = DateTime.MinValue;
        private bool _disposed;

        public static ClamdHost Shared
        {
            get
            {
                lock (Gate)
                {
                    var binDir = ClamAvDatabasePaths.ResolveClamAvBinDir("clamd.exe");
                    var dbDir = ClamAvDatabasePaths.ResolveWritableDatabaseDir(binDir);
                    return _shared ??= new ClamdHost(binDir, dbDir);
                }
            }
        }

        private ClamdHost(string clamavBinDir, string databaseDir)
            : this(clamavBinDir, databaseDir, DefaultPingAsync, TimeSpan.FromSeconds(20))
        {
        }

        /// <summary>Constructeur de test : sonde PING, délai de démarrage et délai avant relance injectés.</summary>
        internal ClamdHost(
            string clamavBinDir, string databaseDir, Func<CancellationToken, Task<bool>> ping, TimeSpan startTimeout,
            TimeSpan? retryBackoff = null)
        {
            _clamdExe = Path.Combine(clamavBinDir, "clamd.exe");
            _databaseDir = databaseDir;
            _ping = ping;
            _startTimeout = startTimeout;
            _retryBackoff = retryBackoff ?? DefaultRetryBackoff;
        }

        /// <summary>Processus clamd lancé par cet hôte et toujours actif.</summary>
        internal bool IsProcessRunning => _process is { HasExited: false };

        public bool IsBinaryPresent => File.Exists(_clamdExe);

        public async Task<bool> EnsureRunningAsync(CancellationToken ct = default)
        {
            if (!IsBinaryPresent)
                return false;

            if (await _ping(ct).ConfigureAwait(false))
            {
                ClearRetryBackoff();
                return true;
            }

            Process started;
            await StartGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (await _ping(ct).ConfigureAwait(false))
                {
                    ClearRetryBackoff();
                    return true;
                }

                lock (Gate)
                {
                    if (DateTime.UtcNow < _retryAfterUtc)
                    {
                        AppLogger.Debug("ClamdHost", $"clamd en échec récent, relance différée jusqu'à {_retryAfterUtc.ToLocalTime():HH:mm:ss}");
                        return false;
                    }

                    try
                    {
                        StopProcessLocked();
                        var excludePatterns = AppInstallPaths.GetClamScanExcludePatterns().ToList();
                        ClamdConfSupport.EnsureConf(_databaseDir, excludePatterns);

                        var psi = new ProcessStartInfo
                        {
                            FileName = _clamdExe,
                            UseShellExecute = false,
                            CreateNoWindow = true,
                            WorkingDirectory = Path.GetDirectoryName(_clamdExe) ?? Environment.CurrentDirectory,
                        };
                        // ArgumentList : un chemin de profil contenant des espaces reste un seul argument.
                        psi.ArgumentList.Add($"--config-file={ClamdConfSupport.GetConfPath()}");

                        _process = Process.Start(psi);
                        if (_process == null)
                        {
                            RecordStartFailureLocked("Démarrage clamd");
                            return false;
                        }
                        started = _process;
                    }
                    catch (Exception ex)
                    {
                        RecordStartFailureLocked("Démarrage clamd", ex);
                        return false;
                    }
                }
            }
            finally
            {
                StartGate.Release();
            }

            var deadline = DateTime.UtcNow + _startTimeout;
            while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
            {
                await Task.Delay(400, ct).ConfigureAwait(false);
                if (await _ping(ct).ConfigureAwait(false))
                {
                    ClearRetryBackoff();
                    AppLogger.Info("ClamdHost", "clamd opérationnel (TCP 3310)");
                    return true;
                }

                lock (Gate)
                {
                    // Arrêté ou remplacé par un autre appel pendant l'attente.
                    if (!ReferenceEquals(_process, started))
                        return false;

                    if (started.HasExited)
                    {
                        RecordStartFailureLocked($"clamd s'est arrêté avant de répondre à PING (code {started.ExitCode})");
                        StopProcessLocked();
                        return false;
                    }
                }
            }

            if (ct.IsCancellationRequested)
                return false;

            lock (Gate)
            {
                if (ReferenceEquals(_process, started))
                    RecordStartFailureLocked("clamd n'a pas répondu à PING à temps");
            }
            return false;
        }

        private void RecordStartFailureLocked(string reason, Exception? ex = null)
        {
            _retryAfterUtc = DateTime.UtcNow + _retryBackoff;
            AppLogger.Warn("ClamdHost", $"{reason} ; nouvelle tentative dans {_retryBackoff.TotalSeconds:0.#} s", ex);
        }

        private void ClearRetryBackoff()
        {
            lock (Gate)
                _retryAfterUtc = DateTime.MinValue;
        }

        private static async Task<bool> DefaultPingAsync(CancellationToken ct)
        {
            try
            {
                using var client = new ClamdClient();
                return await client.PingAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                return false;
            }
        }

        public void Stop()
        {
            lock (Gate)
            {
                StopProcessLocked();
                _retryAfterUtc = DateTime.MinValue;
            }
        }

        private void StopProcessLocked()
        {
            try
            {
                if (_process is { HasExited: false })
                {
                    _process.Kill(entireProcessTree: true);
                    _process.WaitForExit(3000);
                }
            }
            catch (Exception ex)
            {
                AppLogger.Warn("ClamdHost", "Arrêt clamd", ex);
            }
            finally
            {
                _process?.Dispose();
                _process = null;
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            Stop();
        }

        internal static void ResetSharedForTests()
        {
            lock (Gate)
            {
                _shared?.Dispose();
                _shared = null;
            }
        }
    }
}
