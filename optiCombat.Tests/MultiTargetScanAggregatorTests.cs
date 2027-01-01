using optiCombat.Models;
using optiCombat.Services;

namespace optiCombat.Tests;

public sealed class MultiTargetScanAggregatorTests
{
    [Fact]
    public async Task Aggregate_progress_keeps_cumulative_files_scanned_across_targets()
    {
        var reported = new List<int>();
        var progress = new Progress<ScanProgress>(p => reported.Add(p.FilesScanned));

        await MultiTargetScanAggregator.AggregateAsync(
            ScanType.QuickScan,
            new[] { @"C:\targetA", @"C:\targetB" },
            (target, prog, _) =>
            {
                if (target.Contains("targetA", StringComparison.Ordinal))
                    prog?.Report(new ScanProgress { FilesScanned = 12_000, ClamFilesScanned = 12_000, Phase = ScanPhase.Scanning });
                else
                    prog?.Report(new ScanProgress { FilesScanned = 12, ClamFilesScanned = 12, Phase = ScanPhase.Scanning });

                return Task.FromResult(new ScanResult
                {
                    FilesScanned = target.Contains("targetA", StringComparison.Ordinal) ? 12_000 : 12,
                    Status = ScanStatus.Completed,
                });
            },
            CancellationToken.None,
            progress,
            reportTargetProgress: false);

        Assert.Contains(12_000, reported);
        Assert.Contains(12_012, reported);
    }

    [Fact]
    public async Task Aggregate_reports_an_error_when_one_zone_failed()
    {
        var result = await MultiTargetScanAggregator.AggregateAsync(
            ScanType.QuickScan,
            new[] { @"C:\zoneA", @"C:\zoneB" },
            (target, _, _) => Task.FromResult(target.EndsWith('A')
                ? new ScanResult { Status = ScanStatus.Error, ErrorMessage = "YARA KO" }
                : new ScanResult { Status = ScanStatus.Completed, FilesScanned = 3 }),
            CancellationToken.None);

        Assert.Equal(ScanStatus.Error, result.Status);
        Assert.Equal("YARA KO", result.ErrorMessage);
        Assert.Equal(3, result.FilesScanned);
    }

    [Fact]
    public async Task Aggregate_merges_same_file_detected_in_two_zones()
    {
        var path = @"C:\zone\evil.exe";
        var result = await MultiTargetScanAggregator.AggregateAsync(
            ScanType.QuickScan,
            new[] { @"C:\zoneA", @"C:\zoneB" },
            (_, _, _) => Task.FromResult(new ScanResult
            {
                Status = ScanStatus.Completed,
                Threats =
                {
                    new ThreatInfo { FilePath = path, VirusName = "Trojan.X", DetectedBy = "ClamAV" },
                }
            }),
            CancellationToken.None);

        Assert.Single(result.Threats);
        Assert.Equal(path, result.Threats[0].FilePath);
    }
}
