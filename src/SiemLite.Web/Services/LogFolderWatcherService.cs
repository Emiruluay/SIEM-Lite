using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using SiemLite.Web.Data;
using SiemLite.Web.Models;

namespace SiemLite.Web.Services;

/// <summary>
/// Belirtilen klasöre düşen .log / .txt / .csv dosyalarını FileSystemWatcher ile anlık izler,
/// yeni satırları ayrıştırıp SQL veritabanına yazar ve analiz motorunu tetikler.
/// </summary>
public sealed class LogFolderWatcherService : BackgroundService
{
    private static readonly Regex IpRegex = new(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled);
    private static readonly Regex PortRegex = new(@"(?:DPT|PORT|DESTPORT|TARGET_PORT|PORT_NO)[=:\s]+(\d{1,5})\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex UserRegex = new(@"(?:USER|USERNAME|ACCOUNT|FOR)\s*[=:\s]\s*([A-Za-z0-9._\\-]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static long _fileRecordSeq = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    private readonly ISiemRepository _repository;
    private readonly SoarOrchestratorService _soar;
    private readonly ILogger<LogFolderWatcherService> _logger;
    private readonly ConcurrentDictionary<string, long> _fileOffsets = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _fileLock = new(1, 1);
    private FileSystemWatcher? _watcher;
    private string _watchFolder = DatabaseConfigHelper.GetDefaultWatchFolderPath();

    public string WatchFolderPath => _watchFolder;
    public bool IsWatching => _watcher?.EnableRaisingEvents == true;

    public LogFolderWatcherService(
        ISiemRepository repository,
        SoarOrchestratorService soar,
        ILogger<LogFolderWatcherService> logger)
    {
        _repository = repository;
        _soar = soar;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(3), stoppingToken);

        try
        {
            var settings = await _repository.GetSoarSettingsAsync(stoppingToken);
            if (!string.IsNullOrWhiteSpace(settings.WatchFolderPath))
            {
                _watchFolder = Environment.ExpandEnvironmentVariables(settings.WatchFolderPath);
            }
        }
        catch { /* varsayılan klasörle devam et */ }

        Directory.CreateDirectory(_watchFolder);
        EnsureSampleReadme(_watchFolder);

        StartWatcher(_watchFolder);

        // Başlangıçta klasördeki mevcut .log/.csv dosyalarını da bir kez tara
        await ScanFolderOnceAsync(stoppingToken);

        await _repository.UpsertCollectorStateAsync(
            "FileWatcher",
            0,
            $"Canlı İzleniyor: {_watchFolder}",
            0,
            stoppingToken);

        try
        {
            await Task.Delay(Timeout.Infinite, stoppingToken);
        }
        catch (OperationCanceledException) { }
    }

    public void RestartWatcher(string? newFolder)
    {
        if (!string.IsNullOrWhiteSpace(newFolder))
        {
            _watchFolder = Environment.ExpandEnvironmentVariables(newFolder.Trim());
            Directory.CreateDirectory(_watchFolder);
            EnsureSampleReadme(_watchFolder);
        }
        StartWatcher(_watchFolder);
    }

    private void StartWatcher(string folder)
    {
        _watcher?.Dispose();
        _watcher = new FileSystemWatcher(folder)
        {
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            IncludeSubdirectories = false,
            EnableRaisingEvents = true
        };

        _watcher.Created += (_, e) => _ = ProcessFileSafeAsync(e.FullPath);
        _watcher.Changed += (_, e) => _ = ProcessFileSafeAsync(e.FullPath);
        _watcher.Renamed += (_, e) => _ = ProcessFileSafeAsync(e.FullPath);

        _logger.LogInformation("FileSystemWatcher canlı izlemeye başladı: {Folder}", folder);
    }

    public async Task<int> ScanFolderOnceAsync(CancellationToken ct = default)
    {
        if (!Directory.Exists(_watchFolder)) return 0;
        int total = 0;
        foreach (var file in Directory.EnumerateFiles(_watchFolder))
        {
            if (IsSupportedLogFile(file))
            {
                total += await ProcessFileAsync(file, ct);
            }
        }
        return total;
    }

    /// <summary>
    /// Sunum / demo için izlenen klasöre gerçekçi bir Firewall Port Taraması + Hatalı Giriş log dosyası bırakır;
    /// FileSystemWatcher bunu anlık yakalayıp SQL'e yazar.
    /// </summary>
    public async Task<(string FilePath, int IngestedLines)> DropDemoLogFileAsync(CancellationToken ct = default)
    {
        Directory.CreateDirectory(_watchFolder);
        string fileName = $"firewall-live-{DateTime.Now:yyyyMMdd-HHmmss}.log";
        string fullPath = Path.Combine(_watchFolder, fileName);

        string attackerIp = "45.155.205.99";
        int[] ports = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 1433, 3389];
        var lines = new List<string>();
        foreach (int p in ports)
        {
            lines.Add($"{DateTime.UtcNow:O} FIREWALL ACTION=BLOCK SRC={attackerIp} DPT={p} PROTO=TCP MSG=Port scan probe blocked");
        }
        lines.Add($"{DateTime.UtcNow:O} AUTH FAILED USER=root SRC={attackerIp} DPT=22 MSG=Failed SSH password");

        await File.WriteAllLinesAsync(fullPath, lines, ct);
        await Task.Delay(500, ct); // FileSystemWatcher canlı yakalaması için kısa bekleme
        int extra = await ProcessFileAsync(fullPath, ct);
        int totalLines = extra > 0 ? extra : lines.Count;

        await _repository.AddSoarActionLogAsync(
            "FileWatcher",
            fileName,
            "Success",
            $"Klasöre bırakılan log dosyası anlık yakalandı ve {totalLines} satır SQL'e aktarıldı.",
            ct);

        return (fullPath, totalLines);
    }

    private async Task ProcessFileSafeAsync(string filePath)
    {
        if (!IsSupportedLogFile(filePath)) return;
        try
        {
            await Task.Delay(250); // Dosya yazım kilidinin serbest kalması için kısa bekleme
            await ProcessFileAsync(filePath, CancellationToken.None);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "FileSystemWatcher dosya işleme hatası: {File}", filePath);
        }
    }

    private async Task<int> ProcessFileAsync(string filePath, CancellationToken ct)
    {
        if (!File.Exists(filePath) || !IsSupportedLogFile(filePath)) return 0;

        await _fileLock.WaitAsync(ct);
        try
        {
            var logs = new List<SecurityLog>();
            long lastOffset = _fileOffsets.GetOrAdd(filePath, 0);

            using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                if (fs.Length < lastOffset) lastOffset = 0; // Dosya sıfırlandıysa baştan oku
                if (fs.Length == lastOffset) return 0;

                fs.Seek(lastOffset, SeekOrigin.Begin);
                using var reader = new StreamReader(fs);
                string fileName = Path.GetFileName(filePath);

                while (await reader.ReadLineAsync(ct) is { } line)
                {
                    if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith('#')) continue;
                    logs.Add(ParseLogLine(line, fileName));
                }

                _fileOffsets[filePath] = fs.Position;
            }

            if (logs.Count == 0) return 0;

            int inserted = await _repository.InsertLogsBatchAsync(logs, ct);
            await _repository.UpsertCollectorStateAsync(
                "FileWatcher",
                logs[^1].EventRecordId,
                $"Canlı İzleniyor ({Path.GetFileName(filePath)} — +{inserted} satır)",
                inserted,
                ct);

            if (inserted > 0)
            {
                await _soar.RunDetectionAndRespondAsync("FileWatcher", ct);
            }

            return inserted;
        }
        finally
        {
            _fileLock.Release();
        }
    }

    private static SecurityLog ParseLogLine(string line, string fileName)
    {
        string? ip = IpRegex.Match(line) is { Success: true } mIp ? mIp.Value : null;
        int? targetPort = PortRegex.Match(line) is { Success: true } mPort && int.TryParse(mPort.Groups[1].Value, out var pt) ? pt : null;
        string? user = UserRegex.Match(line) is { Success: true } mUser ? mUser.Groups[1].Value : null;

        bool isFailedAuth =
            line.Contains("FAILED", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("4625", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("INVALID PASSWORD", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("AUTH FAIL", StringComparison.OrdinalIgnoreCase);

        bool isFirewallOrScan =
            targetPort.HasValue &&
            (line.Contains("BLOCK", StringComparison.OrdinalIgnoreCase) ||
             line.Contains("DROP", StringComparison.OrdinalIgnoreCase) ||
             line.Contains("SCAN", StringComparison.OrdinalIgnoreCase) ||
             line.Contains("FIREWALL", StringComparison.OrdinalIgnoreCase));

        int eventId = isFailedAuth ? 4625 : isFirewallOrScan ? 5157 : 9002;
        string severity = isFailedAuth || isFirewallOrScan ? "High"
            : line.Contains("ERROR", StringComparison.OrdinalIgnoreCase) || line.Contains("CRIT", StringComparison.OrdinalIgnoreCase) ? "High"
            : line.Contains("WARN", StringComparison.OrdinalIgnoreCase) ? "Medium"
            : "Low";

        return new SecurityLog
        {
            EventRecordId = Interlocked.Increment(ref _fileRecordSeq),
            LogChannel = "FileWatcher",
            EventId = eventId,
            LevelName = severity is "High" or "Critical" ? "Warning" : "Information",
            Severity = severity,
            ProviderName = $"FileWatcher:{fileName}",
            MachineName = Environment.MachineName,
            TargetUser = user,
            SourceIp = ip,
            TargetPort = targetPort,
            MessageSummary = $"[{fileName}] {(line.Length > 850 ? line[..850] : line)}",
            EventTimeUtc = DateTime.UtcNow,
            IsSimulated = false
        };
    }

    private static bool IsSupportedLogFile(string filePath)
    {
        string ext = Path.GetExtension(filePath);
        string name = Path.GetFileName(filePath);
        if (name.Equals("README.txt", StringComparison.OrdinalIgnoreCase)) return false;
        return ext.Equals(".log", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".txt", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".csv", StringComparison.OrdinalIgnoreCase);
    }

    private static void EnsureSampleReadme(string folder)
    {
        try
        {
            string readme = Path.Combine(folder, "README.txt");
            if (!File.Exists(readme))
            {
                File.WriteAllText(readme,
                    "SIEM Lite - FileSystemWatcher Canlı Log Klasörü (Emir Uluay)\r\n" +
                    "Bu klasöre bıraktığınız herhangi bir .log, .txt veya .csv dosyası anlık olarak okunup SQL veritabanına yazılır.\r\n\r\n" +
                    "Örnek satırlar:\r\n" +
                    "2026-12-15T10:00:00Z FIREWALL ACTION=BLOCK SRC=45.155.205.99 DPT=3389 PROTO=TCP\r\n" +
                    "2026-12-15T10:00:05Z AUTH FAILED USER=Administrator SRC=185.220.101.42 DPT=3389\r\n");
            }
        }
        catch { }
    }

    public override void Dispose()
    {
        _watcher?.Dispose();
        base.Dispose();
    }
}
