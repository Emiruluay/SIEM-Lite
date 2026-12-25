using System.Collections.Concurrent;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using SiemLite.Web.Data;
using SiemLite.Web.Models;

namespace SiemLite.Web.Services;

public sealed class CollectorOptions
{
    public bool Enabled { get; set; } = true;
    public int PollIntervalSeconds { get; set; } = 30;
    public int InitialLookbackCount { get; set; } = 150;
    public string[] Channels { get; set; } = ["Security", "System", "Application"];
}

public sealed class CollectionSummary
{
    public int TotalCollected { get; set; }
    public Dictionary<string, string> ChannelStatuses { get; set; } = new();
    public DetectionRunResult? DetectionResult { get; set; }
    public DateTime ExecutedAtUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// Windows Event Log (Security, System, Application) kanallarını hem EventLogWatcher ile
/// GERÇEK ZAMANLI (1-2 sn gecikme) dinleyen hem de periyodik senkronizasyon yapan C# servisi.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsEventLogCollector : BackgroundService
{
    private readonly ISiemRepository _repository;
    private readonly SoarOrchestratorService _soar;
    private readonly IConfiguration _configuration;
    private readonly ILogger<WindowsEventLogCollector> _logger;
    private readonly SemaphoreSlim _collectLock = new(1, 1);
    private readonly List<EventLogWatcher> _watchers = [];
    private readonly ConcurrentQueue<SecurityLog> _realtimeQueue = new();

    public bool IsRealtimeActive => _watchers.Count > 0;

    public WindowsEventLogCollector(
        ISiemRepository repository,
        SoarOrchestratorService soar,
        IConfiguration configuration,
        ILogger<WindowsEventLogCollector> logger)
    {
        _repository = repository;
        _soar = soar;
        _configuration = configuration;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var options = _configuration.GetSection("Collector").Get<CollectorOptions>() ?? new CollectorOptions();
        if (!options.Enabled) return;

        await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);

        // 1. İlk senkronizasyonu yap
        try
        {
            await CollectOnceAsync(stoppingToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "İlk Windows Event Log taraması sırasında hata.");
        }

        // 2. Canlı EventLogWatcher aboneliklerini başlat (anlık yakalama!)
        StartRealtimeWatchers(options.Channels);

        // 3. Canlı kuyruğu her 1.5 saniyede bir SQL'e boşalt + periyodik yedek tarama
        var lastFullPoll = DateTime.UtcNow;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await FlushRealtimeQueueAsync(stoppingToken);

                if ((DateTime.UtcNow - lastFullPoll).TotalSeconds >= Math.Max(15, options.PollIntervalSeconds))
                {
                    await CollectOnceAsync(stoppingToken);
                    lastFullPoll = DateTime.UtcNow;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Gerçek zamanlı log döngüsünde hata.");
            }

            await Task.Delay(TimeSpan.FromMilliseconds(1500), stoppingToken);
        }
    }

    private void StartRealtimeWatchers(string[] channels)
    {
        foreach (var channel in channels)
        {
            try
            {
                var query = new EventLogQuery(channel, PathType.LogName);
                var watcher = new EventLogWatcher(query);
                string capturedChannel = channel;
                watcher.EventRecordWritten += (_, args) =>
                {
                    if (args.EventRecord is null || args.EventException is not null) return;
                    try
                    {
                        using var rec = args.EventRecord;
                        var parsed = EventLogParser.Parse(rec, capturedChannel);
                        _realtimeQueue.Enqueue(parsed);
                    }
                    catch { }
                };
                watcher.Enabled = true;
                _watchers.Add(watcher);
                _logger.LogInformation("EventLogWatcher CANLI dinlemeye başladı: {Channel}", channel);
            }
            catch (UnauthorizedAccessException)
            {
                _logger.LogWarning("Canlı dinleme için yönetici yetkisi gerekiyor: {Channel}", channel);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "EventLogWatcher başlatılamadı: {Channel}", channel);
            }
        }
    }

    private async Task FlushRealtimeQueueAsync(CancellationToken ct)
    {
        if (_realtimeQueue.IsEmpty) return;

        var batch = new List<SecurityLog>();
        while (batch.Count < 200 && _realtimeQueue.TryDequeue(out var item))
        {
            batch.Add(item);
        }
        if (batch.Count == 0) return;

        int inserted = await _repository.InsertLogsBatchAsync(batch, ct);
        if (inserted > 0)
        {
            foreach (var grp in batch.GroupBy(b => b.LogChannel))
            {
                long maxId = grp.Max(x => x.EventRecordId);
                await _repository.UpsertCollectorStateAsync(
                    grp.Key,
                    maxId,
                    $"Canlı Dinleme Aktif (EventLogWatcher — +{grp.Count()} anlık olay)",
                    grp.Count(),
                    ct);
            }

            var det = await _soar.RunDetectionAndRespondAsync("RealtimeEventLogWatcher", ct);
            _logger.LogInformation("Canlı yakalanan {Count} olay SQL'e yazıldı. Tetiklenen alarm: {Alerts}", inserted, det.TotalTriggered);
        }
    }

    public async Task<CollectionSummary> CollectOnceAsync(CancellationToken ct = default)
    {
        await _collectLock.WaitAsync(ct);
        try
        {
            var options = _configuration.GetSection("Collector").Get<CollectorOptions>() ?? new CollectorOptions();
            var summary = new CollectionSummary();

            foreach (var channel in options.Channels)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var state = await _repository.GetCollectorStateAsync(channel, ct);
                    long lastRecordId = state?.LastEventRecordId ?? 0;

                    var (logs, maxRecordId) = ReadChannelEvents(channel, lastRecordId, options.InitialLookbackCount);
                    string modePrefix = IsRealtimeActive ? "Canlı Dinleme Aktif" : "Aktif";

                    if (logs.Count > 0)
                    {
                        int inserted = await _repository.InsertLogsBatchAsync(logs, ct);
                        summary.TotalCollected += inserted;

                        await _repository.UpsertCollectorStateAsync(
                            channel,
                            Math.Max(lastRecordId, maxRecordId),
                            $"{modePrefix} — Son taramada {inserted} yeni kayıt eklendi.",
                            inserted,
                            ct);

                        summary.ChannelStatuses[channel] = $"OK ({inserted} yeni kayıt)";
                    }
                    else
                    {
                        await _repository.UpsertCollectorStateAsync(
                            channel,
                            Math.Max(lastRecordId, maxRecordId),
                            $"{modePrefix} — Yeni kayıt bekleniyor.",
                            0,
                            ct);

                        summary.ChannelStatuses[channel] = "OK (Yeni kayıt yok)";
                    }
                }
                catch (UnauthorizedAccessException)
                {
                    const string msg = "Yetki Gerekli: Security loglarını okumak için uygulamayı Yönetici (Administrator) olarak çalıştırın.";
                    _logger.LogWarning("{Channel} kanalı okunamadı: {Message}", channel, msg);
                    await _repository.UpsertCollectorStateAsync(channel, 0, msg, 0, ct);
                    summary.ChannelStatuses[channel] = msg;
                }
                catch (EventLogException ex)
                {
                    string msg = $"EventLog erişim hatası: {ex.Message}";
                    _logger.LogWarning(ex, "{Channel} kanalı okunurken hata.", channel);
                    await _repository.UpsertCollectorStateAsync(channel, 0, msg, 0, ct);
                    summary.ChannelStatuses[channel] = msg;
                }
            }

            if (summary.TotalCollected > 0)
            {
                summary.DetectionResult = await _soar.RunDetectionAndRespondAsync("WindowsEventLogCollector", ct);
            }

            return summary;
        }
        finally
        {
            _collectLock.Release();
        }
    }

    private static (List<SecurityLog> Logs, long MaxRecordId) ReadChannelEvents(
        string channelName,
        long lastRecordId,
        int initialLookbackCount)
    {
        var results = new List<SecurityLog>();
        long maxRecordId = lastRecordId;

        if (lastRecordId > 0)
        {
            string queryXml = $"*[System[(EventRecordID > {lastRecordId})]]";
            var query = new EventLogQuery(channelName, PathType.LogName, queryXml) { ReverseDirection = false };

            using var reader = new EventLogReader(query);
            const int maxPerCycle = 500;
            for (EventRecord? record = reader.ReadEvent(); record != null && results.Count < maxPerCycle; record = reader.ReadEvent())
            {
                using (record)
                {
                    if (record.RecordId.HasValue && record.RecordId.Value > maxRecordId)
                        maxRecordId = record.RecordId.Value;
                    results.Add(EventLogParser.Parse(record, channelName));
                }
            }
        }
        else
        {
            var query = new EventLogQuery(channelName, PathType.LogName) { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            for (EventRecord? record = reader.ReadEvent(); record != null && results.Count < initialLookbackCount; record = reader.ReadEvent())
            {
                using (record)
                {
                    if (record.RecordId.HasValue && record.RecordId.Value > maxRecordId)
                        maxRecordId = record.RecordId.Value;
                    results.Add(EventLogParser.Parse(record, channelName));
                }
            }
            results.Reverse();
        }

        return (results, maxRecordId);
    }

    public override void Dispose()
    {
        foreach (var w in _watchers)
        {
            try { w.Enabled = false; w.Dispose(); } catch { }
        }
        _watchers.Clear();
        base.Dispose();
    }
}
