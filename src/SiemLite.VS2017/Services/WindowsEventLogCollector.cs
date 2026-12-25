using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using SiemLite.VS2017.Data;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Services
{
    public sealed class CollectionSummary
    {
        public int TotalCollected { get; set; }
        public Dictionary<string, string> ChannelStatuses { get; set; }
        public DetectionRunResult DetectionResult { get; set; }
        public DateTime ExecutedAtUtc { get; set; }

        public CollectionSummary()
        {
            ChannelStatuses = new Dictionary<string, string>();
            ExecutedAtUtc = DateTime.UtcNow;
        }
    }

    public sealed class WindowsEventLogCollector : IDisposable
    {
        private readonly ISiemRepository _repository;
        private readonly SoarOrchestratorService _soar;
        private readonly SemaphoreSlim _collectLock = new SemaphoreSlim(1, 1);
        private readonly List<EventLogWatcher> _watchers = new List<EventLogWatcher>();
        private readonly ConcurrentQueue<SecurityLog> _realtimeQueue = new ConcurrentQueue<SecurityLog>();
        private CancellationTokenSource _cts;
        private Task _loopTask;

        public bool IsRealtimeActive { get { return _watchers.Count > 0; } }

        public WindowsEventLogCollector(ISiemRepository repository, SoarOrchestratorService soar)
        {
            _repository = repository;
            _soar = soar;
        }

        public void Start()
        {
            if (!AppConfigHelper.GetBoolSetting("CollectorEnabled", true)) return;
            _cts = new CancellationTokenSource();
            _loopTask = Task.Run(() => RunLoopAsync(_cts.Token));
        }

        public void Stop()
        {
            if (_cts != null)
            {
                _cts.Cancel();
                try { if (_loopTask != null) _loopTask.Wait(2000); } catch { }
            }
            DisposeWatchers();
        }

        private async Task RunLoopAsync(CancellationToken ct)
        {
            try { await Task.Delay(1500, ct); } catch { return; }

            try { await CollectOnceAsync(ct); } catch { }

            string[] channels = AppConfigHelper.GetChannels();
            StartRealtimeWatchers(channels);

            int pollSec = Math.Max(15, AppConfigHelper.GetIntSetting("PollIntervalSeconds", 30));
            DateTime lastPoll = DateTime.UtcNow;

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await FlushRealtimeQueueAsync(ct);
                    if ((DateTime.UtcNow - lastPoll).TotalSeconds >= pollSec)
                    {
                        await CollectOnceAsync(ct);
                        lastPoll = DateTime.UtcNow;
                    }
                }
                catch (OperationCanceledException) { break; }
                catch { }

                try { await Task.Delay(1500, ct); } catch { break; }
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
                    string captured = channel;
                    watcher.EventRecordWritten += (sender, args) =>
                    {
                        if (args.EventRecord == null || args.EventException != null) return;
                        try
                        {
                            using (var rec = args.EventRecord)
                                _realtimeQueue.Enqueue(EventLogParser.Parse(rec, captured));
                        }
                        catch { }
                    };
                    watcher.Enabled = true;
                    _watchers.Add(watcher);
                }
                catch { }
            }
        }

        private async Task FlushRealtimeQueueAsync(CancellationToken ct)
        {
            if (_realtimeQueue.IsEmpty) return;
            var batch = new List<SecurityLog>();
            SecurityLog item;
            while (batch.Count < 200 && _realtimeQueue.TryDequeue(out item)) batch.Add(item);
            if (batch.Count == 0) return;

            int inserted = await _repository.InsertLogsBatchAsync(batch, ct);
            if (inserted > 0)
            {
                foreach (var grp in batch.GroupBy(b => b.LogChannel))
                {
                    await _repository.UpsertCollectorStateAsync(
                        grp.Key, grp.Max(x => x.EventRecordId),
                        "Canlı Dinleme Aktif (EventLogWatcher — +" + grp.Count() + " anlık olay)",
                        grp.Count(), ct);
                }
                await _soar.RunDetectionAndRespondAsync("RealtimeEventLogWatcher", ct);
            }
        }

        public async Task<CollectionSummary> CollectOnceAsync(CancellationToken ct = default(CancellationToken))
        {
            await _collectLock.WaitAsync(ct);
            try
            {
                string[] channels = AppConfigHelper.GetChannels();
                int lookback = AppConfigHelper.GetIntSetting("InitialLookbackCount", 150);
                var summary = new CollectionSummary();

                foreach (var channel in channels)
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        var state = await _repository.GetCollectorStateAsync(channel, ct);
                        long lastId = state != null ? state.LastEventRecordId : 0;
                        long maxId;
                        var logs = ReadChannelEvents(channel, lastId, lookback, out maxId);
                        string mode = IsRealtimeActive ? "Canlı Dinleme Aktif" : "Aktif";

                        if (logs.Count > 0)
                        {
                            int inserted = await _repository.InsertLogsBatchAsync(logs, ct);
                            summary.TotalCollected += inserted;
                            await _repository.UpsertCollectorStateAsync(channel, Math.Max(lastId, maxId), mode + " — Son taramada " + inserted + " yeni kayıt eklendi.", inserted, ct);
                            summary.ChannelStatuses[channel] = "OK (" + inserted + " yeni kayıt)";
                        }
                        else
                        {
                            await _repository.UpsertCollectorStateAsync(channel, Math.Max(lastId, maxId), mode + " — Yeni kayıt bekleniyor.", 0, ct);
                            summary.ChannelStatuses[channel] = "OK (Yeni kayıt yok)";
                        }
                    }
                    catch (UnauthorizedAccessException)
                    {
                        const string msg = "Yetki Gerekli: Security loglarını okumak için uygulamayı Yönetici olarak çalıştırın.";
                        await _repository.UpsertCollectorStateAsync(channel, 0, msg, 0, ct);
                        summary.ChannelStatuses[channel] = msg;
                    }
                    catch (EventLogException ex)
                    {
                        string msg = "EventLog erişim hatası: " + ex.Message;
                        await _repository.UpsertCollectorStateAsync(channel, 0, msg, 0, ct);
                        summary.ChannelStatuses[channel] = msg;
                    }
                }

                if (summary.TotalCollected > 0)
                    summary.DetectionResult = await _soar.RunDetectionAndRespondAsync("WindowsEventLogCollector", ct);

                return summary;
            }
            finally { _collectLock.Release(); }
        }

        private static List<SecurityLog> ReadChannelEvents(string channel, long lastRecordId, int lookback, out long maxRecordId)
        {
            var results = new List<SecurityLog>();
            maxRecordId = lastRecordId;

            if (lastRecordId > 0)
            {
                var query = new EventLogQuery(channel, PathType.LogName, "*[System[(EventRecordID > " + lastRecordId + ")]]") { ReverseDirection = false };
                using (var reader = new EventLogReader(query))
                {
                    for (EventRecord rec = reader.ReadEvent(); rec != null && results.Count < 500; rec = reader.ReadEvent())
                    {
                        using (rec)
                        {
                            if (rec.RecordId.HasValue && rec.RecordId.Value > maxRecordId) maxRecordId = rec.RecordId.Value;
                            results.Add(EventLogParser.Parse(rec, channel));
                        }
                    }
                }
            }
            else
            {
                var query = new EventLogQuery(channel, PathType.LogName) { ReverseDirection = true };
                using (var reader = new EventLogReader(query))
                {
                    for (EventRecord rec = reader.ReadEvent(); rec != null && results.Count < lookback; rec = reader.ReadEvent())
                    {
                        using (rec)
                        {
                            if (rec.RecordId.HasValue && rec.RecordId.Value > maxRecordId) maxRecordId = rec.RecordId.Value;
                            results.Add(EventLogParser.Parse(rec, channel));
                        }
                    }
                }
                results.Reverse();
            }
            return results;
        }

        private void DisposeWatchers()
        {
            foreach (var w in _watchers)
            {
                try { w.Enabled = false; w.Dispose(); } catch { }
            }
            _watchers.Clear();
        }

        public void Dispose()
        {
            Stop();
            if (_cts != null) _cts.Dispose();
        }
    }
}
