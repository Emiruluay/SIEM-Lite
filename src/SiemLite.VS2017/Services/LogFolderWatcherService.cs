using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using SiemLite.VS2017.Data;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Services
{
    public sealed class LogFolderWatcherService : IDisposable
    {
        private static readonly Regex IpRegex = new Regex(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled);
        private static readonly Regex PortRegex = new Regex(@"(?:DPT|PORT|DESTPORT|TARGET_PORT|PORT_NO)[=:\s]+(\d{1,5})\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex UserRegex = new Regex(@"(?:USER|USERNAME|ACCOUNT|FOR)\s*[=:\s]\s*([A-Za-z0-9._\\-]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static long _fileSeq = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        private readonly ISiemRepository _repository;
        private readonly SoarOrchestratorService _soar;
        private readonly ConcurrentDictionary<string, long> _offsets = new ConcurrentDictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim _fileLock = new SemaphoreSlim(1, 1);
        private FileSystemWatcher _watcher;
        private string _watchFolder = AppConfigHelper.GetDefaultWatchFolderPath();

        public string WatchFolderPath { get { return _watchFolder; } }
        public bool IsWatching { get { return _watcher != null && _watcher.EnableRaisingEvents; } }

        public LogFolderWatcherService(ISiemRepository repository, SoarOrchestratorService soar)
        {
            _repository = repository;
            _soar = soar;
        }

        public async Task StartAsync()
        {
            try
            {
                var s = await _repository.GetSoarSettingsAsync();
                if (!string.IsNullOrWhiteSpace(s.WatchFolderPath))
                    _watchFolder = Environment.ExpandEnvironmentVariables(s.WatchFolderPath);
            }
            catch { }

            Directory.CreateDirectory(_watchFolder);
            EnsureReadme(_watchFolder);
            StartWatcher(_watchFolder);
            await ScanFolderOnceAsync();
            await _repository.UpsertCollectorStateAsync("FileWatcher", 0, "Canlı İzleniyor: " + _watchFolder, 0);
        }

        public void RestartWatcher(string newFolder)
        {
            if (!string.IsNullOrWhiteSpace(newFolder))
            {
                _watchFolder = Environment.ExpandEnvironmentVariables(newFolder.Trim());
                Directory.CreateDirectory(_watchFolder);
                EnsureReadme(_watchFolder);
            }
            StartWatcher(_watchFolder);
        }

        private void StartWatcher(string folder)
        {
            if (_watcher != null) _watcher.Dispose();
            _watcher = new FileSystemWatcher(folder)
            {
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                IncludeSubdirectories = false,
                EnableRaisingEvents = true
            };
            _watcher.Created += (s, e) => Task.Run(() => ProcessSafeAsync(e.FullPath));
            _watcher.Changed += (s, e) => Task.Run(() => ProcessSafeAsync(e.FullPath));
            _watcher.Renamed += (s, e) => Task.Run(() => ProcessSafeAsync(e.FullPath));
        }

        public async Task<int> ScanFolderOnceAsync(CancellationToken ct = default(CancellationToken))
        {
            if (!Directory.Exists(_watchFolder)) return 0;
            int total = 0;
            foreach (var file in Directory.EnumerateFiles(_watchFolder))
            {
                if (IsSupported(file)) total += await ProcessFileAsync(file, ct);
            }
            return total;
        }

        public async Task<Tuple<string, int>> DropDemoLogFileAsync(CancellationToken ct = default(CancellationToken))
        {
            Directory.CreateDirectory(_watchFolder);
            string fileName = "firewall-live-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log";
            string fullPath = Path.Combine(_watchFolder, fileName);

            string attackerIp = "45.155.205.99";
            int[] ports = new[] { 21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 1433, 3389 };
            var lines = new List<string>();
            foreach (int p in ports)
                lines.Add(DateTime.UtcNow.ToString("O") + " FIREWALL ACTION=BLOCK SRC=" + attackerIp + " DPT=" + p + " PROTO=TCP MSG=Port scan probe blocked");
            lines.Add(DateTime.UtcNow.ToString("O") + " AUTH FAILED USER=root SRC=" + attackerIp + " DPT=22 MSG=Failed SSH password");

            File.WriteAllLines(fullPath, lines);
            await Task.Delay(500, ct);
            int extra = await ProcessFileAsync(fullPath, ct);
            int total = extra > 0 ? extra : lines.Count;

            await _repository.AddSoarActionLogAsync("FileWatcher", fileName, "Success", "Klasöre bırakılan log dosyası anlık yakalandı (" + total + " satır).", ct);
            return Tuple.Create(fullPath, total);
        }

        private async Task ProcessSafeAsync(string path)
        {
            if (!IsSupported(path)) return;
            try
            {
                await Task.Delay(250);
                await ProcessFileAsync(path, CancellationToken.None);
            }
            catch { }
        }

        private async Task<int> ProcessFileAsync(string filePath, CancellationToken ct)
        {
            if (!File.Exists(filePath) || !IsSupported(filePath)) return 0;
            await _fileLock.WaitAsync(ct);
            try
            {
                var logs = new List<SecurityLog>();
                long lastOffset = _offsets.GetOrAdd(filePath, 0);

                using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (fs.Length < lastOffset) lastOffset = 0;
                    if (fs.Length == lastOffset) return 0;

                    fs.Seek(lastOffset, SeekOrigin.Begin);
                    using (var reader = new StreamReader(fs))
                    {
                        string fileName = Path.GetFileName(filePath);
                        string line;
                        while ((line = await reader.ReadLineAsync()) != null)
                        {
                            if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith("#")) continue;
                            logs.Add(ParseLine(line, fileName));
                        }
                    }
                    _offsets[filePath] = fs.Position;
                }

                if (logs.Count == 0) return 0;

                int inserted = await _repository.InsertLogsBatchAsync(logs, ct);
                await _repository.UpsertCollectorStateAsync("FileWatcher", logs[logs.Count - 1].EventRecordId, "Canlı İzleniyor (" + Path.GetFileName(filePath) + " — +" + inserted + " satır)", inserted, ct);
                if (inserted > 0) await _soar.RunDetectionAndRespondAsync("FileWatcher", ct);
                return inserted;
            }
            finally { _fileLock.Release(); }
        }

        private static SecurityLog ParseLine(string line, string fileName)
        {
            var mIp = IpRegex.Match(line);
            string ip = mIp.Success ? mIp.Value : null;
            var mPort = PortRegex.Match(line);
            int parsedPort;
            int? targetPort = (mPort.Success && int.TryParse(mPort.Groups[1].Value, out parsedPort)) ? (int?)parsedPort : null;
            var mUser = UserRegex.Match(line);
            string user = mUser.Success ? mUser.Groups[1].Value : null;

            bool isFailed = line.IndexOf("FAILED", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            line.IndexOf("4625", StringComparison.OrdinalIgnoreCase) >= 0;
            bool isFw = targetPort.HasValue && (line.IndexOf("BLOCK", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                                line.IndexOf("DROP", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                                line.IndexOf("SCAN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                                line.IndexOf("FIREWALL", StringComparison.OrdinalIgnoreCase) >= 0);

            int eventId = isFailed ? 4625 : (isFw ? 5157 : 9002);
            string sev = (isFailed || isFw) ? "High" : (line.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0 ? "Medium" : "Low");

            return new SecurityLog
            {
                EventRecordId = Interlocked.Increment(ref _fileSeq),
                LogChannel = "FileWatcher",
                EventId = eventId,
                LevelName = sev == "High" ? "Warning" : "Information",
                Severity = sev,
                ProviderName = "FileWatcher:" + fileName,
                MachineName = Environment.MachineName,
                TargetUser = user,
                SourceIp = ip,
                TargetPort = targetPort,
                MessageSummary = "[" + fileName + "] " + (line.Length > 850 ? line.Substring(0, 850) : line),
                EventTimeUtc = DateTime.UtcNow,
                IsSimulated = false
            };
        }

        private static bool IsSupported(string path)
        {
            string ext = Path.GetExtension(path);
            string name = Path.GetFileName(path);
            if (name.Equals("README.txt", StringComparison.OrdinalIgnoreCase)) return false;
            return ext.Equals(".log", StringComparison.OrdinalIgnoreCase) ||
                   ext.Equals(".txt", StringComparison.OrdinalIgnoreCase) ||
                   ext.Equals(".csv", StringComparison.OrdinalIgnoreCase);
        }

        private static void EnsureReadme(string folder)
        {
            try
            {
                string readme = Path.Combine(folder, "README.txt");
                if (!File.Exists(readme))
                    File.WriteAllText(readme, "SIEM Lite - FileSystemWatcher Canlı Log Klasörü (Emir Uluay)\r\nBu klasöre bırakılan .log / .txt / .csv dosyaları anlık okunur.");
            }
            catch { }
        }

        public void Dispose()
        {
            if (_watcher != null) _watcher.Dispose();
        }
    }
}
