using System;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json;
using Newtonsoft.Json.Serialization;
using SiemLite.VS2017.Data;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Services
{
    /// <summary>
    /// .NET Framework 4.7.2 üzerinde harici IIS / ASP.NET Core gerektirmeyen yerleşik HTTP sunucusu.
    /// wwwroot/ statik dosyalarını ve tüm /api/* REST endpoint'lerini sunar.
    /// </summary>
    public sealed class EmbeddedWebServer : IDisposable
    {
        private static readonly JsonSerializerSettings JsonSettings = new JsonSerializerSettings
        {
            ContractResolver = new CamelCasePropertyNamesContractResolver(),
            DateTimeZoneHandling = DateTimeZoneHandling.Utc
        };

        private static readonly Regex AlertStatusRegex = new Regex(@"^/api/alerts/(\d+)/status$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex RuleIdRegex = new Regex(@"^/api/rules/(\d+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex WhitelistIdRegex = new Regex(@"^/api/firewall/whitelist/(\d+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex ThreatIntelRegex = new Regex(@"^/api/threat-intel/(.+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private readonly HttpListener _listener = new HttpListener();
        private readonly string _wwwrootDir;
        private readonly ISiemRepository _repository;
        private readonly IDatabaseInitializer _dbInit;
        private readonly WindowsEventLogCollector _collector;
        private readonly LogFolderWatcherService _fileWatcher;
        private readonly AttackSimulatorService _simulator;
        private readonly SoarOrchestratorService _soar;
        private readonly NotificationService _notifications;
        private readonly FirewallService _firewall;
        private readonly ThreatIntelService _threatIntel;
        private readonly ReportService _reports;
        private CancellationTokenSource _cts;
        private Task _listenTask;

        public string BaseUrl { get; private set; }

        public EmbeddedWebServer(
            string baseUrl,
            ISiemRepository repository,
            IDatabaseInitializer dbInit,
            WindowsEventLogCollector collector,
            LogFolderWatcherService fileWatcher,
            AttackSimulatorService simulator,
            SoarOrchestratorService soar,
            NotificationService notifications,
            FirewallService firewall,
            ThreatIntelService threatIntel,
            ReportService reports)
        {
            BaseUrl = baseUrl.TrimEnd('/');
            _repository = repository;
            _dbInit = dbInit;
            _collector = collector;
            _fileWatcher = fileWatcher;
            _simulator = simulator;
            _soar = soar;
            _notifications = notifications;
            _firewall = firewall;
            _threatIntel = threatIntel;
            _reports = reports;

            _wwwrootDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "wwwroot");
            _listener.Prefixes.Add(BaseUrl + "/");
        }

        public void Start()
        {
            _cts = new CancellationTokenSource();
            _listener.Start();
            _listenTask = Task.Run(() => AcceptLoopAsync(_cts.Token));
        }

        public void Stop()
        {
            if (_cts != null) _cts.Cancel();
            try { if (_listener.IsListening) _listener.Stop(); } catch { }
            try { if (_listenTask != null) _listenTask.Wait(1500); } catch { }
        }

        private async Task AcceptLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested && _listener.IsListening)
            {
                try
                {
                    var ctx = await _listener.GetContextAsync();
                    var ignored = Task.Run(() => HandleRequestAsync(ctx, ct));
                }
                catch (HttpListenerException) { break; }
                catch (ObjectDisposedException) { break; }
                catch { }
            }
        }

        private async Task HandleRequestAsync(HttpListenerContext ctx, CancellationToken ct)
        {
            var req = ctx.Request;
            var res = ctx.Response;
            try
            {
                string path = req.Url.AbsolutePath;
                string method = req.HttpMethod.ToUpperInvariant();

                if (path.StartsWith("/api/", StringComparison.OrdinalIgnoreCase))
                {
                    await RouteApiAsync(req, res, path, method, ct);
                    return;
                }

                await ServeStaticAsync(res, path);
            }
            catch (Exception ex)
            {
                try
                {
                    await WriteJsonAsync(res, new { message = ex.Message }, 500);
                }
                catch { }
            }
            finally
            {
                try { res.OutputStream.Close(); } catch { }
            }
        }

        private async Task RouteApiAsync(HttpListenerRequest req, HttpListenerResponse res, string path, string method, CancellationToken ct)
        {
            if (method == "GET" && path.Equals("/api/dashboard", StringComparison.OrdinalIgnoreCase))
            {
                var summaryTask = _repository.GetDashboardSummaryAsync(ct);
                var trendTask = _repository.GetHourlyTrendAsync(ct);
                var ipsTask = _repository.GetTopSuspiciousIpsAsync(10, ct);
                var eventTypesTask = _repository.GetTopEventTypesAsync(8, ct);
                var chTask = _repository.GetChannelDistributionAsync(ct);
                var sevTask = _repository.GetSeverityDistributionAsync(ct);
                var stateTask = _repository.GetAllCollectorStatesAsync(ct);
                var alertsTask = _repository.GetAlertsAsync(null, 15, ct);
                await Task.WhenAll(summaryTask, trendTask, ipsTask, eventTypesTask, chTask, sevTask, stateTask, alertsTask);

                await WriteJsonAsync(res, new
                {
                    summary = summaryTask.Result,
                    hourlyTrend = trendTask.Result,
                    topSuspiciousIps = ipsTask.Result,
                    topEventTypes = eventTypesTask.Result,
                    channelDistribution = chTask.Result,
                    severityDistribution = sevTask.Result,
                    collectorStates = stateTask.Result,
                    recentAlerts = alertsTask.Result,
                    machineName = Environment.MachineName,
                    databaseProvider = _dbInit.ProviderName,
                    databaseLocation = _dbInit.DatabaseLocationDescription,
                    realtimeWatcherActive = _collector.IsRealtimeActive,
                    watchFolderPath = _fileWatcher.WatchFolderPath,
                    fileWatcherActive = _fileWatcher.IsWatching,
                    serverTimeUtc = DateTime.UtcNow
                });
                return;
            }

            if (method == "GET" && path.Equals("/api/logs", StringComparison.OrdinalIgnoreCase))
            {
                var q = req.QueryString;
                int? eid = TryInt(q["eventId"]);
                int top = TryInt(q["top"]) ?? 120;
                var logs = await _repository.SearchLogsAsync(q["channel"], q["severity"], eid, q["search"], top, ct);
                await WriteJsonAsync(res, logs);
                return;
            }

            if (method == "GET" && path.Equals("/api/alerts", StringComparison.OrdinalIgnoreCase))
            {
                var q = req.QueryString;
                int top = TryInt(q["top"]) ?? 100;
                var alerts = await _repository.GetAlertsAsync(q["status"], top, ct);
                await WriteJsonAsync(res, alerts);
                return;
            }

            var mAlert = AlertStatusRegex.Match(path);
            if (method == "PATCH" && mAlert.Success)
            {
                long alertId = long.Parse(mAlert.Groups[1].Value);
                var body = await ReadJsonAsync<UpdateAlertStatusRequest>(req);
                bool ok = await _repository.UpdateAlertStatusAsync(alertId, body.Status, body.AnalystNote, ct);
                await WriteJsonAsync(res, new { alertId = alertId, status = body.Status }, ok ? 200 : 404);
                return;
            }

            if (method == "GET" && path.Equals("/api/rules", StringComparison.OrdinalIgnoreCase))
            {
                await WriteJsonAsync(res, await _repository.GetRulesAsync(ct));
                return;
            }

            var mRule = RuleIdRegex.Match(path);
            if (method == "PUT" && mRule.Success)
            {
                int ruleId = int.Parse(mRule.Groups[1].Value);
                var body = await ReadJsonAsync<UpdateRuleRequest>(req);
                bool ok = await _repository.UpdateRuleAsync(ruleId, body, ct);
                await WriteJsonAsync(res, new { ruleId = ruleId, message = "Kural güncellendi." }, ok ? 200 : 404);
                return;
            }

            if (method == "POST" && path.Equals("/api/collect", StringComparison.OrdinalIgnoreCase))
            {
                var sum = await _collector.CollectOnceAsync(ct);
                int fc = await _fileWatcher.ScanFolderOnceAsync(ct);
                sum.TotalCollected += fc;
                sum.ChannelStatuses["FileWatcher"] = "OK (" + fc + " yeni satır)";
                await WriteJsonAsync(res, sum);
                return;
            }

            if (method == "POST" && path.Equals("/api/analyze", StringComparison.OrdinalIgnoreCase))
            {
                await WriteJsonAsync(res, await _soar.RunDetectionAndRespondAsync("ManualAnalysis", ct));
                return;
            }

            if (method == "POST" && path.Equals("/api/simulate/bruteforce", StringComparison.OrdinalIgnoreCase))
            {
                var body = await ReadJsonAsync<BruteForceSimulationRequest>(req) ?? new BruteForceSimulationRequest();
                var r = await _simulator.SimulateAsync(body, ct);
                await WriteJsonAsync(res, new { insertedEvents = r.Item1, detectionResult = r.Item2, sourceIp = r.Item3, targetUser = r.Item4 });
                return;
            }

            if (method == "POST" && path.Equals("/api/filewatcher/demo", StringComparison.OrdinalIgnoreCase))
            {
                var r = await _fileWatcher.DropDemoLogFileAsync(ct);
                await WriteJsonAsync(res, new { filePath = r.Item1, fileName = Path.GetFileName(r.Item1), ingestedLines = r.Item2, watchFolder = _fileWatcher.WatchFolderPath });
                return;
            }

            if (method == "GET" && path.Equals("/api/soar/settings", StringComparison.OrdinalIgnoreCase))
            {
                await WriteJsonAsync(res, await _repository.GetSoarSettingsAsync(ct));
                return;
            }

            if (method == "PUT" && path.Equals("/api/soar/settings", StringComparison.OrdinalIgnoreCase))
            {
                var s = await ReadJsonAsync<SoarSettings>(req);
                await _repository.SaveSoarSettingsAsync(s, ct);
                if (!string.IsNullOrWhiteSpace(s.WatchFolderPath)) _fileWatcher.RestartWatcher(s.WatchFolderPath);
                await WriteJsonAsync(res, new { message = "SOAR ayarları kaydedildi." });
                return;
            }

            if (method == "POST" && path.Equals("/api/soar/test-notify", StringComparison.OrdinalIgnoreCase))
            {
                var r = await _notifications.SendTestAsync(ct);
                await WriteJsonAsync(res, new { discordSent = r.Item1, telegramSent = r.Item2, message = r.Item3 });
                return;
            }

            if (method == "GET" && path.Equals("/api/soar/actions", StringComparison.OrdinalIgnoreCase))
            {
                int top = TryInt(req.QueryString["top"]) ?? 50;
                await WriteJsonAsync(res, await _repository.GetSoarActionLogsAsync(top, ct));
                return;
            }

            if (method == "GET" && path.Equals("/api/firewall/blocked", StringComparison.OrdinalIgnoreCase))
            {
                bool activeOnly = string.Equals(req.QueryString["activeOnly"], "true", StringComparison.OrdinalIgnoreCase);
                await WriteJsonAsync(res, await _repository.GetBlockedIpsAsync(activeOnly, ct));
                return;
            }

            if (method == "POST" && path.Equals("/api/firewall/block", StringComparison.OrdinalIgnoreCase))
            {
                var body = await ReadJsonAsync<BlockIpRequest>(req);
                var r = await _firewall.BlockIpAsync(body.IpAddress, body.Reason, body.ForceRealFirewall, body.DurationMinutes, ct);
                await WriteJsonAsync(res, new { message = r.Item2, record = r.Item3 }, r.Item1 ? 200 : 400);
                return;
            }

            if (method == "POST" && path.Equals("/api/firewall/unblock", StringComparison.OrdinalIgnoreCase))
            {
                var body = await ReadJsonAsync<BlockIpRequest>(req);
                var r = await _firewall.UnblockIpAsync(body.IpAddress, false, ct);
                await WriteJsonAsync(res, new { success = r.Item1, message = r.Item2 });
                return;
            }

            if (method == "POST" && path.Equals("/api/firewall/block-all-threats", StringComparison.OrdinalIgnoreCase))
            {
                var body = await ReadJsonAsync<BlockIpRequest>(req);
                var r = await _firewall.BlockAllAttackingIpsAsync(body != null ? body.DurationMinutes : null, ct);
                await WriteJsonAsync(res, new { totalFound = r.Item1, blockedCount = r.Item2, skippedWhitelist = r.Item3, alreadyBlocked = r.Item4, failedCount = r.Item5, message = r.Item6 });
                return;
            }

            if (method == "POST" && path.Equals("/api/firewall/unblock-all", StringComparison.OrdinalIgnoreCase))
            {
                var r = await _firewall.UnblockAllActiveIpsAsync(ct);
                await WriteJsonAsync(res, new { unblockedCount = r.Item1, message = r.Item2 });
                return;
            }

            if (method == "GET" && path.Equals("/api/firewall/whitelist", StringComparison.OrdinalIgnoreCase))
            {
                await WriteJsonAsync(res, await _repository.GetWhitelistAsync(ct));
                return;
            }

            if (method == "POST" && path.Equals("/api/firewall/whitelist", StringComparison.OrdinalIgnoreCase))
            {
                var body = await ReadJsonAsync<AddWhitelistRequest>(req);
                var r = await _firewall.AddToWhitelistAsync(body.IpOrCidr, body.Label, ct);
                await WriteJsonAsync(res, new { message = r.Item2, record = r.Item3 }, r.Item1 ? 200 : 400);
                return;
            }

            var mWl = WhitelistIdRegex.Match(path);
            if (method == "DELETE" && mWl.Success)
            {
                long wlId = long.Parse(mWl.Groups[1].Value);
                bool ok = await _repository.RemoveWhitelistAsync(wlId, ct);
                await WriteJsonAsync(res, new { message = ok ? "Beyaz liste kaydı silindi." : "Kayıt silinemedi (127.0.0.1 silinemez)." }, ok ? 200 : 400);
                return;
            }

            var mIntel = ThreatIntelRegex.Match(path);
            if (method == "GET" && mIntel.Success)
            {
                string ip = Uri.UnescapeDataString(mIntel.Groups[1].Value);
                bool refresh = string.Equals(req.QueryString["refresh"], "true", StringComparison.OrdinalIgnoreCase);
                await WriteJsonAsync(res, await _threatIntel.LookupIpAsync(ip, refresh, ct));
                return;
            }

            if (method == "GET" && path.Equals("/api/reports/incident", StringComparison.OrdinalIgnoreCase))
            {
                string html = await _reports.BuildIncidentReportHtmlAsync(ct);
                byte[] bytes = Encoding.UTF8.GetBytes(html);
                res.StatusCode = 200;
                res.ContentType = "text/html; charset=utf-8";
                res.ContentLength64 = bytes.Length;
                await res.OutputStream.WriteAsync(bytes, 0, bytes.Length, ct);
                return;
            }

            if (method == "GET" && path.Equals("/api/reports/alerts.csv", StringComparison.OrdinalIgnoreCase))
            {
                byte[] bytes = await _reports.BuildAlertsCsvAsync(ct);
                res.StatusCode = 200;
                res.ContentType = "text/csv; charset=utf-8";
                res.AddHeader("Content-Disposition", "attachment; filename=\"SIEMLite-Alarmlar.csv\"");
                res.ContentLength64 = bytes.Length;
                await res.OutputStream.WriteAsync(bytes, 0, bytes.Length, ct);
                return;
            }

            if (method == "GET" && path.Equals("/api/reports/logs.csv", StringComparison.OrdinalIgnoreCase))
            {
                var q = req.QueryString;
                byte[] bytes = await _reports.BuildLogsCsvAsync(q["channel"], q["severity"], TryInt(q["eventId"]), q["search"], ct);
                res.StatusCode = 200;
                res.ContentType = "text/csv; charset=utf-8";
                res.AddHeader("Content-Disposition", "attachment; filename=\"SIEMLite-Loglar.csv\"");
                res.ContentLength64 = bytes.Length;
                await res.OutputStream.WriteAsync(bytes, 0, bytes.Length, ct);
                return;
            }

            await WriteJsonAsync(res, new { message = "Endpoint bulunamadı: " + path }, 404);
        }

        private async Task ServeStaticAsync(HttpListenerResponse res, string path)
        {
            if (path == "/" || string.IsNullOrEmpty(path)) path = "/index.html";
            string rel = path.TrimStart('/').Replace('/', Path.DirectorySeparatorChar);
            string full = Path.GetFullPath(Path.Combine(_wwwrootDir, rel));

            if (!full.StartsWith(_wwwrootDir, StringComparison.OrdinalIgnoreCase) || !File.Exists(full))
            {
                res.StatusCode = 404;
                return;
            }

            byte[] bytes = File.ReadAllBytes(full);
            res.StatusCode = 200;
            res.ContentType = GetMime(full);
            res.ContentLength64 = bytes.Length;
            await res.OutputStream.WriteAsync(bytes, 0, bytes.Length);
        }

        private static string GetMime(string file)
        {
            string ext = Path.GetExtension(file).ToLowerInvariant();
            if (ext == ".html") return "text/html; charset=utf-8";
            if (ext == ".css") return "text/css; charset=utf-8";
            if (ext == ".js") return "application/javascript; charset=utf-8";
            if (ext == ".json") return "application/json; charset=utf-8";
            if (ext == ".png") return "image/png";
            if (ext == ".svg") return "image/svg+xml";
            return "application/octet-stream";
        }

        private static async Task<T> ReadJsonAsync<T>(HttpListenerRequest req)
        {
            using (var reader = new StreamReader(req.InputStream, req.ContentEncoding ?? Encoding.UTF8))
            {
                string txt = await reader.ReadToEndAsync();
                if (string.IsNullOrWhiteSpace(txt)) return default(T);
                return JsonConvert.DeserializeObject<T>(txt, JsonSettings);
            }
        }

        private static async Task WriteJsonAsync(HttpListenerResponse res, object obj, int statusCode = 200)
        {
            string json = JsonConvert.SerializeObject(obj, JsonSettings);
            byte[] bytes = Encoding.UTF8.GetBytes(json);
            res.StatusCode = statusCode;
            res.ContentType = "application/json; charset=utf-8";
            res.ContentLength64 = bytes.Length;
            await res.OutputStream.WriteAsync(bytes, 0, bytes.Length);
        }

        private static int? TryInt(string s)
        {
            int v;
            return int.TryParse(s, out v) ? (int?)v : null;
        }

        public void Dispose()
        {
            Stop();
            try { _listener.Close(); } catch { }
            if (_cts != null) _cts.Dispose();
        }
    }
}
