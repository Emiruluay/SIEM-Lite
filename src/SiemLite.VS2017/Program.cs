using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using SiemLite.VS2017.Data;
using SiemLite.VS2017.Services;

namespace SiemLite.VS2017
{
    public static class Program
    {
        private const string MutexName = @"Local\SIEMLite_VS2017_SingleInstance";

        [STAThread]
        public static void Main(string[] args)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls11 | SecurityProtocolType.Tls;

            bool headless = args != null && args.Any(a =>
                a.Equals("--headless", StringComparison.OrdinalIgnoreCase) ||
                a.Equals("--no-browser", StringComparison.OrdinalIgnoreCase));

            bool isFirst;
            using (var mutex = new Mutex(true, MutexName, out isFirst))
            {
                if (!isFirst && !headless)
                {
                    string existingUrl = ReadSavedUrl() ?? "http://127.0.0.1:5180";
                    TrayApplicationContext.OpenUrl(existingUrl);
                    return;
                }

                int preferredPort = ExtractPortArg(args) ?? AppConfigHelper.GetIntSetting("ServerPort", 5180);
                int port = ResolvePort(preferredPort);
                string baseUrl = "http://127.0.0.1:" + port;

                IDatabaseInitializer dbInit;
                ISiemRepository repo;
                if (AppConfigHelper.IsSqlServerSelected())
                {
                    dbInit = new SqlServerDatabaseInitializer();
                    repo = new SqlServerSiemRepository();
                }
                else
                {
                    dbInit = new SqliteDatabaseInitializer();
                    repo = new SqliteSiemRepository();
                }

                try
                {
                    dbInit.InitializeAsync().GetAwaiter().GetResult();
                }
                catch (Exception ex)
                {
                    if (!headless)
                    {
                        MessageBox.Show("Veritabanı (" + dbInit.ProviderName + ") başlatılamadı:\n\n" + ex.Message, "SIEM Lite — Hata", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return;
                    }
                    throw;
                }

                var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
                http.DefaultRequestHeaders.UserAgent.ParseAdd("SIEMLite/1.0 (Emir Uluay)");

                var notifications = new NotificationService(repo, http);
                var firewall = new FirewallService(repo);
                var threatIntel = new ThreatIntelService(repo, http);
                var soar = new SoarOrchestratorService(repo, notifications, firewall);
                var simulator = new AttackSimulatorService(repo, soar);
                var reports = new ReportService(repo, dbInit);

                var banTimerCts = new CancellationTokenSource();
                var ignoredBanLoop = Task.Run(async () =>
                {
                    while (!banTimerCts.IsCancellationRequested)
                    {
                        try { await Task.Delay(20000, banTimerCts.Token); } catch { break; }
                        try { await firewall.ProcessExpiredBansAsync(banTimerCts.Token); } catch { }
                    }
                });

                using (var collector = new WindowsEventLogCollector(repo, soar))
                using (var fileWatcher = new LogFolderWatcherService(repo, soar))
                using (var server = new EmbeddedWebServer(baseUrl, repo, dbInit, collector, fileWatcher, simulator, soar, notifications, firewall, threatIntel, reports))
                {
                    server.Start();
                    collector.Start();
                    fileWatcher.StartAsync().GetAwaiter().GetResult();
                    SaveActiveUrl(baseUrl);

                    if (headless)
                    {
                        Thread.Sleep(Timeout.Infinite);
                        return;
                    }

                    if (AppConfigHelper.GetBoolSetting("OpenBrowserOnStart", true))
                    {
                        TrayApplicationContext.OpenUrl(baseUrl);
                    }

                    Application.EnableVisualStyles();
                    Application.SetCompatibleTextRenderingDefault(false);
                    using (var tray = new TrayApplicationContext(baseUrl, collector, dbInit, () =>
                    {
                        banTimerCts.Cancel();
                        server.Stop();
                        collector.Stop();
                        fileWatcher.Dispose();
                    }))
                    {
                        Application.Run(tray);
                    }
                }
            }
        }

        private static int ResolvePort(int preferred)
        {
            if (IsPortFree(preferred)) return preferred;
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int free = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return free;
        }

        private static bool IsPortFree(int port)
        {
            try
            {
                var l = new TcpListener(IPAddress.Loopback, port);
                l.Start();
                l.Stop();
                return true;
            }
            catch { return false; }
        }

        private static int? ExtractPortArg(string[] args)
        {
            if (args == null) return null;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i].Equals("--port", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    int p;
                    if (int.TryParse(args[i + 1], out p)) return p;
                }
            }
            return null;
        }

        private static string UrlStatePath()
        {
            return Path.Combine(AppConfigHelper.GetDefaultDataDir(), "active-url-vs2017.txt");
        }

        private static void SaveActiveUrl(string url)
        {
            try { File.WriteAllText(UrlStatePath(), url); } catch { }
        }

        private static string ReadSavedUrl()
        {
            try
            {
                string p = UrlStatePath();
                return File.Exists(p) ? File.ReadAllText(p).Trim() : null;
            }
            catch { return null; }
        }
    }
}
