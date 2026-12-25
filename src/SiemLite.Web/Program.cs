using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Versioning;
using System.Windows.Forms;
using Microsoft.Extensions.FileProviders;
using SiemLite.Web.Data;
using SiemLite.Web.Services;

namespace SiemLite.Web;

[SupportedOSPlatform("windows")]
public static class Program
{
    private const string SingleInstanceMutexName = @"Local\SIEMLite_SingleInstance_v1";

    [STAThread]
    public static void Main(string[] args)
    {
        bool headless = args.Any(a =>
            a.Equals("--headless", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("--no-browser", StringComparison.OrdinalIgnoreCase));

        using var mutex = new Mutex(true, SingleInstanceMutexName, out bool isFirstInstance);
        if (!isFirstInstance && !headless)
        {
            // Uygulama zaten çalışıyorsa yeni pencere açmak yerine mevcut paneli tarayıcıda aç
            string existingUrl = ReadSavedUrl() ?? "http://127.0.0.1:5180";
            TrayApplicationContext.OpenUrl(existingUrl);
            return;
        }

        // Tek dosya .exe yanında appsettings.json varsa onu kullan, yoksa varsayılanlarla çalış
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            Args = args,
            ContentRootPath = AppContext.BaseDirectory
        });

        builder.Configuration
            .AddJsonFile(Path.Combine(AppContext.BaseDirectory, "appsettings.json"), optional: true, reloadOnChange: false)
            .AddEnvironmentVariables();

        // Boş port seçimi (varsayılan 5180, doluysa otomatik boş port)
        int requestedPort = builder.Configuration.GetValue<int?>("Server:Port") ?? 5180;
        int port = ResolveAvailablePort(requestedPort);
        string listenUrl = $"http://127.0.0.1:{port}";

        // Komut satırından --urls verilmişse onu, yoksa otomatik boş portu kullan
        listenUrl = ExtractUrlArg(args) ?? listenUrl;
        builder.WebHost.UseUrls(listenUrl);

        // Veritabanı sağlayıcı seçimi: Varsayılan SQLite, ConnectionString/DatabaseProvider ile SQL Server
        bool useSqlServer = DatabaseConfigHelper.IsSqlServerSelected(builder.Configuration);
        if (useSqlServer)
        {
            builder.Services.AddSingleton<IDatabaseInitializer, DatabaseInitializer>();
            builder.Services.AddSingleton<ISiemRepository, SiemRepository>();
        }
        else
        {
            builder.Services.AddSingleton<IDatabaseInitializer, SqliteDatabaseInitializer>();
            builder.Services.AddSingleton<ISiemRepository, SqliteSiemRepository>();
        }

        builder.Services.AddControllers();
        builder.Services.AddHttpClient("SoarHttp", c =>
        {
            c.Timeout = TimeSpan.FromSeconds(10);
            c.DefaultRequestHeaders.UserAgent.ParseAdd("SIEMLite/1.0 (Emir Uluay)");
        });
        builder.Services.AddSingleton<NotificationService>();
        builder.Services.AddSingleton<FirewallService>();
        builder.Services.AddSingleton<ThreatIntelService>();
        builder.Services.AddSingleton<SoarOrchestratorService>();
        builder.Services.AddSingleton<ReportService>();
        builder.Services.AddSingleton<AttackSimulatorService>();

        builder.Services.AddSingleton<WindowsEventLogCollector>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<WindowsEventLogCollector>());

        builder.Services.AddSingleton<LogFolderWatcherService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<LogFolderWatcherService>());

        builder.Services.AddHostedService<BanExpirationWorker>();

        var app = builder.Build();

        // Başlangıçta veritabanını (SQLite veya SQL Server) otomatik oluştur/hazırla
        var dbInit = app.Services.GetRequiredService<IDatabaseInitializer>();
        try
        {
            dbInit.InitializeAsync().GetAwaiter().GetResult();
            app.Logger.LogInformation(
                "Veritabanı hazır ({Provider}): {Location}",
                dbInit.ProviderName,
                dbInit.DatabaseLocationDescription);
        }
        catch (Exception ex)
        {
            app.Logger.LogError(ex, "Veritabanı başlatılırken hata oluştu.");
            if (!headless)
            {
                MessageBox.Show(
                    $"SIEM Lite veritabanı ({dbInit.ProviderName}) başlatılamadı:\n\n{ex.Message}",
                    "SIEM Lite — Veritabanı Hatası",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
                return;
            }
            throw;
        }

        // Tek dosya .exe için gömülü wwwroot sağlayıcısı (geliştirme ortamında fiziksel klasör öncelikli)
        IFileProvider webRootProvider = ResolveWebFileProvider(app.Environment.ContentRootPath);
        app.UseDefaultFiles(new DefaultFilesOptions
        {
            FileProvider = webRootProvider,
            DefaultFileNames = ["index.html"]
        });
        app.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = webRootProvider
        });
        app.MapControllers();

        SaveActiveUrl(listenUrl);

        if (headless)
        {
            app.Run();
            return;
        }

        // Konsolsuz masaüstü modu: Kestrel'i başlat, tarayıcıda paneli aç ve Sistem Tepsisinde çalış
        app.StartAsync().GetAwaiter().GetResult();

        bool openBrowser = builder.Configuration.GetValue<bool?>("Server:OpenBrowserOnStart") ?? true;
        if (openBrowser)
        {
            TrayApplicationContext.OpenUrl(listenUrl);
        }

        System.Windows.Forms.Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        System.Windows.Forms.Application.EnableVisualStyles();
        System.Windows.Forms.Application.SetCompatibleTextRenderingDefault(false);
        var collector = app.Services.GetRequiredService<WindowsEventLogCollector>();
        using var trayContext = new TrayApplicationContext(
            listenUrl,
            collector,
            dbInit,
            async () =>
            {
                await app.StopAsync(TimeSpan.FromSeconds(5));
                await app.DisposeAsync();
            });

        System.Windows.Forms.Application.Run(trayContext);
    }

    private static IFileProvider ResolveWebFileProvider(string contentRootPath)
    {
        string physicalWwwRoot = Path.Combine(contentRootPath, "wwwroot");
        if (Directory.Exists(physicalWwwRoot) && File.Exists(Path.Combine(physicalWwwRoot, "index.html")))
        {
            return new PhysicalFileProvider(physicalWwwRoot);
        }

        // Tek dosya PublishSingleFile içindeki gömülü wwwroot kaynaklarını sun
        return new ManifestEmbeddedFileProvider(Assembly.GetExecutingAssembly(), "wwwroot");
    }

    private static int ResolveAvailablePort(int preferredPort)
    {
        if (IsPortAvailable(preferredPort)) return preferredPort;

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int freePort = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return freePort;
    }

    private static bool IsPortAvailable(int port)
    {
        try
        {
            using var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string? ExtractUrlArg(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].StartsWith("--urls=", StringComparison.OrdinalIgnoreCase))
            {
                return args[i]["--urls=".Length..].Split(';')[0].Trim();
            }
            if (args[i].Equals("--urls", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                return args[i + 1].Split(';')[0].Trim();
            }
        }
        return null;
    }

    private static string GetUrlStateFilePath()
    {
        string dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SIEMLite");
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "active-url.txt");
    }

    private static void SaveActiveUrl(string url)
    {
        try { File.WriteAllText(GetUrlStateFilePath(), url); } catch { }
    }

    private static string? ReadSavedUrl()
    {
        try
        {
            string path = GetUrlStateFilePath();
            return File.Exists(path) ? File.ReadAllText(path).Trim() : null;
        }
        catch
        {
            return null;
        }
    }
}
