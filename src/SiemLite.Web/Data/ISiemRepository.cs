using SiemLite.Web.Models;

namespace SiemLite.Web.Data;

public interface IDatabaseInitializer
{
    string ProviderName { get; }
    string DatabaseLocationDescription { get; }
    Task InitializeAsync(CancellationToken ct = default);
}

public interface ISiemRepository
{
    string ProviderName { get; }
    Task<int> InsertLogsBatchAsync(IReadOnlyList<SecurityLog> logs, CancellationToken ct = default);
    Task<DetectionRunResult> RunAllDetectionsAsync(CancellationToken ct = default);
    Task<DashboardSummary> GetDashboardSummaryAsync(CancellationToken ct = default);
    Task<List<HourlyTrendPoint>> GetHourlyTrendAsync(CancellationToken ct = default);
    Task<List<SuspiciousIpItem>> GetTopSuspiciousIpsAsync(int top = 10, CancellationToken ct = default);
    Task<List<TopEventTypeItem>> GetTopEventTypesAsync(int top = 8, CancellationToken ct = default);
    Task<List<ChannelDistributionItem>> GetChannelDistributionAsync(CancellationToken ct = default);
    Task<List<SeverityDistributionItem>> GetSeverityDistributionAsync(CancellationToken ct = default);
    Task<List<SecurityLog>> SearchLogsAsync(string? channel, string? severity, int? eventId, string? search, int top = 100, CancellationToken ct = default);
    Task<List<SecurityAlert>> GetAlertsAsync(string? status = null, int top = 100, CancellationToken ct = default);
    Task<List<SecurityAlert>> GetRecentAlertsSinceAsync(DateTime sinceUtc, CancellationToken ct = default);
    Task<bool> UpdateAlertStatusAsync(long alertId, string status, string? note, CancellationToken ct = default);
    Task<List<DetectionRule>> GetRulesAsync(CancellationToken ct = default);
    Task<bool> UpdateRuleAsync(int ruleId, UpdateRuleRequest req, CancellationToken ct = default);
    Task<CollectorChannelState?> GetCollectorStateAsync(string channel, CancellationToken ct = default);
    Task<List<CollectorChannelState>> GetAllCollectorStatesAsync(CancellationToken ct = default);
    Task UpsertCollectorStateAsync(string channel, long lastRecordId, string status, int newlyCollected, CancellationToken ct = default);

    // SOAR & Firewall (Fail2Ban Whitelist + Süreli Ban)
    Task<List<BlockedIpRecord>> GetBlockedIpsAsync(bool activeOnly = false, CancellationToken ct = default);
    Task<List<BlockedIpRecord>> GetExpiredBlockedIpsAsync(CancellationToken ct = default);
    Task<bool> IsIpBlockedAsync(string ipAddress, CancellationToken ct = default);
    Task<BlockedIpRecord> AddBlockedIpAsync(string ipAddress, string reason, string mode, string ruleName, DateTime? expiresAtUtc, CancellationToken ct = default);
    Task<bool> MarkIpUnblockedAsync(string ipAddress, CancellationToken ct = default);
    Task<List<WhitelistIpRecord>> GetWhitelistAsync(CancellationToken ct = default);
    Task<WhitelistIpRecord> AddWhitelistAsync(string ipOrCidr, string label, CancellationToken ct = default);
    Task<bool> RemoveWhitelistAsync(long whitelistId, CancellationToken ct = default);
    Task<SoarSettings> GetSoarSettingsAsync(CancellationToken ct = default);
    Task SaveSoarSettingsAsync(SoarSettings settings, CancellationToken ct = default);
    Task AddSoarActionLogAsync(string actionType, string target, string result, string details, CancellationToken ct = default);
    Task<List<SoarActionLog>> GetSoarActionLogsAsync(int top = 50, CancellationToken ct = default);

    // Threat Intelligence Cache
    Task<ThreatIntelResult?> GetCachedThreatIntelAsync(string ipAddress, TimeSpan maxAge, CancellationToken ct = default);
    Task SaveThreatIntelCacheAsync(ThreatIntelResult intel, CancellationToken ct = default);
}

public static class RiskScoreCalculator
{
    public static (int Score, string Level) Compute(DashboardSummary s)
    {
        int raw = 0;
        raw += (int)Math.Min(60, s.CriticalOpenAlerts * 28);
        raw += (int)Math.Min(35, s.HighOpenAlerts * 14);
        raw += (int)Math.Min(20, (s.FailedLoginsLast24Hours / 5) * 4);
        raw += (int)Math.Min(15, s.SuspiciousUniqueIps24Hours * 4);

        int score = Math.Clamp(raw, 0, 100);
        string level = score switch
        {
            >= 75 => "Kritik",
            >= 45 => "Yüksek",
            >= 20 => "Orta",
            _ => "Düşük"
        };
        return (score, level);
    }

    public static string DescribeEventId(int eventId) => eventId switch
    {
        4625 => "4625 — Hatalı Giriş",
        4624 => "4624 — Başarılı Giriş",
        4672 => "4672 — Özel Yetki Atama",
        4663 => "4663 — Kritik Dosya Erişimi",
        4740 => "4740 — Hesap Kilitleme",
        4720 => "4720 — Yeni Hesap",
        1102 => "1102 — Log Temizleme",
        5157 => "5157 — Firewall Bağlantı Engeli",
        5152 => "5152 — Paket Düşürüldü",
        9001 => "9001 — Port Tarama / Ağ Olayı",
        9002 => "9002 — Dosya Log Uyarısı",
        _ => $"Event ID {eventId}"
    };
}

public static class DatabaseConfigHelper
{
    public static string GetDefaultDataDir()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var dir = Path.Combine(localAppData, "SIEMLite");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static string GetDefaultSqlitePath() => Path.Combine(GetDefaultDataDir(), "siemlite.db");
    public static string GetDefaultWatchFolderPath()
    {
        var dir = Path.Combine(GetDefaultDataDir(), "WatchLogs");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public static bool IsSqlServerSelected(IConfiguration configuration)
    {
        string? provider = configuration["DatabaseProvider"];
        if (!string.IsNullOrWhiteSpace(provider))
        {
            if (provider.Equals("SqlServer", StringComparison.OrdinalIgnoreCase) ||
                provider.Equals("MSSQL", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (provider.Equals("Sqlite", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        string? connStr = configuration.GetConnectionString("SiemDb");
        if (string.IsNullOrWhiteSpace(connStr)) return false;

        bool looksLikeSqlServer =
            connStr.Contains("Initial Catalog=", StringComparison.OrdinalIgnoreCase) ||
            connStr.Contains("Database=", StringComparison.OrdinalIgnoreCase) ||
            connStr.Contains("Server=", StringComparison.OrdinalIgnoreCase) ||
            connStr.Contains("Trusted_Connection=", StringComparison.OrdinalIgnoreCase) ||
            connStr.Contains("Integrated Security=", StringComparison.OrdinalIgnoreCase);

        bool looksLikeSqliteFile =
            connStr.Contains(".db", StringComparison.OrdinalIgnoreCase) ||
            connStr.Contains(".sqlite", StringComparison.OrdinalIgnoreCase) ||
            connStr.Contains(":memory:", StringComparison.OrdinalIgnoreCase);

        return looksLikeSqlServer && !looksLikeSqliteFile;
    }

    public static (string ConnectionString, string DbFilePath) ResolveSqliteConnection(IConfiguration configuration)
    {
        string? raw = configuration.GetConnectionString("SiemDb");
        if (string.IsNullOrWhiteSpace(raw) || IsSqlServerSelected(configuration))
        {
            string defaultPath = GetDefaultSqlitePath();
            return ($"Data Source={defaultPath};Cache=Shared;", defaultPath);
        }

        string expanded = Environment.ExpandEnvironmentVariables(raw);
        var builder = new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder(expanded);
        string dataSource = string.IsNullOrWhiteSpace(builder.DataSource)
            ? GetDefaultSqlitePath()
            : Environment.ExpandEnvironmentVariables(builder.DataSource);

        if (!Path.IsPathRooted(dataSource) && !dataSource.Equals(":memory:", StringComparison.OrdinalIgnoreCase))
        {
            dataSource = Path.Combine(GetDefaultDataDir(), dataSource);
        }

        if (!dataSource.Equals(":memory:", StringComparison.OrdinalIgnoreCase))
        {
            string? parent = Path.GetDirectoryName(dataSource);
            if (!string.IsNullOrWhiteSpace(parent)) Directory.CreateDirectory(parent);
        }

        builder.DataSource = dataSource;
        builder.Cache = Microsoft.Data.Sqlite.SqliteCacheMode.Shared;
        return (builder.ToString(), dataSource);
    }
}
