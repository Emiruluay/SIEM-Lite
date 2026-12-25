using System;
using System.Collections.Generic;
using System.Configuration;
using System.Data.SQLite;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Data
{
    public interface IDatabaseInitializer
    {
        string ProviderName { get; }
        string DatabaseLocationDescription { get; }
        Task InitializeAsync(CancellationToken ct = default(CancellationToken));
    }

    public interface ISiemRepository
    {
        string ProviderName { get; }
        Task<int> InsertLogsBatchAsync(IReadOnlyList<SecurityLog> logs, CancellationToken ct = default(CancellationToken));
        Task<DetectionRunResult> RunAllDetectionsAsync(CancellationToken ct = default(CancellationToken));
        Task<DashboardSummary> GetDashboardSummaryAsync(CancellationToken ct = default(CancellationToken));
        Task<List<HourlyTrendPoint>> GetHourlyTrendAsync(CancellationToken ct = default(CancellationToken));
        Task<List<SuspiciousIpItem>> GetTopSuspiciousIpsAsync(int top = 10, CancellationToken ct = default(CancellationToken));
        Task<List<TopEventTypeItem>> GetTopEventTypesAsync(int top = 8, CancellationToken ct = default(CancellationToken));
        Task<List<ChannelDistributionItem>> GetChannelDistributionAsync(CancellationToken ct = default(CancellationToken));
        Task<List<SeverityDistributionItem>> GetSeverityDistributionAsync(CancellationToken ct = default(CancellationToken));
        Task<List<SecurityLog>> SearchLogsAsync(string channel, string severity, int? eventId, string search, int top = 100, CancellationToken ct = default(CancellationToken));
        Task<List<SecurityAlert>> GetAlertsAsync(string status = null, int top = 100, CancellationToken ct = default(CancellationToken));
        Task<List<SecurityAlert>> GetRecentAlertsSinceAsync(DateTime sinceUtc, CancellationToken ct = default(CancellationToken));
        Task<bool> UpdateAlertStatusAsync(long alertId, string status, string note, CancellationToken ct = default(CancellationToken));
        Task<List<DetectionRule>> GetRulesAsync(CancellationToken ct = default(CancellationToken));
        Task<bool> UpdateRuleAsync(int ruleId, UpdateRuleRequest req, CancellationToken ct = default(CancellationToken));
        Task<CollectorChannelState> GetCollectorStateAsync(string channel, CancellationToken ct = default(CancellationToken));
        Task<List<CollectorChannelState>> GetAllCollectorStatesAsync(CancellationToken ct = default(CancellationToken));
        Task UpsertCollectorStateAsync(string channel, long lastRecordId, string status, int newlyCollected, CancellationToken ct = default(CancellationToken));
        Task<List<BlockedIpRecord>> GetBlockedIpsAsync(bool activeOnly = false, CancellationToken ct = default(CancellationToken));
        Task<List<BlockedIpRecord>> GetExpiredBlockedIpsAsync(CancellationToken ct = default(CancellationToken));
        Task<bool> IsIpBlockedAsync(string ipAddress, CancellationToken ct = default(CancellationToken));
        Task<BlockedIpRecord> AddBlockedIpAsync(string ipAddress, string reason, string mode, string ruleName, DateTime? expiresAtUtc, CancellationToken ct = default(CancellationToken));
        Task<bool> MarkIpUnblockedAsync(string ipAddress, CancellationToken ct = default(CancellationToken));
        Task<List<WhitelistIpRecord>> GetWhitelistAsync(CancellationToken ct = default(CancellationToken));
        Task<WhitelistIpRecord> AddWhitelistAsync(string ipOrCidr, string label, CancellationToken ct = default(CancellationToken));
        Task<bool> RemoveWhitelistAsync(long whitelistId, CancellationToken ct = default(CancellationToken));
        Task<SoarSettings> GetSoarSettingsAsync(CancellationToken ct = default(CancellationToken));
        Task SaveSoarSettingsAsync(SoarSettings settings, CancellationToken ct = default(CancellationToken));
        Task AddSoarActionLogAsync(string actionType, string target, string result, string details, CancellationToken ct = default(CancellationToken));
        Task<List<SoarActionLog>> GetSoarActionLogsAsync(int top = 50, CancellationToken ct = default(CancellationToken));
        Task<ThreatIntelResult> GetCachedThreatIntelAsync(string ipAddress, TimeSpan maxAge, CancellationToken ct = default(CancellationToken));
        Task SaveThreatIntelCacheAsync(ThreatIntelResult intel, CancellationToken ct = default(CancellationToken));
    }

    public static class RiskScoreCalculator
    {
        public static void Apply(DashboardSummary s)
        {
            int raw = 0;
            raw += (int)Math.Min(60, s.CriticalOpenAlerts * 28);
            raw += (int)Math.Min(35, s.HighOpenAlerts * 14);
            raw += (int)Math.Min(20, (s.FailedLoginsLast24Hours / 5) * 4);
            raw += (int)Math.Min(15, s.SuspiciousUniqueIps24Hours * 4);

            if (raw < 0) raw = 0;
            if (raw > 100) raw = 100;
            s.RiskScore = raw;

            if (raw >= 75) s.RiskLevel = "Kritik";
            else if (raw >= 45) s.RiskLevel = "Yüksek";
            else if (raw >= 20) s.RiskLevel = "Orta";
            else s.RiskLevel = "Düşük";
        }

        public static string DescribeEventId(int eventId)
        {
            switch (eventId)
            {
                case 4625: return "4625 — Hatalı Giriş";
                case 4624: return "4624 — Başarılı Giriş";
                case 4672: return "4672 — Özel Yetki Atama";
                case 4663: return "4663 — Kritik Dosya Erişimi";
                case 4740: return "4740 — Hesap Kilitleme";
                case 4720: return "4720 — Yeni Hesap";
                case 1102: return "1102 — Log Temizleme";
                case 5157: return "5157 — Firewall Bağlantı Engeli";
                case 5152: return "5152 — Paket Düşürüldü";
                case 9001: return "9001 — Port Tarama / Ağ Olayı";
                case 9002: return "9002 — Dosya Log Uyarısı";
                default: return "Event ID " + eventId;
            }
        }
    }

    public static class AppConfigHelper
    {
        public static string GetDefaultDataDir()
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SIEMLite");
            Directory.CreateDirectory(dir);
            return dir;
        }

        public static string GetDefaultSqlitePath()
        {
            return Path.Combine(GetDefaultDataDir(), "siemlite.db");
        }

        public static string GetDefaultWatchFolderPath()
        {
            string dir = Path.Combine(GetDefaultDataDir(), "WatchLogs");
            Directory.CreateDirectory(dir);
            return dir;
        }

        public static string GetConnectionString()
        {
            string envConn = Environment.GetEnvironmentVariable("SIEMLITE_CONN");
            if (!string.IsNullOrWhiteSpace(envConn)) return envConn;

            var cs = ConfigurationManager.ConnectionStrings["SiemDb"];
            return cs != null ? cs.ConnectionString : null;
        }

        public static bool IsSqlServerSelected()
        {
            string provider = Environment.GetEnvironmentVariable("SIEMLITE_PROVIDER")
                              ?? ConfigurationManager.AppSettings["DatabaseProvider"];
            if (!string.IsNullOrWhiteSpace(provider))
            {
                if (provider.Equals("SqlServer", StringComparison.OrdinalIgnoreCase) ||
                    provider.Equals("MSSQL", StringComparison.OrdinalIgnoreCase))
                    return true;
                if (provider.Equals("Sqlite", StringComparison.OrdinalIgnoreCase))
                    return false;
            }

            string connStr = GetConnectionString();
            if (string.IsNullOrWhiteSpace(connStr)) return false;

            bool looksLikeSql =
                connStr.IndexOf("Initial Catalog=", StringComparison.OrdinalIgnoreCase) >= 0 ||
                connStr.IndexOf("Database=", StringComparison.OrdinalIgnoreCase) >= 0 ||
                connStr.IndexOf("Server=", StringComparison.OrdinalIgnoreCase) >= 0;

            bool looksLikeSqlite =
                connStr.IndexOf(".db", StringComparison.OrdinalIgnoreCase) >= 0 ||
                connStr.IndexOf(".sqlite", StringComparison.OrdinalIgnoreCase) >= 0;

            return looksLikeSql && !looksLikeSqlite;
        }

        public static void ResolveSqliteConnection(out string connectionString, out string dbFilePath)
        {
            string raw = GetConnectionString();
            if (string.IsNullOrWhiteSpace(raw) || IsSqlServerSelected())
            {
                dbFilePath = GetDefaultSqlitePath();
                connectionString = "Data Source=" + dbFilePath + ";Version=3;Journal Mode=WAL;";
                return;
            }

            string expanded = Environment.ExpandEnvironmentVariables(raw);
            var builder = new SQLiteConnectionStringBuilder(expanded);
            string ds = string.IsNullOrWhiteSpace(builder.DataSource)
                ? GetDefaultSqlitePath()
                : Environment.ExpandEnvironmentVariables(builder.DataSource);

            if (!Path.IsPathRooted(ds) && !ds.Equals(":memory:", StringComparison.OrdinalIgnoreCase))
                ds = Path.Combine(GetDefaultDataDir(), ds);

            if (!ds.Equals(":memory:", StringComparison.OrdinalIgnoreCase))
            {
                string parent = Path.GetDirectoryName(ds);
                if (!string.IsNullOrWhiteSpace(parent)) Directory.CreateDirectory(parent);
            }

            builder.DataSource = ds;
            builder.Version = 3;
            dbFilePath = ds;
            connectionString = builder.ConnectionString;
        }

        public static int GetIntSetting(string key, int defaultValue)
        {
            string val = ConfigurationManager.AppSettings[key];
            int parsed;
            return int.TryParse(val, out parsed) ? parsed : defaultValue;
        }

        public static bool GetBoolSetting(string key, bool defaultValue)
        {
            string val = ConfigurationManager.AppSettings[key];
            bool parsed;
            return bool.TryParse(val, out parsed) ? parsed : defaultValue;
        }

        public static string[] GetChannels()
        {
            string raw = ConfigurationManager.AppSettings["CollectorChannels"];
            if (string.IsNullOrWhiteSpace(raw))
                return new[] { "Security", "System", "Application" };

            var parts = raw.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++) parts[i] = parts[i].Trim();
            return parts;
        }
    }
}
