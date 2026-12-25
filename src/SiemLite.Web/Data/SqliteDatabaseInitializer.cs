using Microsoft.Data.Sqlite;

namespace SiemLite.Web.Data;

public sealed class SqliteDatabaseInitializer : IDatabaseInitializer
{
    private readonly string _connectionString;
    private readonly string _dbFilePath;
    private readonly ILogger<SqliteDatabaseInitializer> _logger;

    public string ProviderName => "SQLite";
    public string DatabaseLocationDescription => _dbFilePath;

    public SqliteDatabaseInitializer(
        IConfiguration configuration,
        ILogger<SqliteDatabaseInitializer> logger)
    {
        (_connectionString, _dbFilePath) = DatabaseConfigHelper.ResolveSqliteConnection(configuration);
        _logger = logger;
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct);

        await ExecuteNonQueryAsync(conn, """
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            """, ct);

        await ExecuteNonQueryAsync(conn, """
            CREATE TABLE IF NOT EXISTS SecurityLogs
            (
                LogId            INTEGER PRIMARY KEY AUTOINCREMENT,
                EventRecordId    INTEGER NOT NULL,
                LogChannel       TEXT    NOT NULL,
                EventId          INTEGER NOT NULL,
                LevelName        TEXT    NOT NULL,
                Severity         TEXT    NOT NULL,
                ProviderName     TEXT    NULL,
                MachineName      TEXT    NOT NULL,
                TargetUser       TEXT    NULL,
                TargetDomain     TEXT    NULL,
                SourceIp         TEXT    NULL,
                SourcePort       INTEGER NULL,
                TargetPort       INTEGER NULL,
                LogonType        INTEGER NULL,
                FailureReason    TEXT    NULL,
                MessageSummary   TEXT    NULL,
                RawXml           TEXT    NULL,
                EventTimeUtc     TEXT    NOT NULL,
                IngestedAtUtc    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                IsSimulated      INTEGER NOT NULL DEFAULT 0
            );
            """, ct);

        // Eski veritabanından yükseltme yapılıyorsa yeni kolonları güvenle ekle
        if (!await ColumnExistsAsync(conn, "SecurityLogs", "TargetPort", ct))
        {
            await ExecuteNonQueryAsync(conn, "ALTER TABLE SecurityLogs ADD COLUMN TargetPort INTEGER NULL;", ct);
        }

        await ExecuteNonQueryAsync(conn, """
            CREATE UNIQUE INDEX IF NOT EXISTS UX_SecurityLogs_Dedup
                ON SecurityLogs (MachineName, LogChannel, EventRecordId);

            CREATE INDEX IF NOT EXISTS IX_SecurityLogs_BruteForce
                ON SecurityLogs (EventId, EventTimeUtc DESC, SourceIp, TargetUser);

            CREATE INDEX IF NOT EXISTS IX_SecurityLogs_Channel_Time
                ON SecurityLogs (LogChannel, EventTimeUtc DESC);

            CREATE INDEX IF NOT EXISTS IX_SecurityLogs_PortScan
                ON SecurityLogs (SourceIp, EventTimeUtc DESC, TargetPort);

            CREATE TABLE IF NOT EXISTS DetectionRules
            (
                RuleId            INTEGER PRIMARY KEY AUTOINCREMENT,
                RuleCode          TEXT    NOT NULL UNIQUE,
                RuleName          TEXT    NOT NULL,
                Description       TEXT    NULL,
                TargetEventId     INTEGER NOT NULL,
                ThresholdCount    INTEGER NOT NULL,
                WindowMinutes     INTEGER NOT NULL,
                CooldownMinutes   INTEGER NOT NULL DEFAULT 15,
                Severity          TEXT    NOT NULL,
                IsEnabled         INTEGER NOT NULL DEFAULT 1,
                UpdatedAtUtc      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );

            INSERT OR IGNORE INTO DetectionRules
                (RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled)
            VALUES
                ('BRUTE_FORCE_IP',
                 'Brute-Force Saldırısı (1 Dk / 5+ Deneme)',
                 'Aynı IP adresinden 1 dakika içinde 5 veya daha fazla başarısız oturum açma denemesi (Event ID 4625) tespit edildi.',
                 4625, 5, 1, 10, 'High', 1),
                ('PASSWORD_SPRAY',
                 'Password Spraying Saldırısı',
                 'Aynı IP adresinden kısa sürede birden fazla farklı kullanıcı hesabına hatalı giriş denemesi tespit edildi.',
                 4625, 3, 10, 20, 'High', 1),
                ('BRUTE_FORCE_SUCCESS',
                 'Brute-Force Sonrası Başarılı Giriş',
                 'Çoklu hatalı giriş denemesinin ardından aynı IP adresinden başarılı oturum açma (Event ID 4624) gerçekleşti.',
                 4624, 5, 10, 30, 'Critical', 1),
                ('AFTER_HOURS_ACCESS',
                 'Mesai Dışı Kritik Erişim (02:00 - 06:00)',
                 'Gece 02:00 - 06:00 saatleri arasında yönetici oturumu (4672/4624) veya kritik dosya erişimi (4663) tespit edildi.',
                 4672, 1, 1440, 60, 'High', 1),
                ('PORT_SCAN',
                 'Port Taraması / Anormal Ağ Trafiği',
                 'Aynı kaynak IP adresinden kısa sürede çok sayıda farklı hedef porta bağlantı/tarama isteği tespit edildi.',
                 5157, 8, 2, 15, 'High', 1),
                ('ACCOUNT_LOCKOUT',
                 'Hesap Kilitleme / Denetim Günlüğü Temizleme',
                 'Kullanıcı hesabı kilitlendi (Event ID 4740) veya denetim günlüğü temizlendi (Event ID 1102).',
                 4740, 1, 15, 15, 'Critical', 1);

            CREATE TABLE IF NOT EXISTS SecurityAlerts
            (
                AlertId          INTEGER PRIMARY KEY AUTOINCREMENT,
                RuleCode         TEXT    NOT NULL,
                Title            TEXT    NOT NULL,
                Description      TEXT    NOT NULL,
                Severity         TEXT    NOT NULL,
                Status           TEXT    NOT NULL DEFAULT 'Open',
                SourceIp         TEXT    NULL,
                TargetUser       TEXT    NULL,
                MachineName      TEXT    NULL,
                EventCount       INTEGER NOT NULL,
                FirstSeenUtc     TEXT    NOT NULL,
                LastSeenUtc      TEXT    NOT NULL,
                CreatedAtUtc     TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                UpdatedAtUtc     TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                AnalystNote      TEXT    NULL,
                FOREIGN KEY (RuleCode) REFERENCES DetectionRules(RuleCode)
            );

            CREATE INDEX IF NOT EXISTS IX_SecurityAlerts_Status_Time
                ON SecurityAlerts (Status, CreatedAtUtc DESC);

            CREATE TABLE IF NOT EXISTS CollectorState
            (
                LogChannel         TEXT    PRIMARY KEY,
                LastEventRecordId  INTEGER NOT NULL DEFAULT 0,
                LastSyncUtc        TEXT    NULL,
                LastStatus         TEXT    NULL,
                EventsCollected    INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS BlockedIps
            (
                BlockId          INTEGER PRIMARY KEY AUTOINCREMENT,
                IpAddress        TEXT    NOT NULL,
                Reason           TEXT    NOT NULL,
                Mode             TEXT    NOT NULL DEFAULT 'Simulation',
                FirewallRuleName TEXT    NOT NULL,
                IsActive         INTEGER NOT NULL DEFAULT 1,
                BlockedAtUtc     TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                ExpiresAtUtc     TEXT    NULL,
                UnblockedAtUtc   TEXT    NULL
            );

            CREATE INDEX IF NOT EXISTS IX_BlockedIps_Active ON BlockedIps (IpAddress, IsActive);

            CREATE TABLE IF NOT EXISTS IpWhitelist
            (
                WhitelistId INTEGER PRIMARY KEY AUTOINCREMENT,
                IpOrCidr    TEXT NOT NULL UNIQUE,
                Label       TEXT NOT NULL,
                AddedAtUtc  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );

            INSERT OR IGNORE INTO IpWhitelist (IpOrCidr, Label) VALUES ('127.0.0.1', 'Yerel Makine (Sistem Koruması)');

            CREATE TABLE IF NOT EXISTS SoarSettings
            (
                SettingsId                INTEGER PRIMARY KEY CHECK (SettingsId = 1),
                DiscordWebhookUrl         TEXT    NULL,
                TelegramBotToken          TEXT    NULL,
                TelegramChatId            TEXT    NULL,
                AutoNotifyCriticalAndHigh INTEGER NOT NULL DEFAULT 1,
                AutoBlockFirewallEnabled  INTEGER NOT NULL DEFAULT 0,
                FirewallSimulationMode    INTEGER NOT NULL DEFAULT 1,
                DefaultBanDurationMinutes INTEGER NOT NULL DEFAULT 30,
                AbuseIpDbApiKey           TEXT    NULL,
                VirusTotalApiKey          TEXT    NULL,
                WatchFolderPath           TEXT    NULL,
                UpdatedAtUtc              TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );

            INSERT OR IGNORE INTO SoarSettings (SettingsId) VALUES (1);

            CREATE TABLE IF NOT EXISTS SoarActionLogs
            (
                ActionId      INTEGER PRIMARY KEY AUTOINCREMENT,
                ActionType    TEXT NOT NULL,
                Target        TEXT NOT NULL,
                Result        TEXT NOT NULL,
                Details       TEXT NOT NULL,
                ExecutedAtUtc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );

            CREATE TABLE IF NOT EXISTS ThreatIntelCache
            (
                IpAddress            TEXT    PRIMARY KEY,
                IsPrivateNetwork     INTEGER NOT NULL DEFAULT 0,
                Country              TEXT    NULL,
                CountryCode          TEXT    NULL,
                City                 TEXT    NULL,
                Isp                  TEXT    NULL,
                IsProxyOrVpn         INTEGER NOT NULL DEFAULT 0,
                IsHosting            INTEGER NOT NULL DEFAULT 0,
                AbuseConfidenceScore INTEGER NULL,
                AbuseTotalReports    INTEGER NULL,
                VirusTotalMalicious  INTEGER NULL,
                VirusTotalSuspicious INTEGER NULL,
                RiskVerdict          TEXT    NOT NULL,
                Summary              TEXT    NOT NULL,
                CheckedAtUtc         TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            """, ct);

        // Eski veritabanı varsa ExpiresAtUtc ve DefaultBanDurationMinutes kolonlarını ekle
        if (!await ColumnExistsAsync(conn, "BlockedIps", "ExpiresAtUtc", ct))
        {
            await ExecuteNonQueryAsync(conn, "ALTER TABLE BlockedIps ADD COLUMN ExpiresAtUtc TEXT NULL;", ct);
        }
        if (!await ColumnExistsAsync(conn, "SoarSettings", "DefaultBanDurationMinutes", ct))
        {
            await ExecuteNonQueryAsync(conn, "ALTER TABLE SoarSettings ADD COLUMN DefaultBanDurationMinutes INTEGER NOT NULL DEFAULT 30;", ct);
        }

        await ExecuteNonQueryAsync(conn, """
            DROP VIEW IF EXISTS vw_DashboardSummary;
            CREATE VIEW vw_DashboardSummary AS
            SELECT
                (SELECT COUNT(*) FROM SecurityLogs) AS TotalLogs,
                (SELECT COUNT(*) FROM SecurityLogs
                  WHERE EventTimeUtc >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-24 hours')) AS LogsLast24Hours,
                (SELECT COUNT(*) FROM SecurityLogs
                  WHERE EventId = 4625
                    AND EventTimeUtc >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-24 hours')) AS FailedLoginsLast24Hours,
                (SELECT COUNT(*) FROM SecurityAlerts
                  WHERE Status IN ('Open', 'Investigating')) AS OpenAlerts,
                (SELECT COUNT(*) FROM SecurityAlerts
                  WHERE Status IN ('Open', 'Investigating') AND Severity = 'Critical') AS CriticalOpenAlerts,
                (SELECT COUNT(*) FROM SecurityAlerts
                  WHERE Status IN ('Open', 'Investigating') AND Severity = 'High') AS HighOpenAlerts,
                (SELECT COUNT(DISTINCT SourceIp) FROM SecurityLogs
                  WHERE EventId = 4625
                    AND SourceIp IS NOT NULL
                    AND EventTimeUtc >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-24 hours')) AS SuspiciousUniqueIps24Hours,
                (SELECT MAX(EventTimeUtc) FROM SecurityLogs) AS LastEventTimeUtc,
                (SELECT COUNT(*) FROM BlockedIps WHERE IsActive = 1) AS BlockedIpCount;

            DROP VIEW IF EXISTS vw_HourlyLogTrend;
            CREATE VIEW vw_HourlyLogTrend AS
            SELECT
                substr(EventTimeUtc, 1, 13) || ':00:00.000Z' AS HourBucketUtc,
                COUNT(*) AS TotalEvents,
                SUM(CASE WHEN EventId = 4625 THEN 1 ELSE 0 END) AS FailedLogins,
                SUM(CASE WHEN Severity IN ('High', 'Critical') THEN 1 ELSE 0 END) AS HighOrCriticalEvents
            FROM SecurityLogs
            WHERE EventTimeUtc >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-24 hours')
            GROUP BY substr(EventTimeUtc, 1, 13) || ':00:00.000Z';

            DROP VIEW IF EXISTS vw_TopSuspiciousIps;
            CREATE VIEW vw_TopSuspiciousIps AS
            SELECT
                l.SourceIp,
                SUM(CASE WHEN l.EventId = 4625 THEN 1 ELSE 0 END) AS FailedAttempts,
                COUNT(DISTINCT CASE WHEN l.EventId = 4625 THEN l.TargetUser END) AS DistinctTargetUsers,
                MIN(l.EventTimeUtc) AS FirstAttemptUtc,
                MAX(l.EventTimeUtc) AS LastAttemptUtc,
                SUM(CASE WHEN l.EventId = 4624 THEN 1 ELSE 0 END) AS SuccessfulLogins,
                EXISTS (SELECT 1 FROM BlockedIps b WHERE b.IpAddress = l.SourceIp AND b.IsActive = 1) AS IsBlocked
            FROM SecurityLogs l
            WHERE l.SourceIp IS NOT NULL
              AND l.EventId IN (4625, 4624, 5157, 9001)
              AND l.EventTimeUtc >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-24 hours')
            GROUP BY l.SourceIp
            HAVING SUM(CASE WHEN l.EventId IN (4625, 5157, 9001) THEN 1 ELSE 0 END) > 0;

            DROP VIEW IF EXISTS vw_TopEventTypes;
            CREATE VIEW vw_TopEventTypes AS
            SELECT
                EventId,
                MAX(Severity) AS Severity,
                COUNT(*) AS EventCount
            FROM SecurityLogs
            WHERE EventTimeUtc >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-24 hours')
            GROUP BY EventId;

            DROP VIEW IF EXISTS vw_ChannelDistribution;
            CREATE VIEW vw_ChannelDistribution AS
            SELECT
                LogChannel,
                COUNT(*) AS EventCount,
                SUM(CASE WHEN Severity IN ('High', 'Critical') THEN 1 ELSE 0 END) AS HighOrCriticalCount
            FROM SecurityLogs
            GROUP BY LogChannel;

            DROP VIEW IF EXISTS vw_SeverityDistribution;
            CREATE VIEW vw_SeverityDistribution AS
            SELECT
                Severity,
                COUNT(*) AS EventCount
            FROM SecurityLogs
            GROUP BY Severity;

            DROP VIEW IF EXISTS vw_AlertsDetail;
            CREATE VIEW vw_AlertsDetail AS
            SELECT
                a.AlertId,
                a.RuleCode,
                r.RuleName,
                a.Title,
                a.Description,
                a.Severity,
                a.Status,
                a.SourceIp,
                a.TargetUser,
                a.MachineName,
                a.EventCount,
                a.FirstSeenUtc,
                a.LastSeenUtc,
                a.CreatedAtUtc,
                a.UpdatedAtUtc,
                a.AnalystNote
            FROM SecurityAlerts a
            INNER JOIN DetectionRules r ON r.RuleCode = a.RuleCode;
            """, ct);

        _logger.LogInformation("SQLite veritabanı hazır: {Path}", _dbFilePath);
    }

    private static async Task<bool> ColumnExistsAsync(SqliteConnection conn, string table, string column, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info({table});";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            if (string.Equals(r.GetString(1), column, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static async Task ExecuteNonQueryAsync(SqliteConnection conn, string sql, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
