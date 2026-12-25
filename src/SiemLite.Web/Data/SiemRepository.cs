using System.Data;
using Microsoft.Data.SqlClient;
using SiemLite.Web.Models;

namespace SiemLite.Web.Data;

public sealed class SiemRepository : ISiemRepository
{
    private readonly string _connectionString;
    public string ProviderName => "SQL Server";

    public SiemRepository(IConfiguration configuration)
    {
        _connectionString = configuration.GetConnectionString("SiemDb")
            ?? throw new InvalidOperationException("ConnectionStrings:SiemDb tanımlanmamış.");
    }

    public async Task<int> InsertLogsBatchAsync(IReadOnlyList<SecurityLog> logs, CancellationToken ct = default)
    {
        if (logs.Count == 0) return 0;

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        const string createTempSql = """
            CREATE TABLE #StagingLogs
            (
                EventRecordId    BIGINT        NOT NULL,
                LogChannel       NVARCHAR(50)  NOT NULL,
                EventId          INT           NOT NULL,
                LevelName        NVARCHAR(30)  NOT NULL,
                Severity         NVARCHAR(20)  NOT NULL,
                ProviderName     NVARCHAR(200) NULL,
                MachineName      NVARCHAR(150) NOT NULL,
                TargetUser       NVARCHAR(150) NULL,
                TargetDomain     NVARCHAR(150) NULL,
                SourceIp         NVARCHAR(64)  NULL,
                SourcePort       INT           NULL,
                TargetPort       INT           NULL,
                LogonType        INT           NULL,
                FailureReason    NVARCHAR(250) NULL,
                MessageSummary   NVARCHAR(1000) NULL,
                RawXml           NVARCHAR(MAX) NULL,
                EventTimeUtc     DATETIME2(3)  NOT NULL,
                IsSimulated      BIT           NOT NULL
            );
            """;

        await using (var createCmd = new SqlCommand(createTempSql, conn))
            await createCmd.ExecuteNonQueryAsync(ct);

        using (var bulk = new SqlBulkCopy(conn))
        {
            bulk.DestinationTableName = "#StagingLogs";
            bulk.BatchSize = 500;
            await bulk.WriteToServerAsync(BuildStagingTable(logs), ct);
        }

        const string mergeSql = """
            ;WITH DedupStaging AS (
                SELECT *, ROW_NUMBER() OVER (PARTITION BY MachineName, LogChannel, EventRecordId ORDER BY EventTimeUtc DESC) AS rn
                FROM #StagingLogs
            )
            INSERT INTO dbo.SecurityLogs
                (EventRecordId, LogChannel, EventId, LevelName, Severity, ProviderName, MachineName,
                 TargetUser, TargetDomain, SourceIp, SourcePort, TargetPort, LogonType, FailureReason,
                 MessageSummary, RawXml, EventTimeUtc, IsSimulated)
            SELECT
                s.EventRecordId, s.LogChannel, s.EventId, s.LevelName, s.Severity, s.ProviderName, s.MachineName,
                s.TargetUser, s.TargetDomain, s.SourceIp, s.SourcePort, s.TargetPort, s.LogonType, s.FailureReason,
                s.MessageSummary, s.RawXml, s.EventTimeUtc, s.IsSimulated
            FROM DedupStaging s
            WHERE s.rn = 1
              AND NOT EXISTS (
                  SELECT 1 FROM dbo.SecurityLogs t
                  WHERE t.MachineName = s.MachineName AND t.LogChannel = s.LogChannel AND t.EventRecordId = s.EventRecordId
              );
            """;

        await using var mergeCmd = new SqlCommand(mergeSql, conn);
        return await mergeCmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<DetectionRunResult> RunAllDetectionsAsync(CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        await using var cmd = new SqlCommand("dbo.sp_RunAllDetections", conn)
        {
            CommandType = CommandType.StoredProcedure
        };
        int offsetMin = (int)TimeZoneInfo.Local.GetUtcOffset(DateTime.UtcNow).TotalMinutes;
        cmd.Parameters.AddWithValue("@LocalOffsetMinutes", offsetMin);

        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (await reader.ReadAsync(ct))
        {
            return new DetectionRunResult
            {
                BruteForceAlertsTriggered = reader.GetInt32(0),
                PasswordSprayAlertsTriggered = reader.GetInt32(1),
                CompromiseAlertsTriggered = reader.GetInt32(2),
                CriticalEventAlertsTriggered = reader.GetInt32(3),
                AfterHoursAlertsTriggered = reader.GetInt32(4),
                PortScanAlertsTriggered = reader.GetInt32(5),
                ExecutedAtUtc = reader.GetDateTime(6)
            };
        }
        return new DetectionRunResult();
    }

    public async Task<DashboardSummary> GetDashboardSummaryAsync(CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT * FROM dbo.vw_DashboardSummary;", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct))
        {
            var s = new DashboardSummary
            {
                TotalLogs = r.GetInt64(0),
                LogsLast24Hours = r.GetInt64(1),
                FailedLoginsLast24Hours = r.GetInt64(2),
                OpenAlerts = r.GetInt64(3),
                CriticalOpenAlerts = r.GetInt64(4),
                HighOpenAlerts = r.GetInt64(5),
                SuspiciousUniqueIps24Hours = r.GetInt32(6),
                LastEventTimeUtc = r.IsDBNull(7) ? null : r.GetDateTime(7),
                BlockedIpCount = r.GetInt32(8)
            };
            (s.RiskScore, s.RiskLevel) = RiskScoreCalculator.Compute(s);
            return s;
        }
        return new DashboardSummary();
    }

    public async Task<List<HourlyTrendPoint>> GetHourlyTrendAsync(CancellationToken ct = default)
    {
        var list = new List<HourlyTrendPoint>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT HourBucketUtc, TotalEvents, FailedLogins, HighOrCriticalEvents FROM dbo.vw_HourlyLogTrend ORDER BY HourBucketUtc ASC;", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new HourlyTrendPoint { HourBucketUtc = r.GetDateTime(0), TotalEvents = r.GetInt32(1), FailedLogins = r.GetInt32(2), HighOrCriticalEvents = r.GetInt32(3) });
        return list;
    }

    public async Task<List<SuspiciousIpItem>> GetTopSuspiciousIpsAsync(int top = 10, CancellationToken ct = default)
    {
        var list = new List<SuspiciousIpItem>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT TOP (@Top) SourceIp, FailedAttempts, DistinctTargetUsers, FirstAttemptUtc, LastAttemptUtc, SuccessfulLogins, IsBlocked FROM dbo.vw_TopSuspiciousIps ORDER BY FailedAttempts DESC;", conn);
        cmd.Parameters.AddWithValue("@Top", Math.Clamp(top, 1, 50));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new SuspiciousIpItem
            {
                SourceIp = r.GetString(0),
                FailedAttempts = r.GetInt32(1),
                DistinctTargetUsers = r.GetInt32(2),
                FirstAttemptUtc = r.GetDateTime(3),
                LastAttemptUtc = r.GetDateTime(4),
                SuccessfulLogins = r.GetInt32(5),
                IsBlocked = r.GetBoolean(6)
            });
        }
        return list;
    }

    public async Task<List<TopEventTypeItem>> GetTopEventTypesAsync(int top = 8, CancellationToken ct = default)
    {
        var list = new List<TopEventTypeItem>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT TOP (@Top) EventId, Severity, EventCount FROM dbo.vw_TopEventTypes ORDER BY EventCount DESC;", conn);
        cmd.Parameters.AddWithValue("@Top", Math.Clamp(top, 1, 20));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            int eid = r.GetInt32(0);
            list.Add(new TopEventTypeItem { EventId = eid, EventLabel = RiskScoreCalculator.DescribeEventId(eid), Severity = r.GetString(1), EventCount = r.GetInt32(2) });
        }
        return list;
    }

    public async Task<List<ChannelDistributionItem>> GetChannelDistributionAsync(CancellationToken ct = default)
    {
        var list = new List<ChannelDistributionItem>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT LogChannel, EventCount, HighOrCriticalCount FROM dbo.vw_ChannelDistribution ORDER BY EventCount DESC;", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new ChannelDistributionItem { LogChannel = r.GetString(0), EventCount = r.GetInt32(1), HighOrCriticalCount = r.GetInt32(2) });
        return list;
    }

    public async Task<List<SeverityDistributionItem>> GetSeverityDistributionAsync(CancellationToken ct = default)
    {
        var list = new List<SeverityDistributionItem>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT Severity, EventCount FROM dbo.vw_SeverityDistribution;", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new SeverityDistributionItem { Severity = r.GetString(0), EventCount = r.GetInt32(1) });
        return list;
    }

    public async Task<List<SecurityLog>> SearchLogsAsync(string? channel, string? severity, int? eventId, string? search, int top = 100, CancellationToken ct = default)
    {
        var list = new List<SecurityLog>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("dbo.sp_SearchSecurityLogs", conn) { CommandType = CommandType.StoredProcedure };
        cmd.Parameters.AddWithValue("@Channel", (object?)channel ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@Severity", (object?)severity ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@EventId", (object?)eventId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@Search", (object?)search ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@Top", Math.Clamp(top, 1, 500));

        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new SecurityLog
            {
                LogId = r.GetInt64(0),
                EventRecordId = r.GetInt64(1),
                LogChannel = r.GetString(2),
                EventId = r.GetInt32(3),
                LevelName = r.GetString(4),
                Severity = r.GetString(5),
                ProviderName = r.IsDBNull(6) ? null : r.GetString(6),
                MachineName = r.GetString(7),
                TargetUser = r.IsDBNull(8) ? null : r.GetString(8),
                TargetDomain = r.IsDBNull(9) ? null : r.GetString(9),
                SourceIp = r.IsDBNull(10) ? null : r.GetString(10),
                SourcePort = r.IsDBNull(11) ? null : r.GetInt32(11),
                TargetPort = r.IsDBNull(12) ? null : r.GetInt32(12),
                LogonType = r.IsDBNull(13) ? null : r.GetInt32(13),
                FailureReason = r.IsDBNull(14) ? null : r.GetString(14),
                MessageSummary = r.IsDBNull(15) ? null : r.GetString(15),
                EventTimeUtc = r.GetDateTime(16),
                IngestedAtUtc = r.GetDateTime(17),
                IsSimulated = r.GetBoolean(18)
            });
        }
        return list;
    }

    public async Task<List<SecurityAlert>> GetAlertsAsync(string? status = null, int top = 100, CancellationToken ct = default)
    {
        var list = new List<SecurityAlert>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        const string sql = """
            SELECT TOP (@Top) AlertId, RuleCode, RuleName, Title, Description, Severity, Status,
                   SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc, AnalystNote
            FROM dbo.vw_AlertsDetail
            WHERE (@Status IS NULL OR @Status = N'' OR Status = @Status)
            ORDER BY CASE Status WHEN N'Open' THEN 0 WHEN N'Investigating' THEN 1 ELSE 2 END,
                     CASE Severity WHEN N'Critical' THEN 0 WHEN N'High' THEN 1 ELSE 2 END,
                     LastSeenUtc DESC;
            """;
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Top", Math.Clamp(top, 1, 200));
        cmd.Parameters.AddWithValue("@Status", (object?)status ?? DBNull.Value);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(MapAlert(r));
        return list;
    }

    public async Task<List<SecurityAlert>> GetRecentAlertsSinceAsync(DateTime sinceUtc, CancellationToken ct = default)
    {
        var list = new List<SecurityAlert>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        const string sql = """
            SELECT TOP (25) AlertId, RuleCode, RuleName, Title, Description, Severity, Status,
                   SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc, AnalystNote
            FROM dbo.vw_AlertsDetail
            WHERE UpdatedAtUtc >= @Since AND Status IN (N'Open', N'Investigating')
            ORDER BY AlertId DESC;
            """;
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Since", sinceUtc);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(MapAlert(r));
        return list;
    }

    private static SecurityAlert MapAlert(SqlDataReader r) => new()
    {
        AlertId = r.GetInt64(0),
        RuleCode = r.GetString(1),
        RuleName = r.GetString(2),
        Title = r.GetString(3),
        Description = r.GetString(4),
        Severity = r.GetString(5),
        Status = r.GetString(6),
        SourceIp = r.IsDBNull(7) ? null : r.GetString(7),
        TargetUser = r.IsDBNull(8) ? null : r.GetString(8),
        MachineName = r.IsDBNull(9) ? null : r.GetString(9),
        EventCount = r.GetInt32(10),
        FirstSeenUtc = r.GetDateTime(11),
        LastSeenUtc = r.GetDateTime(12),
        CreatedAtUtc = r.GetDateTime(13),
        UpdatedAtUtc = r.GetDateTime(14),
        AnalystNote = r.IsDBNull(15) ? null : r.GetString(15)
    };

    public async Task<bool> UpdateAlertStatusAsync(long alertId, string status, string? note, CancellationToken ct = default)
    {
        string[] allowed = ["Open", "Investigating", "Resolved", "FalsePositive"];
        if (!allowed.Contains(status, StringComparer.OrdinalIgnoreCase)) throw new ArgumentException("Geçersiz alarm durumu.");
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("UPDATE dbo.SecurityAlerts SET Status = @Status, AnalystNote = COALESCE(@Note, AnalystNote), UpdatedAtUtc = SYSUTCDATETIME() WHERE AlertId = @AlertId;", conn);
        cmd.Parameters.AddWithValue("@AlertId", alertId);
        cmd.Parameters.AddWithValue("@Status", status);
        cmd.Parameters.AddWithValue("@Note", (object?)note ?? DBNull.Value);
        return await cmd.ExecuteNonQueryAsync(ct) > 0;
    }

    public async Task<List<DetectionRule>> GetRulesAsync(CancellationToken ct = default)
    {
        var list = new List<DetectionRule>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT RuleId, RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled, UpdatedAtUtc FROM dbo.DetectionRules ORDER BY RuleId ASC;", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new DetectionRule
            {
                RuleId = r.GetInt32(0), RuleCode = r.GetString(1), RuleName = r.GetString(2),
                Description = r.IsDBNull(3) ? null : r.GetString(3), TargetEventId = r.GetInt32(4),
                ThresholdCount = r.GetInt32(5), WindowMinutes = r.GetInt32(6), CooldownMinutes = r.GetInt32(7),
                Severity = r.GetString(8), IsEnabled = r.GetBoolean(9), UpdatedAtUtc = r.GetDateTime(10)
            });
        }
        return list;
    }

    public async Task<bool> UpdateRuleAsync(int ruleId, UpdateRuleRequest req, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("UPDATE dbo.DetectionRules SET ThresholdCount = @Threshold, WindowMinutes = @Window, CooldownMinutes = @Cooldown, Severity = @Severity, IsEnabled = @IsEnabled, UpdatedAtUtc = SYSUTCDATETIME() WHERE RuleId = @RuleId;", conn);
        cmd.Parameters.AddWithValue("@RuleId", ruleId);
        cmd.Parameters.AddWithValue("@Threshold", Math.Clamp(req.ThresholdCount, 1, 1000));
        cmd.Parameters.AddWithValue("@Window", Math.Clamp(req.WindowMinutes, 1, 1440));
        cmd.Parameters.AddWithValue("@Cooldown", Math.Clamp(req.CooldownMinutes, 1, 1440));
        cmd.Parameters.AddWithValue("@Severity", req.Severity is "Medium" or "High" or "Critical" ? req.Severity : "High");
        cmd.Parameters.AddWithValue("@IsEnabled", req.IsEnabled);
        return await cmd.ExecuteNonQueryAsync(ct) > 0;
    }

    public async Task<CollectorChannelState?> GetCollectorStateAsync(string channel, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT LogChannel, LastEventRecordId, LastSyncUtc, LastStatus, EventsCollected FROM dbo.CollectorState WHERE LogChannel = @Channel;", conn);
        cmd.Parameters.AddWithValue("@Channel", channel);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct))
            return new CollectorChannelState { LogChannel = r.GetString(0), LastEventRecordId = r.GetInt64(1), LastSyncUtc = r.IsDBNull(2) ? null : r.GetDateTime(2), LastStatus = r.IsDBNull(3) ? null : r.GetString(3), EventsCollected = r.GetInt64(4) };
        return null;
    }

    public async Task<List<CollectorChannelState>> GetAllCollectorStatesAsync(CancellationToken ct = default)
    {
        var list = new List<CollectorChannelState>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT LogChannel, LastEventRecordId, LastSyncUtc, LastStatus, EventsCollected FROM dbo.CollectorState ORDER BY LogChannel;", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new CollectorChannelState { LogChannel = r.GetString(0), LastEventRecordId = r.GetInt64(1), LastSyncUtc = r.IsDBNull(2) ? null : r.GetDateTime(2), LastStatus = r.IsDBNull(3) ? null : r.GetString(3), EventsCollected = r.GetInt64(4) });
        return list;
    }

    public async Task UpsertCollectorStateAsync(string channel, long lastRecordId, string status, int newlyCollected, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        const string sql = """
            MERGE dbo.CollectorState AS target
            USING (SELECT @Channel AS LogChannel) AS src ON target.LogChannel = src.LogChannel
            WHEN MATCHED THEN UPDATE SET
                LastEventRecordId = CASE WHEN @LastRecordId > target.LastEventRecordId THEN @LastRecordId ELSE target.LastEventRecordId END,
                LastSyncUtc = SYSUTCDATETIME(), LastStatus = @Status, EventsCollected = target.EventsCollected + @NewlyCollected
            WHEN NOT MATCHED THEN INSERT (LogChannel, LastEventRecordId, LastSyncUtc, LastStatus, EventsCollected)
                VALUES (@Channel, @LastRecordId, SYSUTCDATETIME(), @Status, @NewlyCollected);
            """;
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Channel", channel);
        cmd.Parameters.AddWithValue("@LastRecordId", lastRecordId);
        cmd.Parameters.AddWithValue("@Status", status);
        cmd.Parameters.AddWithValue("@NewlyCollected", newlyCollected);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<BlockedIpRecord>> GetBlockedIpsAsync(bool activeOnly = false, CancellationToken ct = default)
    {
        var list = new List<BlockedIpRecord>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        string sql = activeOnly
            ? "SELECT BlockId, IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc, UnblockedAtUtc FROM dbo.BlockedIps WHERE IsActive = 1 ORDER BY BlockedAtUtc DESC;"
            : "SELECT TOP (100) BlockId, IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc, UnblockedAtUtc FROM dbo.BlockedIps ORDER BY IsActive DESC, BlockedAtUtc DESC;";
        await using var cmd = new SqlCommand(sql, conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new BlockedIpRecord
            {
                BlockId = r.GetInt64(0), IpAddress = r.GetString(1), Reason = r.GetString(2), Mode = r.GetString(3),
                FirewallRuleName = r.GetString(4), IsActive = r.GetBoolean(5), BlockedAtUtc = r.GetDateTime(6),
                ExpiresAtUtc = r.IsDBNull(7) ? null : r.GetDateTime(7),
                UnblockedAtUtc = r.IsDBNull(8) ? null : r.GetDateTime(8)
            });
        }
        return list;
    }

    public async Task<List<BlockedIpRecord>> GetExpiredBlockedIpsAsync(CancellationToken ct = default)
    {
        var list = new List<BlockedIpRecord>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT BlockId, IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc, UnblockedAtUtc FROM dbo.BlockedIps WHERE IsActive = 1 AND ExpiresAtUtc IS NOT NULL AND ExpiresAtUtc <= SYSUTCDATETIME();", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new BlockedIpRecord
            {
                BlockId = r.GetInt64(0), IpAddress = r.GetString(1), Reason = r.GetString(2), Mode = r.GetString(3),
                FirewallRuleName = r.GetString(4), IsActive = true, BlockedAtUtc = r.GetDateTime(6),
                ExpiresAtUtc = r.IsDBNull(7) ? null : r.GetDateTime(7)
            });
        }
        return list;
    }

    public async Task<bool> IsIpBlockedAsync(string ipAddress, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT COUNT(*) FROM dbo.BlockedIps WHERE IpAddress = @Ip AND IsActive = 1;", conn);
        cmd.Parameters.AddWithValue("@Ip", ipAddress);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct)) > 0;
    }

    public async Task<BlockedIpRecord> AddBlockedIpAsync(string ipAddress, string reason, string mode, string ruleName, DateTime? expiresAtUtc, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        const string sql = """
            INSERT INTO dbo.BlockedIps (IpAddress, Reason, Mode, FirewallRuleName, IsActive, ExpiresAtUtc)
            OUTPUT INSERTED.BlockId, INSERTED.BlockedAtUtc
            VALUES (@Ip, @Reason, @Mode, @Rule, 1, @Exp);
            """;
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Ip", ipAddress);
        cmd.Parameters.AddWithValue("@Reason", reason);
        cmd.Parameters.AddWithValue("@Mode", mode);
        cmd.Parameters.AddWithValue("@Rule", ruleName);
        cmd.Parameters.AddWithValue("@Exp", (object?)expiresAtUtc ?? DBNull.Value);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return new BlockedIpRecord
        {
            BlockId = r.GetInt64(0), IpAddress = ipAddress, Reason = reason, Mode = mode,
            FirewallRuleName = ruleName, IsActive = true, BlockedAtUtc = r.GetDateTime(1), ExpiresAtUtc = expiresAtUtc
        };
    }

    public async Task<bool> MarkIpUnblockedAsync(string ipAddress, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("UPDATE dbo.BlockedIps SET IsActive = 0, UnblockedAtUtc = SYSUTCDATETIME() WHERE IpAddress = @Ip AND IsActive = 1;", conn);
        cmd.Parameters.AddWithValue("@Ip", ipAddress);
        return await cmd.ExecuteNonQueryAsync(ct) > 0;
    }

    public async Task<List<WhitelistIpRecord>> GetWhitelistAsync(CancellationToken ct = default)
    {
        var list = new List<WhitelistIpRecord>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT WhitelistId, IpOrCidr, Label, AddedAtUtc FROM dbo.IpWhitelist ORDER BY WhitelistId ASC;", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new WhitelistIpRecord { WhitelistId = r.GetInt64(0), IpOrCidr = r.GetString(1), Label = r.GetString(2), AddedAtUtc = r.GetDateTime(3) });
        return list;
    }

    public async Task<WhitelistIpRecord> AddWhitelistAsync(string ipOrCidr, string label, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        const string sql = """
            MERGE dbo.IpWhitelist AS t
            USING (SELECT @Ip AS IpOrCidr) AS s ON t.IpOrCidr = s.IpOrCidr
            WHEN MATCHED THEN UPDATE SET Label = @Label
            WHEN NOT MATCHED THEN INSERT (IpOrCidr, Label) VALUES (@Ip, @Label);
            SELECT WhitelistId, AddedAtUtc FROM dbo.IpWhitelist WHERE IpOrCidr = @Ip;
            """;
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Ip", ipOrCidr);
        cmd.Parameters.AddWithValue("@Label", label);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        await r.ReadAsync(ct);
        return new WhitelistIpRecord { WhitelistId = r.GetInt64(0), IpOrCidr = ipOrCidr, Label = label, AddedAtUtc = r.GetDateTime(1) };
    }

    public async Task<bool> RemoveWhitelistAsync(long whitelistId, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("DELETE FROM dbo.IpWhitelist WHERE WhitelistId = @Id AND IpOrCidr <> N'127.0.0.1';", conn);
        cmd.Parameters.AddWithValue("@Id", whitelistId);
        return await cmd.ExecuteNonQueryAsync(ct) > 0;
    }

    public async Task<SoarSettings> GetSoarSettingsAsync(CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT DiscordWebhookUrl, TelegramBotToken, TelegramChatId, AutoNotifyCriticalAndHigh, AutoBlockFirewallEnabled, FirewallSimulationMode, DefaultBanDurationMinutes, AbuseIpDbApiKey, VirusTotalApiKey, WatchFolderPath, UpdatedAtUtc FROM dbo.SoarSettings WHERE SettingsId = 1;", conn);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct))
        {
            return new SoarSettings
            {
                DiscordWebhookUrl = r.IsDBNull(0) ? null : r.GetString(0),
                TelegramBotToken = r.IsDBNull(1) ? null : r.GetString(1),
                TelegramChatId = r.IsDBNull(2) ? null : r.GetString(2),
                AutoNotifyCriticalAndHigh = r.GetBoolean(3),
                AutoBlockFirewallEnabled = r.GetBoolean(4),
                FirewallSimulationMode = r.GetBoolean(5),
                DefaultBanDurationMinutes = r.IsDBNull(6) ? 30 : r.GetInt32(6),
                AbuseIpDbApiKey = r.IsDBNull(7) ? null : r.GetString(7),
                VirusTotalApiKey = r.IsDBNull(8) ? null : r.GetString(8),
                WatchFolderPath = r.IsDBNull(9) ? DatabaseConfigHelper.GetDefaultWatchFolderPath() : r.GetString(9),
                UpdatedAtUtc = r.GetDateTime(10)
            };
        }
        return new SoarSettings { WatchFolderPath = DatabaseConfigHelper.GetDefaultWatchFolderPath() };
    }

    public async Task SaveSoarSettingsAsync(SoarSettings s, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        const string sql = """
            UPDATE dbo.SoarSettings
            SET DiscordWebhookUrl = @Discord, TelegramBotToken = @TgToken, TelegramChatId = @TgChat,
                AutoNotifyCriticalAndHigh = @AutoNotify, AutoBlockFirewallEnabled = @AutoBlock, FirewallSimulationMode = @SimMode,
                DefaultBanDurationMinutes = @BanMin, AbuseIpDbApiKey = @AbuseKey, VirusTotalApiKey = @VtKey, WatchFolderPath = @WatchDir, UpdatedAtUtc = SYSUTCDATETIME()
            WHERE SettingsId = 1;
            """;
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Discord", (object?)s.DiscordWebhookUrl ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@TgToken", (object?)s.TelegramBotToken ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@TgChat", (object?)s.TelegramChatId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@AutoNotify", s.AutoNotifyCriticalAndHigh);
        cmd.Parameters.AddWithValue("@AutoBlock", s.AutoBlockFirewallEnabled);
        cmd.Parameters.AddWithValue("@SimMode", s.FirewallSimulationMode);
        cmd.Parameters.AddWithValue("@BanMin", Math.Clamp(s.DefaultBanDurationMinutes, 0, 43200));
        cmd.Parameters.AddWithValue("@AbuseKey", (object?)s.AbuseIpDbApiKey ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@VtKey", (object?)s.VirusTotalApiKey ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@WatchDir", (object?)s.WatchFolderPath ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task AddSoarActionLogAsync(string actionType, string target, string result, string details, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("INSERT INTO dbo.SoarActionLogs (ActionType, Target, Result, Details) VALUES (@Type, @Target, @Result, @Details);", conn);
        cmd.Parameters.AddWithValue("@Type", actionType);
        cmd.Parameters.AddWithValue("@Target", target);
        cmd.Parameters.AddWithValue("@Result", result);
        cmd.Parameters.AddWithValue("@Details", details);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<SoarActionLog>> GetSoarActionLogsAsync(int top = 50, CancellationToken ct = default)
    {
        var list = new List<SoarActionLog>();
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT TOP (@Top) ActionId, ActionType, Target, Result, Details, ExecutedAtUtc FROM dbo.SoarActionLogs ORDER BY ActionId DESC;", conn);
        cmd.Parameters.AddWithValue("@Top", Math.Clamp(top, 1, 200));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new SoarActionLog { ActionId = r.GetInt64(0), ActionType = r.GetString(1), Target = r.GetString(2), Result = r.GetString(3), Details = r.GetString(4), ExecutedAtUtc = r.GetDateTime(5) });
        return list;
    }

    public async Task<ThreatIntelResult?> GetCachedThreatIntelAsync(string ipAddress, TimeSpan maxAge, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var cmd = new SqlCommand("SELECT IpAddress, IsPrivateNetwork, Country, CountryCode, City, Isp, IsProxyOrVpn, IsHosting, AbuseConfidenceScore, AbuseTotalReports, VirusTotalMalicious, VirusTotalSuspicious, RiskVerdict, Summary, CheckedAtUtc FROM dbo.ThreatIntelCache WHERE IpAddress = @Ip;", conn);
        cmd.Parameters.AddWithValue("@Ip", ipAddress);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct))
        {
            var checkedAt = r.GetDateTime(14);
            if (DateTime.UtcNow - checkedAt > maxAge) return null;
            return new ThreatIntelResult
            {
                IpAddress = r.GetString(0), IsPrivateNetwork = r.GetBoolean(1),
                Country = r.IsDBNull(2) ? null : r.GetString(2), CountryCode = r.IsDBNull(3) ? null : r.GetString(3),
                City = r.IsDBNull(4) ? null : r.GetString(4), Isp = r.IsDBNull(5) ? null : r.GetString(5),
                IsProxyOrVpn = r.GetBoolean(6), IsHosting = r.GetBoolean(7),
                AbuseConfidenceScore = r.IsDBNull(8) ? null : r.GetInt32(8), AbuseTotalReports = r.IsDBNull(9) ? null : r.GetInt32(9),
                VirusTotalMalicious = r.IsDBNull(10) ? null : r.GetInt32(10), VirusTotalSuspicious = r.IsDBNull(11) ? null : r.GetInt32(11),
                RiskVerdict = r.GetString(12), Summary = r.GetString(13), CheckedAtUtc = checkedAt, FromCache = true
            };
        }
        return null;
    }

    public async Task SaveThreatIntelCacheAsync(ThreatIntelResult intel, CancellationToken ct = default)
    {
        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);
        const string sql = """
            MERGE dbo.ThreatIntelCache AS t
            USING (SELECT @Ip AS IpAddress) AS s ON t.IpAddress = s.IpAddress
            WHEN MATCHED THEN UPDATE SET
                IsPrivateNetwork = @Priv, Country = @Country, CountryCode = @CC, City = @City, Isp = @Isp,
                IsProxyOrVpn = @Proxy, IsHosting = @Host, AbuseConfidenceScore = @AbuseScore, AbuseTotalReports = @AbuseReports,
                VirusTotalMalicious = @VtMal, VirusTotalSuspicious = @VtSusp, RiskVerdict = @Verdict, Summary = @Summary, CheckedAtUtc = @Now
            WHEN NOT MATCHED THEN INSERT
                (IpAddress, IsPrivateNetwork, Country, CountryCode, City, Isp, IsProxyOrVpn, IsHosting, AbuseConfidenceScore, AbuseTotalReports, VirusTotalMalicious, VirusTotalSuspicious, RiskVerdict, Summary, CheckedAtUtc)
                VALUES (@Ip, @Priv, @Country, @CC, @City, @Isp, @Proxy, @Host, @AbuseScore, @AbuseReports, @VtMal, @VtSusp, @Verdict, @Summary, @Now);
            """;
        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@Ip", intel.IpAddress);
        cmd.Parameters.AddWithValue("@Priv", intel.IsPrivateNetwork);
        cmd.Parameters.AddWithValue("@Country", (object?)intel.Country ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@CC", (object?)intel.CountryCode ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@City", (object?)intel.City ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@Isp", (object?)intel.Isp ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@Proxy", intel.IsProxyOrVpn);
        cmd.Parameters.AddWithValue("@Host", intel.IsHosting);
        cmd.Parameters.AddWithValue("@AbuseScore", (object?)intel.AbuseConfidenceScore ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@AbuseReports", (object?)intel.AbuseTotalReports ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@VtMal", (object?)intel.VirusTotalMalicious ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@VtSusp", (object?)intel.VirusTotalSuspicious ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@Verdict", intel.RiskVerdict);
        cmd.Parameters.AddWithValue("@Summary", intel.Summary);
        cmd.Parameters.AddWithValue("@Now", intel.CheckedAtUtc);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static DataTable BuildStagingTable(IReadOnlyList<SecurityLog> logs)
    {
        var dt = new DataTable();
        dt.Columns.Add("EventRecordId", typeof(long));
        dt.Columns.Add("LogChannel", typeof(string));
        dt.Columns.Add("EventId", typeof(int));
        dt.Columns.Add("LevelName", typeof(string));
        dt.Columns.Add("Severity", typeof(string));
        dt.Columns.Add("ProviderName", typeof(string));
        dt.Columns.Add("MachineName", typeof(string));
        dt.Columns.Add("TargetUser", typeof(string));
        dt.Columns.Add("TargetDomain", typeof(string));
        dt.Columns.Add("SourceIp", typeof(string));
        dt.Columns.Add("SourcePort", typeof(int));
        dt.Columns.Add("TargetPort", typeof(int));
        dt.Columns.Add("LogonType", typeof(int));
        dt.Columns.Add("FailureReason", typeof(string));
        dt.Columns.Add("MessageSummary", typeof(string));
        dt.Columns.Add("RawXml", typeof(string));
        dt.Columns.Add("EventTimeUtc", typeof(DateTime));
        dt.Columns.Add("IsSimulated", typeof(bool));

        foreach (var l in logs)
        {
            dt.Rows.Add(
                l.EventRecordId, l.LogChannel, l.EventId, l.LevelName, l.Severity,
                (object?)l.ProviderName ?? DBNull.Value, l.MachineName,
                (object?)l.TargetUser ?? DBNull.Value, (object?)l.TargetDomain ?? DBNull.Value,
                (object?)l.SourceIp ?? DBNull.Value, (object?)l.SourcePort ?? DBNull.Value,
                (object?)l.TargetPort ?? DBNull.Value, (object?)l.LogonType ?? DBNull.Value,
                (object?)l.FailureReason ?? DBNull.Value, (object?)l.MessageSummary ?? DBNull.Value,
                (object?)l.RawXml ?? DBNull.Value, l.EventTimeUtc, l.IsSimulated);
        }
        return dt;
    }
}
