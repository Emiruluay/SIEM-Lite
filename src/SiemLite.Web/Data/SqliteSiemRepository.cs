using System.Globalization;
using Microsoft.Data.Sqlite;
using SiemLite.Web.Models;

namespace SiemLite.Web.Data;

public sealed class SqliteSiemRepository : ISiemRepository
{
    private readonly string _connectionString;
    private readonly SemaphoreSlim _writeLock = new(1, 1);

    public string ProviderName => "SQLite";

    public SqliteSiemRepository(IConfiguration configuration)
    {
        (_connectionString, _) = DatabaseConfigHelper.ResolveSqliteConnection(configuration);
    }

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
    {
        var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";
        await pragma.ExecuteNonQueryAsync(ct);
        return conn;
    }

    public async Task<int> InsertLogsBatchAsync(IReadOnlyList<SecurityLog> logs, CancellationToken ct = default)
    {
        if (logs.Count == 0) return 0;

        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);

            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR IGNORE INTO SecurityLogs
                    (EventRecordId, LogChannel, EventId, LevelName, Severity, ProviderName, MachineName,
                     TargetUser, TargetDomain, SourceIp, SourcePort, TargetPort, LogonType, FailureReason,
                     MessageSummary, RawXml, EventTimeUtc, IsSimulated)
                VALUES
                    ($EventRecordId, $LogChannel, $EventId, $LevelName, $Severity, $ProviderName, $MachineName,
                     $TargetUser, $TargetDomain, $SourceIp, $SourcePort, $TargetPort, $LogonType, $FailureReason,
                     $MessageSummary, $RawXml, $EventTimeUtc, $IsSimulated);
                """;

            var pRecId = cmd.Parameters.Add("$EventRecordId", SqliteType.Integer);
            var pChannel = cmd.Parameters.Add("$LogChannel", SqliteType.Text);
            var pEventId = cmd.Parameters.Add("$EventId", SqliteType.Integer);
            var pLevel = cmd.Parameters.Add("$LevelName", SqliteType.Text);
            var pSeverity = cmd.Parameters.Add("$Severity", SqliteType.Text);
            var pProvider = cmd.Parameters.Add("$ProviderName", SqliteType.Text);
            var pMachine = cmd.Parameters.Add("$MachineName", SqliteType.Text);
            var pTargetUser = cmd.Parameters.Add("$TargetUser", SqliteType.Text);
            var pTargetDomain = cmd.Parameters.Add("$TargetDomain", SqliteType.Text);
            var pSourceIp = cmd.Parameters.Add("$SourceIp", SqliteType.Text);
            var pSourcePort = cmd.Parameters.Add("$SourcePort", SqliteType.Integer);
            var pTargetPort = cmd.Parameters.Add("$TargetPort", SqliteType.Integer);
            var pLogonType = cmd.Parameters.Add("$LogonType", SqliteType.Integer);
            var pFailureReason = cmd.Parameters.Add("$FailureReason", SqliteType.Text);
            var pSummary = cmd.Parameters.Add("$MessageSummary", SqliteType.Text);
            var pRawXml = cmd.Parameters.Add("$RawXml", SqliteType.Text);
            var pEventTime = cmd.Parameters.Add("$EventTimeUtc", SqliteType.Text);
            var pIsSim = cmd.Parameters.Add("$IsSimulated", SqliteType.Integer);

            int inserted = 0;
            foreach (var l in logs)
            {
                pRecId.Value = l.EventRecordId;
                pChannel.Value = l.LogChannel;
                pEventId.Value = l.EventId;
                pLevel.Value = l.LevelName;
                pSeverity.Value = l.Severity;
                pProvider.Value = (object?)l.ProviderName ?? DBNull.Value;
                pMachine.Value = l.MachineName;
                pTargetUser.Value = (object?)l.TargetUser ?? DBNull.Value;
                pTargetDomain.Value = (object?)l.TargetDomain ?? DBNull.Value;
                pSourceIp.Value = (object?)l.SourceIp ?? DBNull.Value;
                pSourcePort.Value = (object?)l.SourcePort ?? DBNull.Value;
                pTargetPort.Value = (object?)l.TargetPort ?? DBNull.Value;
                pLogonType.Value = (object?)l.LogonType ?? DBNull.Value;
                pFailureReason.Value = (object?)l.FailureReason ?? DBNull.Value;
                pSummary.Value = (object?)l.MessageSummary ?? DBNull.Value;
                pRawXml.Value = (object?)l.RawXml ?? DBNull.Value;
                pEventTime.Value = ToIsoUtc(l.EventTimeUtc);
                pIsSim.Value = l.IsSimulated ? 1 : 0;

                inserted += await cmd.ExecuteNonQueryAsync(ct);
            }

            await tx.CommitAsync(ct);
            return inserted;
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async Task<DetectionRunResult> RunAllDetectionsAsync(CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            var now = DateTime.UtcNow;

            int bruteForce = await DetectBruteForceAsync(conn, now, ct);
            int passwordSpray = await DetectPasswordSprayAsync(conn, now, ct);
            int compromise = await DetectBruteForceThenSuccessAsync(conn, now, ct);
            int criticalEvents = await DetectCriticalEventsAsync(conn, now, ct);
            int afterHours = await DetectAfterHoursAccessAsync(conn, now, ct);
            int portScan = await DetectPortScanAsync(conn, now, ct);

            return new DetectionRunResult
            {
                BruteForceAlertsTriggered = bruteForce,
                PasswordSprayAlertsTriggered = passwordSpray,
                CompromiseAlertsTriggered = compromise,
                CriticalEventAlertsTriggered = criticalEvents,
                AfterHoursAlertsTriggered = afterHours,
                PortScanAlertsTriggered = portScan,
                ExecutedAtUtc = now
            };
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private static async Task<DetectionRule?> GetRuleByCodeAsync(SqliteConnection conn, string ruleCode, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT RuleId, RuleCode, RuleName, Description, TargetEventId,
                   ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled, UpdatedAtUtc
            FROM DetectionRules WHERE RuleCode = $Code;
            """;
        cmd.Parameters.AddWithValue("$Code", ruleCode);

        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct))
        {
            return new DetectionRule
            {
                RuleId = r.GetInt32(0),
                RuleCode = r.GetString(1),
                RuleName = r.GetString(2),
                Description = r.IsDBNull(3) ? null : r.GetString(3),
                TargetEventId = r.GetInt32(4),
                ThresholdCount = r.GetInt32(5),
                WindowMinutes = r.GetInt32(6),
                CooldownMinutes = r.GetInt32(7),
                Severity = r.GetString(8),
                IsEnabled = r.GetInt32(9) == 1,
                UpdatedAtUtc = ParseIsoUtc(r.GetString(10))
            };
        }
        return null;
    }

    private static async Task<int> DetectBruteForceAsync(SqliteConnection conn, DateTime nowUtc, CancellationToken ct)
    {
        var rule = await GetRuleByCodeAsync(conn, "BRUTE_FORCE_IP", ct);
        if (rule is null || !rule.IsEnabled) return 0;

        string windowStart = ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes));
        string cooldownStart = ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes));
        string nowStr = ToIsoUtc(nowUtc);

        var candidates = new List<(string Ip, string User, string Machine, int Count, string FirstUtc, string LastUtc)>();
        await using (var q = conn.CreateCommand())
        {
            q.CommandText = """
                SELECT
                    COALESCE(NULLIF(SourceIp, ''), 'Yerel/Bilinmiyor') AS SourceIp,
                    COALESCE(NULLIF(TargetUser, ''), 'Bilinmiyor')     AS TargetUser,
                    MAX(MachineName)                                   AS MachineName,
                    COUNT(*)                                           AS AttemptCount,
                    MIN(EventTimeUtc)                                  AS FirstSeenUtc,
                    MAX(EventTimeUtc)                                  AS LastSeenUtc
                FROM SecurityLogs
                WHERE EventId = 4625 AND EventTimeUtc >= $WindowStart
                GROUP BY COALESCE(NULLIF(SourceIp, ''), 'Yerel/Bilinmiyor'), COALESCE(NULLIF(TargetUser, ''), 'Bilinmiyor')
                HAVING COUNT(*) >= $Threshold;
                """;
            q.Parameters.AddWithValue("$WindowStart", windowStart);
            q.Parameters.AddWithValue("$Threshold", rule.ThresholdCount);

            await using var r = await q.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
                candidates.Add((r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt32(3), r.GetString(4), r.GetString(5)));
        }

        int triggered = 0;
        foreach (var c in candidates)
        {
            string desc = $"Kaynak IP ({c.Ip}) son {rule.WindowMinutes} dakikada \"{c.User}\" hesabı için {c.Count} adet hatalı giriş denemesi (Event 4625) gerçekleştirdi.";
            string severity = c.Count >= rule.ThresholdCount * 2 ? "Critical" : rule.Severity;

            long? existingId = null;
            int existingCount = 0;
            string existingLast = string.Empty;

            await using (var find = conn.CreateCommand())
            {
                find.CommandText = """
                    SELECT AlertId, EventCount, LastSeenUtc FROM SecurityAlerts
                    WHERE RuleCode = 'BRUTE_FORCE_IP'
                      AND COALESCE(SourceIp, '') = $Ip AND COALESCE(TargetUser, '') = $User
                      AND Status IN ('Open', 'Investigating') AND LastSeenUtc >= $CooldownStart
                    ORDER BY AlertId DESC LIMIT 1;
                    """;
                find.Parameters.AddWithValue("$Ip", c.Ip);
                find.Parameters.AddWithValue("$User", c.User);
                find.Parameters.AddWithValue("$CooldownStart", cooldownStart);

                await using var r = await find.ExecuteReaderAsync(ct);
                if (await r.ReadAsync(ct))
                {
                    existingId = r.GetInt64(0);
                    existingCount = r.GetInt32(1);
                    existingLast = r.GetString(2);
                }
            }

            if (existingId.HasValue)
            {
                if (c.Count > existingCount || string.CompareOrdinal(c.LastUtc, existingLast) > 0)
                {
                    await using var upd = conn.CreateCommand();
                    upd.CommandText = """
                        UPDATE SecurityAlerts
                        SET EventCount = $Count, LastSeenUtc = $LastUtc, Severity = $Severity, Description = $Desc, UpdatedAtUtc = $Now
                        WHERE AlertId = $Id;
                        """;
                    upd.Parameters.AddWithValue("$Count", Math.Max(c.Count, existingCount));
                    upd.Parameters.AddWithValue("$LastUtc", string.CompareOrdinal(c.LastUtc, existingLast) > 0 ? c.LastUtc : existingLast);
                    upd.Parameters.AddWithValue("$Severity", severity);
                    upd.Parameters.AddWithValue("$Desc", desc);
                    upd.Parameters.AddWithValue("$Now", nowStr);
                    upd.Parameters.AddWithValue("$Id", existingId.Value);
                    triggered += await upd.ExecuteNonQueryAsync(ct);
                }
            }
            else
            {
                await using var ins = conn.CreateCommand();
                ins.CommandText = """
                    INSERT INTO SecurityAlerts
                        (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
                    VALUES
                        ('BRUTE_FORCE_IP', $Title, $Desc, $Severity, 'Open', $Ip, $User, $Machine, $Count, $FirstUtc, $LastUtc, $Now, $Now);
                    """;
                ins.Parameters.AddWithValue("$Title", $"Brute-Force Tespit Edildi: {c.Ip} -> {c.User}");
                ins.Parameters.AddWithValue("$Desc", desc);
                ins.Parameters.AddWithValue("$Severity", severity);
                ins.Parameters.AddWithValue("$Ip", c.Ip);
                ins.Parameters.AddWithValue("$User", c.User);
                ins.Parameters.AddWithValue("$Machine", c.Machine);
                ins.Parameters.AddWithValue("$Count", c.Count);
                ins.Parameters.AddWithValue("$FirstUtc", c.FirstUtc);
                ins.Parameters.AddWithValue("$LastUtc", c.LastUtc);
                ins.Parameters.AddWithValue("$Now", nowStr);
                triggered += await ins.ExecuteNonQueryAsync(ct);
            }
        }
        return triggered;
    }

    private static async Task<int> DetectPasswordSprayAsync(SqliteConnection conn, DateTime nowUtc, CancellationToken ct)
    {
        var rule = await GetRuleByCodeAsync(conn, "PASSWORD_SPRAY", ct);
        if (rule is null || !rule.IsEnabled) return 0;

        string windowStart = ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes));
        string cooldownStart = ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes));
        string nowStr = ToIsoUtc(nowUtc);

        var candidates = new List<(string Ip, int DistinctUsers, int Attempts, string Machine, string FirstUtc, string LastUtc)>();
        await using (var q = conn.CreateCommand())
        {
            q.CommandText = """
                SELECT SourceIp, COUNT(DISTINCT TargetUser), COUNT(*), MAX(MachineName), MIN(EventTimeUtc), MAX(EventTimeUtc)
                FROM SecurityLogs
                WHERE EventId = 4625 AND SourceIp IS NOT NULL AND TargetUser IS NOT NULL AND EventTimeUtc >= $WindowStart
                GROUP BY SourceIp HAVING COUNT(DISTINCT TargetUser) >= $Threshold;
                """;
            q.Parameters.AddWithValue("$WindowStart", windowStart);
            q.Parameters.AddWithValue("$Threshold", rule.ThresholdCount);

            await using var r = await q.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
                candidates.Add((r.GetString(0), r.GetInt32(1), r.GetInt32(2), r.GetString(3), r.GetString(4), r.GetString(5)));
        }

        int triggered = 0;
        foreach (var c in candidates)
        {
            string desc = $"Kaynak IP ({c.Ip}) son {rule.WindowMinutes} dakikada {c.DistinctUsers} farklı kullanıcı hesabına toplam {c.Attempts} hatalı giriş denemesi yaptı.";
            await using var ins = conn.CreateCommand();
            ins.CommandText = """
                INSERT INTO SecurityAlerts
                    (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
                SELECT 'PASSWORD_SPRAY', $Title, $Desc, $Severity, 'Open', $Ip, $Target, $Machine, $Count, $FirstUtc, $LastUtc, $Now, $Now
                WHERE NOT EXISTS (
                    SELECT 1 FROM SecurityAlerts
                    WHERE RuleCode = 'PASSWORD_SPRAY' AND SourceIp = $Ip
                      AND Status IN ('Open', 'Investigating') AND LastSeenUtc >= $CooldownStart
                );
                """;
            ins.Parameters.AddWithValue("$Title", $"Password Spraying Şüphesi: {c.Ip} ({c.DistinctUsers} hesap)");
            ins.Parameters.AddWithValue("$Desc", desc);
            ins.Parameters.AddWithValue("$Severity", rule.Severity);
            ins.Parameters.AddWithValue("$Ip", c.Ip);
            ins.Parameters.AddWithValue("$Target", $"{c.DistinctUsers} farklı hesap");
            ins.Parameters.AddWithValue("$Machine", c.Machine);
            ins.Parameters.AddWithValue("$Count", c.Attempts);
            ins.Parameters.AddWithValue("$FirstUtc", c.FirstUtc);
            ins.Parameters.AddWithValue("$LastUtc", c.LastUtc);
            ins.Parameters.AddWithValue("$Now", nowStr);
            ins.Parameters.AddWithValue("$CooldownStart", cooldownStart);
            triggered += await ins.ExecuteNonQueryAsync(ct);
        }
        return triggered;
    }

    private static async Task<int> DetectBruteForceThenSuccessAsync(SqliteConnection conn, DateTime nowUtc, CancellationToken ct)
    {
        var rule = await GetRuleByCodeAsync(conn, "BRUTE_FORCE_SUCCESS", ct);
        if (rule is null || !rule.IsEnabled) return 0;

        string windowStart = ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes));
        string cooldownStart = ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes));
        string nowStr = ToIsoUtc(nowUtc);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            WITH FailedByIp AS (
                SELECT SourceIp, COUNT(*) AS FailCount, MIN(EventTimeUtc) AS FirstFailUtc
                FROM SecurityLogs
                WHERE EventId = 4625 AND SourceIp IS NOT NULL AND EventTimeUtc >= $WindowStart
                GROUP BY SourceIp HAVING COUNT(*) >= $Threshold
            ),
            SuccessAfterFail AS (
                SELECT s.SourceIp, COALESCE(s.TargetUser, 'Bilinmiyor') AS TargetUser, MAX(s.MachineName) AS MachineName,
                       f.FailCount, f.FirstFailUtc, MAX(s.EventTimeUtc) AS SuccessUtc
                FROM SecurityLogs s
                INNER JOIN FailedByIp f ON f.SourceIp = s.SourceIp
                WHERE s.EventId = 4624 AND s.EventTimeUtc >= f.FirstFailUtc AND s.EventTimeUtc >= $WindowStart
                GROUP BY s.SourceIp, COALESCE(s.TargetUser, 'Bilinmiyor'), f.FailCount, f.FirstFailUtc
            )
            INSERT INTO SecurityAlerts
                (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
            SELECT
                'BRUTE_FORCE_SUCCESS',
                'KRİTİK: Brute-Force Sonrası Başarılı Giriş (' || c.SourceIp || ')',
                'Kaynak IP (' || c.SourceIp || ') ' || c.FailCount || ' adet başarısız giriş denemesinin ardından "' || c.TargetUser || '" hesabına BAŞARILI oturum açtı (Event 4624)!',
                'Critical', 'Open', c.SourceIp, c.TargetUser, c.MachineName, c.FailCount + 1, c.FirstFailUtc, c.SuccessUtc, $Now, $Now
            FROM SuccessAfterFail c
            WHERE NOT EXISTS (
                SELECT 1 FROM SecurityAlerts a
                WHERE a.RuleCode = 'BRUTE_FORCE_SUCCESS' AND a.SourceIp = c.SourceIp
                  AND COALESCE(a.TargetUser, '') = c.TargetUser AND a.Status IN ('Open', 'Investigating')
                  AND a.LastSeenUtc >= $CooldownStart
            );
            """;
        cmd.Parameters.AddWithValue("$WindowStart", windowStart);
        cmd.Parameters.AddWithValue("$Threshold", rule.ThresholdCount);
        cmd.Parameters.AddWithValue("$CooldownStart", cooldownStart);
        cmd.Parameters.AddWithValue("$Now", nowStr);
        return await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task<int> DetectAfterHoursAccessAsync(SqliteConnection conn, DateTime nowUtc, CancellationToken ct)
    {
        var rule = await GetRuleByCodeAsync(conn, "AFTER_HOURS_ACCESS", ct);
        if (rule is null || !rule.IsEnabled) return 0;

        string windowStart = ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes));
        string cooldownStart = ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes));
        string nowStr = ToIsoUtc(nowUtc);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            WITH NightEvents AS (
                SELECT
                    COALESCE(NULLIF(SourceIp, ''), 'Yerel') AS SourceIp,
                    COALESCE(NULLIF(TargetUser, ''), 'Admin/Sistem') AS TargetUser,
                    MAX(MachineName) AS MachineName,
                    COUNT(*) AS EventCount,
                    MIN(EventTimeUtc) AS FirstSeenUtc,
                    MAX(EventTimeUtc) AS LastSeenUtc
                FROM SecurityLogs
                WHERE EventId IN (4672, 4663, 4624)
                  AND EventTimeUtc >= $WindowStart
                  AND CAST(strftime('%H', EventTimeUtc, 'localtime') AS INTEGER) BETWEEN 2 AND 5
                  AND (EventId IN (4672, 4663) OR TargetUser LIKE '%Admin%' OR TargetUser LIKE '%sa%')
                GROUP BY COALESCE(NULLIF(SourceIp, ''), 'Yerel'), COALESCE(NULLIF(TargetUser, ''), 'Admin/Sistem')
                HAVING COUNT(*) >= $Threshold
            )
            INSERT INTO SecurityAlerts
                (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
            SELECT
                'AFTER_HOURS_ACCESS',
                'Mesai Dışı Kritik Erişim (02:00-06:00): ' || c.TargetUser,
                'Gece 02:00 - 06:00 saatleri arasında "' || c.TargetUser || '" hesabı (' || c.SourceIp || ') üzerinden ' || c.EventCount || ' adet kritik erişim/admin oturumu tespit edildi.',
                $Severity, 'Open', c.SourceIp, c.TargetUser, c.MachineName, c.EventCount, c.FirstSeenUtc, c.LastSeenUtc, $Now, $Now
            FROM NightEvents c
            WHERE NOT EXISTS (
                SELECT 1 FROM SecurityAlerts a
                WHERE a.RuleCode = 'AFTER_HOURS_ACCESS'
                  AND COALESCE(a.TargetUser, '') = c.TargetUser
                  AND COALESCE(a.SourceIp, '') = c.SourceIp
                  AND a.Status IN ('Open', 'Investigating')
                  AND a.LastSeenUtc >= $CooldownStart
            );
            """;
        cmd.Parameters.AddWithValue("$WindowStart", windowStart);
        cmd.Parameters.AddWithValue("$Threshold", rule.ThresholdCount);
        cmd.Parameters.AddWithValue("$Severity", rule.Severity);
        cmd.Parameters.AddWithValue("$CooldownStart", cooldownStart);
        cmd.Parameters.AddWithValue("$Now", nowStr);
        return await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task<int> DetectPortScanAsync(SqliteConnection conn, DateTime nowUtc, CancellationToken ct)
    {
        var rule = await GetRuleByCodeAsync(conn, "PORT_SCAN", ct);
        if (rule is null || !rule.IsEnabled) return 0;

        string windowStart = ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes));
        string cooldownStart = ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes));
        string nowStr = ToIsoUtc(nowUtc);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            WITH PortScans AS (
                SELECT
                    SourceIp,
                    COUNT(DISTINCT TargetPort) AS DistinctPorts,
                    COUNT(*) AS PacketCount,
                    MAX(MachineName) AS MachineName,
                    MIN(EventTimeUtc) AS FirstSeenUtc,
                    MAX(EventTimeUtc) AS LastSeenUtc
                FROM SecurityLogs
                WHERE SourceIp IS NOT NULL
                  AND TargetPort IS NOT NULL
                  AND EventTimeUtc >= $WindowStart
                GROUP BY SourceIp
                HAVING COUNT(DISTINCT TargetPort) >= $Threshold
            )
            INSERT INTO SecurityAlerts
                (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
            SELECT
                'PORT_SCAN',
                'Port Taraması Tespit Edildi: ' || c.SourceIp || ' (' || c.DistinctPorts || ' farklı port)',
                'Kaynak IP (' || c.SourceIp || ') son ' || $WindowMin || ' dakikada ' || c.DistinctPorts || ' farklı hedef porta toplam ' || c.PacketCount || ' tarama/bağlantı isteği gönderdi.',
                CASE WHEN c.DistinctPorts >= ($Threshold * 2) THEN 'Critical' ELSE $Severity END,
                'Open', c.SourceIp, c.DistinctPorts || ' port', c.MachineName, c.PacketCount, c.FirstSeenUtc, c.LastSeenUtc, $Now, $Now
            FROM PortScans c
            WHERE NOT EXISTS (
                SELECT 1 FROM SecurityAlerts a
                WHERE a.RuleCode = 'PORT_SCAN'
                  AND a.SourceIp = c.SourceIp
                  AND a.Status IN ('Open', 'Investigating')
                  AND a.LastSeenUtc >= $CooldownStart
            );
            """;
        cmd.Parameters.AddWithValue("$WindowStart", windowStart);
        cmd.Parameters.AddWithValue("$Threshold", rule.ThresholdCount);
        cmd.Parameters.AddWithValue("$WindowMin", rule.WindowMinutes);
        cmd.Parameters.AddWithValue("$Severity", rule.Severity);
        cmd.Parameters.AddWithValue("$CooldownStart", cooldownStart);
        cmd.Parameters.AddWithValue("$Now", nowStr);
        return await cmd.ExecuteNonQueryAsync(ct);
    }

    private static async Task<int> DetectCriticalEventsAsync(SqliteConnection conn, DateTime nowUtc, CancellationToken ct)
    {
        var rule = await GetRuleByCodeAsync(conn, "ACCOUNT_LOCKOUT", ct);
        if (rule is null || !rule.IsEnabled) return 0;

        string windowStart = ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes));
        string cooldownStart = ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes));
        string nowStr = ToIsoUtc(nowUtc);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO SecurityAlerts
                (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
            SELECT
                'ACCOUNT_LOCKOUT',
                CASE WHEN l.EventId = 1102 THEN 'KRİTİK: Güvenlik Günlüğü (Audit Log) Temizlendi!'
                     ELSE 'Hesap Kilitlendi (Event 4740): ' || COALESCE(l.TargetUser, 'Bilinmiyor') END,
                COALESCE(l.MessageSummary, 'Kritik güvenlik olayı tespit edildi: Event ID ' || l.EventId),
                'Critical', 'Open', l.SourceIp, l.TargetUser, l.MachineName, COUNT(*), MIN(l.EventTimeUtc), MAX(l.EventTimeUtc), $Now, $Now
            FROM SecurityLogs l
            WHERE l.EventId IN (4740, 1102) AND l.EventTimeUtc >= $WindowStart
            GROUP BY l.EventId, l.SourceIp, l.TargetUser, l.MachineName, l.MessageSummary
            HAVING NOT EXISTS (
                SELECT 1 FROM SecurityAlerts a
                WHERE a.RuleCode = 'ACCOUNT_LOCKOUT'
                  AND COALESCE(a.TargetUser, '') = COALESCE(l.TargetUser, '')
                  AND a.Status IN ('Open', 'Investigating')
                  AND a.LastSeenUtc >= $CooldownStart
            );
            """;
        cmd.Parameters.AddWithValue("$WindowStart", windowStart);
        cmd.Parameters.AddWithValue("$CooldownStart", cooldownStart);
        cmd.Parameters.AddWithValue("$Now", nowStr);
        return await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<DashboardSummary> GetDashboardSummaryAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM vw_DashboardSummary;";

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
                SuspiciousUniqueIps24Hours = r.GetInt64(6),
                LastEventTimeUtc = r.IsDBNull(7) ? null : ParseIsoUtc(r.GetString(7)),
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
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT HourBucketUtc, TotalEvents, FailedLogins, HighOrCriticalEvents FROM vw_HourlyLogTrend ORDER BY HourBucketUtc ASC;";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new HourlyTrendPoint
            {
                HourBucketUtc = ParseIsoUtc(r.GetString(0)),
                TotalEvents = r.GetInt32(1),
                FailedLogins = r.GetInt32(2),
                HighOrCriticalEvents = r.GetInt32(3)
            });
        }
        return list;
    }

    public async Task<List<SuspiciousIpItem>> GetTopSuspiciousIpsAsync(int top = 10, CancellationToken ct = default)
    {
        var list = new List<SuspiciousIpItem>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT SourceIp, FailedAttempts, DistinctTargetUsers, FirstAttemptUtc, LastAttemptUtc, SuccessfulLogins, IsBlocked
            FROM vw_TopSuspiciousIps ORDER BY FailedAttempts DESC LIMIT $Top;
            """;
        cmd.Parameters.AddWithValue("$Top", Math.Clamp(top, 1, 50));

        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new SuspiciousIpItem
            {
                SourceIp = r.GetString(0),
                FailedAttempts = r.GetInt32(1),
                DistinctTargetUsers = r.GetInt32(2),
                FirstAttemptUtc = ParseIsoUtc(r.GetString(3)),
                LastAttemptUtc = ParseIsoUtc(r.GetString(4)),
                SuccessfulLogins = r.GetInt32(5),
                IsBlocked = r.GetInt32(6) == 1
            });
        }
        return list;
    }

    public async Task<List<TopEventTypeItem>> GetTopEventTypesAsync(int top = 8, CancellationToken ct = default)
    {
        var list = new List<TopEventTypeItem>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT EventId, Severity, EventCount FROM vw_TopEventTypes ORDER BY EventCount DESC LIMIT $Top;";
        cmd.Parameters.AddWithValue("$Top", Math.Clamp(top, 1, 20));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            int eid = r.GetInt32(0);
            list.Add(new TopEventTypeItem
            {
                EventId = eid,
                EventLabel = RiskScoreCalculator.DescribeEventId(eid),
                Severity = r.GetString(1),
                EventCount = r.GetInt32(2)
            });
        }
        return list;
    }

    public async Task<List<ChannelDistributionItem>> GetChannelDistributionAsync(CancellationToken ct = default)
    {
        var list = new List<ChannelDistributionItem>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT LogChannel, EventCount, HighOrCriticalCount FROM vw_ChannelDistribution ORDER BY EventCount DESC;";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new ChannelDistributionItem
            {
                LogChannel = r.GetString(0),
                EventCount = r.GetInt32(1),
                HighOrCriticalCount = r.GetInt32(2)
            });
        }
        return list;
    }

    public async Task<List<SeverityDistributionItem>> GetSeverityDistributionAsync(CancellationToken ct = default)
    {
        var list = new List<SeverityDistributionItem>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Severity, EventCount FROM vw_SeverityDistribution;";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            list.Add(new SeverityDistributionItem { Severity = r.GetString(0), EventCount = r.GetInt32(1) });
        return list;
    }

    public async Task<List<SecurityLog>> SearchLogsAsync(string? channel, string? severity, int? eventId, string? search, int top = 100, CancellationToken ct = default)
    {
        var list = new List<SecurityLog>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT LogId, EventRecordId, LogChannel, EventId, LevelName, Severity,
                   ProviderName, MachineName, TargetUser, TargetDomain, SourceIp,
                   SourcePort, TargetPort, LogonType, FailureReason, MessageSummary,
                   EventTimeUtc, IngestedAtUtc, IsSimulated
            FROM SecurityLogs
            WHERE ($Channel IS NULL OR $Channel = '' OR LogChannel = $Channel)
              AND ($Severity IS NULL OR $Severity = '' OR Severity = $Severity)
              AND ($EventId IS NULL OR EventId = $EventId)
              AND ($Search IS NULL OR $Search = ''
                   OR SourceIp LIKE '%' || $Search || '%'
                   OR TargetUser LIKE '%' || $Search || '%'
                   OR MessageSummary LIKE '%' || $Search || '%'
                   OR ProviderName LIKE '%' || $Search || '%')
            ORDER BY EventTimeUtc DESC, LogId DESC LIMIT $Top;
            """;
        cmd.Parameters.AddWithValue("$Channel", (object?)channel ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$Severity", (object?)severity ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$EventId", (object?)eventId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$Search", (object?)search ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$Top", Math.Clamp(top, 1, 500));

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
                EventTimeUtc = ParseIsoUtc(r.GetString(16)),
                IngestedAtUtc = ParseIsoUtc(r.GetString(17)),
                IsSimulated = r.GetInt32(18) == 1
            });
        }
        return list;
    }

    public async Task<List<SecurityAlert>> GetAlertsAsync(string? status = null, int top = 100, CancellationToken ct = default)
    {
        var list = new List<SecurityAlert>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT AlertId, RuleCode, RuleName, Title, Description, Severity, Status,
                   SourceIp, TargetUser, MachineName, EventCount,
                   FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc, AnalystNote
            FROM vw_AlertsDetail
            WHERE ($Status IS NULL OR $Status = '' OR Status = $Status)
            ORDER BY CASE Status WHEN 'Open' THEN 0 WHEN 'Investigating' THEN 1 ELSE 2 END,
                     CASE Severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 ELSE 2 END,
                     LastSeenUtc DESC
            LIMIT $Top;
            """;
        cmd.Parameters.AddWithValue("$Status", (object?)status ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$Top", Math.Clamp(top, 1, 200));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(MapAlert(r));
        return list;
    }

    public async Task<List<SecurityAlert>> GetRecentAlertsSinceAsync(DateTime sinceUtc, CancellationToken ct = default)
    {
        var list = new List<SecurityAlert>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT AlertId, RuleCode, RuleName, Title, Description, Severity, Status,
                   SourceIp, TargetUser, MachineName, EventCount,
                   FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc, AnalystNote
            FROM vw_AlertsDetail
            WHERE UpdatedAtUtc >= $Since AND Status IN ('Open', 'Investigating')
            ORDER BY AlertId DESC LIMIT 25;
            """;
        cmd.Parameters.AddWithValue("$Since", ToIsoUtc(sinceUtc));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct)) list.Add(MapAlert(r));
        return list;
    }

    private static SecurityAlert MapAlert(SqliteDataReader r) => new()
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
        FirstSeenUtc = ParseIsoUtc(r.GetString(11)),
        LastSeenUtc = ParseIsoUtc(r.GetString(12)),
        CreatedAtUtc = ParseIsoUtc(r.GetString(13)),
        UpdatedAtUtc = ParseIsoUtc(r.GetString(14)),
        AnalystNote = r.IsDBNull(15) ? null : r.GetString(15)
    };

    public async Task<bool> UpdateAlertStatusAsync(long alertId, string status, string? note, CancellationToken ct = default)
    {
        string[] allowed = ["Open", "Investigating", "Resolved", "FalsePositive"];
        if (!allowed.Contains(status, StringComparer.OrdinalIgnoreCase))
            throw new ArgumentException("Geçersiz alarm durumu.");

        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE SecurityAlerts SET Status = $Status, AnalystNote = COALESCE($Note, AnalystNote), UpdatedAtUtc = $Now WHERE AlertId = $AlertId;";
            cmd.Parameters.AddWithValue("$AlertId", alertId);
            cmd.Parameters.AddWithValue("$Status", status);
            cmd.Parameters.AddWithValue("$Note", (object?)note ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$Now", ToIsoUtc(DateTime.UtcNow));
            return await cmd.ExecuteNonQueryAsync(ct) > 0;
        }
        finally { _writeLock.Release(); }
    }

    public async Task<List<DetectionRule>> GetRulesAsync(CancellationToken ct = default)
    {
        var list = new List<DetectionRule>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT RuleId, RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled, UpdatedAtUtc FROM DetectionRules ORDER BY RuleId ASC;";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new DetectionRule
            {
                RuleId = r.GetInt32(0),
                RuleCode = r.GetString(1),
                RuleName = r.GetString(2),
                Description = r.IsDBNull(3) ? null : r.GetString(3),
                TargetEventId = r.GetInt32(4),
                ThresholdCount = r.GetInt32(5),
                WindowMinutes = r.GetInt32(6),
                CooldownMinutes = r.GetInt32(7),
                Severity = r.GetString(8),
                IsEnabled = r.GetInt32(9) == 1,
                UpdatedAtUtc = ParseIsoUtc(r.GetString(10))
            });
        }
        return list;
    }

    public async Task<bool> UpdateRuleAsync(int ruleId, UpdateRuleRequest req, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE DetectionRules SET ThresholdCount = $Threshold, WindowMinutes = $Window, CooldownMinutes = $Cooldown, Severity = $Severity, IsEnabled = $IsEnabled, UpdatedAtUtc = $Now WHERE RuleId = $RuleId;";
            cmd.Parameters.AddWithValue("$RuleId", ruleId);
            cmd.Parameters.AddWithValue("$Threshold", Math.Clamp(req.ThresholdCount, 1, 1000));
            cmd.Parameters.AddWithValue("$Window", Math.Clamp(req.WindowMinutes, 1, 1440));
            cmd.Parameters.AddWithValue("$Cooldown", Math.Clamp(req.CooldownMinutes, 1, 1440));
            cmd.Parameters.AddWithValue("$Severity", req.Severity is "Medium" or "High" or "Critical" ? req.Severity : "High");
            cmd.Parameters.AddWithValue("$IsEnabled", req.IsEnabled ? 1 : 0);
            cmd.Parameters.AddWithValue("$Now", ToIsoUtc(DateTime.UtcNow));
            return await cmd.ExecuteNonQueryAsync(ct) > 0;
        }
        finally { _writeLock.Release(); }
    }

    public async Task<CollectorChannelState?> GetCollectorStateAsync(string channel, CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT LogChannel, LastEventRecordId, LastSyncUtc, LastStatus, EventsCollected FROM CollectorState WHERE LogChannel = $Channel;";
        cmd.Parameters.AddWithValue("$Channel", channel);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct))
        {
            return new CollectorChannelState
            {
                LogChannel = r.GetString(0),
                LastEventRecordId = r.GetInt64(1),
                LastSyncUtc = r.IsDBNull(2) ? null : ParseIsoUtc(r.GetString(2)),
                LastStatus = r.IsDBNull(3) ? null : r.GetString(3),
                EventsCollected = r.GetInt64(4)
            };
        }
        return null;
    }

    public async Task<List<CollectorChannelState>> GetAllCollectorStatesAsync(CancellationToken ct = default)
    {
        var list = new List<CollectorChannelState>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT LogChannel, LastEventRecordId, LastSyncUtc, LastStatus, EventsCollected FROM CollectorState ORDER BY LogChannel;";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new CollectorChannelState
            {
                LogChannel = r.GetString(0),
                LastEventRecordId = r.GetInt64(1),
                LastSyncUtc = r.IsDBNull(2) ? null : ParseIsoUtc(r.GetString(2)),
                LastStatus = r.IsDBNull(3) ? null : r.GetString(3),
                EventsCollected = r.GetInt64(4)
            });
        }
        return list;
    }

    public async Task UpsertCollectorStateAsync(string channel, long lastRecordId, string status, int newlyCollected, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO CollectorState (LogChannel, LastEventRecordId, LastSyncUtc, LastStatus, EventsCollected)
                VALUES ($Channel, $LastRecordId, $Now, $Status, $NewlyCollected)
                ON CONFLICT(LogChannel) DO UPDATE SET
                    LastEventRecordId = CASE WHEN excluded.LastEventRecordId > CollectorState.LastEventRecordId
                                             THEN excluded.LastEventRecordId ELSE CollectorState.LastEventRecordId END,
                    LastSyncUtc = excluded.LastSyncUtc,
                    LastStatus = excluded.LastStatus,
                    EventsCollected = CollectorState.EventsCollected + excluded.EventsCollected;
                """;
            cmd.Parameters.AddWithValue("$Channel", channel);
            cmd.Parameters.AddWithValue("$LastRecordId", lastRecordId);
            cmd.Parameters.AddWithValue("$Now", ToIsoUtc(DateTime.UtcNow));
            cmd.Parameters.AddWithValue("$Status", status);
            cmd.Parameters.AddWithValue("$NewlyCollected", newlyCollected);
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally { _writeLock.Release(); }
    }

    // ==================== SOAR & FIREWALL (FAIL2BAN) ====================

    public async Task<List<BlockedIpRecord>> GetBlockedIpsAsync(bool activeOnly = false, CancellationToken ct = default)
    {
        var list = new List<BlockedIpRecord>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = activeOnly
            ? "SELECT BlockId, IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc, UnblockedAtUtc FROM BlockedIps WHERE IsActive = 1 ORDER BY BlockedAtUtc DESC;"
            : "SELECT BlockId, IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc, UnblockedAtUtc FROM BlockedIps ORDER BY IsActive DESC, BlockedAtUtc DESC LIMIT 100;";

        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new BlockedIpRecord
            {
                BlockId = r.GetInt64(0),
                IpAddress = r.GetString(1),
                Reason = r.GetString(2),
                Mode = r.GetString(3),
                FirewallRuleName = r.GetString(4),
                IsActive = r.GetInt32(5) == 1,
                BlockedAtUtc = ParseIsoUtc(r.GetString(6)),
                ExpiresAtUtc = r.IsDBNull(7) ? null : ParseIsoUtc(r.GetString(7)),
                UnblockedAtUtc = r.IsDBNull(8) ? null : ParseIsoUtc(r.GetString(8))
            });
        }
        return list;
    }

    public async Task<List<BlockedIpRecord>> GetExpiredBlockedIpsAsync(CancellationToken ct = default)
    {
        var list = new List<BlockedIpRecord>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT BlockId, IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc, UnblockedAtUtc
            FROM BlockedIps
            WHERE IsActive = 1 AND ExpiresAtUtc IS NOT NULL AND ExpiresAtUtc <= $Now;
            """;
        cmd.Parameters.AddWithValue("$Now", ToIsoUtc(DateTime.UtcNow));

        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new BlockedIpRecord
            {
                BlockId = r.GetInt64(0),
                IpAddress = r.GetString(1),
                Reason = r.GetString(2),
                Mode = r.GetString(3),
                FirewallRuleName = r.GetString(4),
                IsActive = true,
                BlockedAtUtc = ParseIsoUtc(r.GetString(6)),
                ExpiresAtUtc = r.IsDBNull(7) ? null : ParseIsoUtc(r.GetString(7)),
                UnblockedAtUtc = null
            });
        }
        return list;
    }

    public async Task<bool> IsIpBlockedAsync(string ipAddress, CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM BlockedIps WHERE IpAddress = $Ip AND IsActive = 1;";
        cmd.Parameters.AddWithValue("$Ip", ipAddress);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct)) > 0;
    }

    public async Task<BlockedIpRecord> AddBlockedIpAsync(string ipAddress, string reason, string mode, string ruleName, DateTime? expiresAtUtc, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            var now = DateTime.UtcNow;
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO BlockedIps (IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc)
                VALUES ($Ip, $Reason, $Mode, $Rule, 1, $Now, $Exp);
                SELECT last_insert_rowid();
                """;
            cmd.Parameters.AddWithValue("$Ip", ipAddress);
            cmd.Parameters.AddWithValue("$Reason", reason);
            cmd.Parameters.AddWithValue("$Mode", mode);
            cmd.Parameters.AddWithValue("$Rule", ruleName);
            cmd.Parameters.AddWithValue("$Now", ToIsoUtc(now));
            cmd.Parameters.AddWithValue("$Exp", expiresAtUtc.HasValue ? ToIsoUtc(expiresAtUtc.Value) : (object)DBNull.Value);
            long id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));

            return new BlockedIpRecord
            {
                BlockId = id,
                IpAddress = ipAddress,
                Reason = reason,
                Mode = mode,
                FirewallRuleName = ruleName,
                IsActive = true,
                BlockedAtUtc = now,
                ExpiresAtUtc = expiresAtUtc
            };
        }
        finally { _writeLock.Release(); }
    }

    public async Task<bool> MarkIpUnblockedAsync(string ipAddress, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE BlockedIps SET IsActive = 0, UnblockedAtUtc = $Now WHERE IpAddress = $Ip AND IsActive = 1;";
            cmd.Parameters.AddWithValue("$Ip", ipAddress);
            cmd.Parameters.AddWithValue("$Now", ToIsoUtc(DateTime.UtcNow));
            return await cmd.ExecuteNonQueryAsync(ct) > 0;
        }
        finally { _writeLock.Release(); }
    }

    public async Task<List<WhitelistIpRecord>> GetWhitelistAsync(CancellationToken ct = default)
    {
        var list = new List<WhitelistIpRecord>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT WhitelistId, IpOrCidr, Label, AddedAtUtc FROM IpWhitelist ORDER BY WhitelistId ASC;";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new WhitelistIpRecord
            {
                WhitelistId = r.GetInt64(0),
                IpOrCidr = r.GetString(1),
                Label = r.GetString(2),
                AddedAtUtc = ParseIsoUtc(r.GetString(3))
            });
        }
        return list;
    }

    public async Task<WhitelistIpRecord> AddWhitelistAsync(string ipOrCidr, string label, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            var now = DateTime.UtcNow;
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO IpWhitelist (IpOrCidr, Label, AddedAtUtc)
                VALUES ($Ip, $Label, $Now)
                ON CONFLICT(IpOrCidr) DO UPDATE SET Label = excluded.Label;
                SELECT WhitelistId FROM IpWhitelist WHERE IpOrCidr = $Ip;
                """;
            cmd.Parameters.AddWithValue("$Ip", ipOrCidr);
            cmd.Parameters.AddWithValue("$Label", label);
            cmd.Parameters.AddWithValue("$Now", ToIsoUtc(now));
            long id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
            return new WhitelistIpRecord { WhitelistId = id, IpOrCidr = ipOrCidr, Label = label, AddedAtUtc = now };
        }
        finally { _writeLock.Release(); }
    }

    public async Task<bool> RemoveWhitelistAsync(long whitelistId, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM IpWhitelist WHERE WhitelistId = $Id AND IpOrCidr <> '127.0.0.1';";
            cmd.Parameters.AddWithValue("$Id", whitelistId);
            return await cmd.ExecuteNonQueryAsync(ct) > 0;
        }
        finally { _writeLock.Release(); }
    }

    public async Task<SoarSettings> GetSoarSettingsAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT DiscordWebhookUrl, TelegramBotToken, TelegramChatId,
                   AutoNotifyCriticalAndHigh, AutoBlockFirewallEnabled, FirewallSimulationMode,
                   DefaultBanDurationMinutes, AbuseIpDbApiKey, VirusTotalApiKey, WatchFolderPath, UpdatedAtUtc
            FROM SoarSettings WHERE SettingsId = 1;
            """;
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct))
        {
            return new SoarSettings
            {
                DiscordWebhookUrl = r.IsDBNull(0) ? null : r.GetString(0),
                TelegramBotToken = r.IsDBNull(1) ? null : r.GetString(1),
                TelegramChatId = r.IsDBNull(2) ? null : r.GetString(2),
                AutoNotifyCriticalAndHigh = r.GetInt32(3) == 1,
                AutoBlockFirewallEnabled = r.GetInt32(4) == 1,
                FirewallSimulationMode = r.GetInt32(5) == 1,
                DefaultBanDurationMinutes = r.IsDBNull(6) ? 30 : r.GetInt32(6),
                AbuseIpDbApiKey = r.IsDBNull(7) ? null : r.GetString(7),
                VirusTotalApiKey = r.IsDBNull(8) ? null : r.GetString(8),
                WatchFolderPath = r.IsDBNull(9) ? DatabaseConfigHelper.GetDefaultWatchFolderPath() : r.GetString(9),
                UpdatedAtUtc = ParseIsoUtc(r.GetString(10))
            };
        }
        return new SoarSettings { WatchFolderPath = DatabaseConfigHelper.GetDefaultWatchFolderPath() };
    }

    public async Task SaveSoarSettingsAsync(SoarSettings s, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                UPDATE SoarSettings
                SET DiscordWebhookUrl = $Discord,
                    TelegramBotToken = $TgToken,
                    TelegramChatId = $TgChat,
                    AutoNotifyCriticalAndHigh = $AutoNotify,
                    AutoBlockFirewallEnabled = $AutoBlock,
                    FirewallSimulationMode = $SimMode,
                    DefaultBanDurationMinutes = $BanMin,
                    AbuseIpDbApiKey = $AbuseKey,
                    VirusTotalApiKey = $VtKey,
                    WatchFolderPath = $WatchDir,
                    UpdatedAtUtc = $Now
                WHERE SettingsId = 1;
                """;
            cmd.Parameters.AddWithValue("$Discord", (object?)s.DiscordWebhookUrl ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$TgToken", (object?)s.TelegramBotToken ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$TgChat", (object?)s.TelegramChatId ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$AutoNotify", s.AutoNotifyCriticalAndHigh ? 1 : 0);
            cmd.Parameters.AddWithValue("$AutoBlock", s.AutoBlockFirewallEnabled ? 1 : 0);
            cmd.Parameters.AddWithValue("$SimMode", s.FirewallSimulationMode ? 1 : 0);
            cmd.Parameters.AddWithValue("$BanMin", Math.Clamp(s.DefaultBanDurationMinutes, 0, 43200));
            cmd.Parameters.AddWithValue("$AbuseKey", (object?)s.AbuseIpDbApiKey ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$VtKey", (object?)s.VirusTotalApiKey ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$WatchDir", (object?)s.WatchFolderPath ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$Now", ToIsoUtc(DateTime.UtcNow));
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally { _writeLock.Release(); }
    }

    public async Task AddSoarActionLogAsync(string actionType, string target, string result, string details, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO SoarActionLogs (ActionType, Target, Result, Details, ExecutedAtUtc)
                VALUES ($Type, $Target, $Result, $Details, $Now);
                """;
            cmd.Parameters.AddWithValue("$Type", actionType);
            cmd.Parameters.AddWithValue("$Target", target);
            cmd.Parameters.AddWithValue("$Result", result);
            cmd.Parameters.AddWithValue("$Details", details);
            cmd.Parameters.AddWithValue("$Now", ToIsoUtc(DateTime.UtcNow));
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally { _writeLock.Release(); }
    }

    public async Task<List<SoarActionLog>> GetSoarActionLogsAsync(int top = 50, CancellationToken ct = default)
    {
        var list = new List<SoarActionLog>();
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT ActionId, ActionType, Target, Result, Details, ExecutedAtUtc FROM SoarActionLogs ORDER BY ActionId DESC LIMIT $Top;";
        cmd.Parameters.AddWithValue("$Top", Math.Clamp(top, 1, 200));
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
        {
            list.Add(new SoarActionLog
            {
                ActionId = r.GetInt64(0),
                ActionType = r.GetString(1),
                Target = r.GetString(2),
                Result = r.GetString(3),
                Details = r.GetString(4),
                ExecutedAtUtc = ParseIsoUtc(r.GetString(5))
            });
        }
        return list;
    }

    // ==================== THREAT INTEL CACHE ====================

    public async Task<ThreatIntelResult?> GetCachedThreatIntelAsync(string ipAddress, TimeSpan maxAge, CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT IpAddress, IsPrivateNetwork, Country, CountryCode, City, Isp,
                   IsProxyOrVpn, IsHosting, AbuseConfidenceScore, AbuseTotalReports,
                   VirusTotalMalicious, VirusTotalSuspicious, RiskVerdict, Summary, CheckedAtUtc
            FROM ThreatIntelCache WHERE IpAddress = $Ip;
            """;
        cmd.Parameters.AddWithValue("$Ip", ipAddress);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        if (await r.ReadAsync(ct))
        {
            var checkedAt = ParseIsoUtc(r.GetString(14));
            if (DateTime.UtcNow - checkedAt > maxAge) return null;

            return new ThreatIntelResult
            {
                IpAddress = r.GetString(0),
                IsPrivateNetwork = r.GetInt32(1) == 1,
                Country = r.IsDBNull(2) ? null : r.GetString(2),
                CountryCode = r.IsDBNull(3) ? null : r.GetString(3),
                City = r.IsDBNull(4) ? null : r.GetString(4),
                Isp = r.IsDBNull(5) ? null : r.GetString(5),
                IsProxyOrVpn = r.GetInt32(6) == 1,
                IsHosting = r.GetInt32(7) == 1,
                AbuseConfidenceScore = r.IsDBNull(8) ? null : r.GetInt32(8),
                AbuseTotalReports = r.IsDBNull(9) ? null : r.GetInt32(9),
                VirusTotalMalicious = r.IsDBNull(10) ? null : r.GetInt32(10),
                VirusTotalSuspicious = r.IsDBNull(11) ? null : r.GetInt32(11),
                RiskVerdict = r.GetString(12),
                Summary = r.GetString(13),
                CheckedAtUtc = checkedAt,
                FromCache = true
            };
        }
        return null;
    }

    public async Task SaveThreatIntelCacheAsync(ThreatIntelResult intel, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO ThreatIntelCache
                    (IpAddress, IsPrivateNetwork, Country, CountryCode, City, Isp,
                     IsProxyOrVpn, IsHosting, AbuseConfidenceScore, AbuseTotalReports,
                     VirusTotalMalicious, VirusTotalSuspicious, RiskVerdict, Summary, CheckedAtUtc)
                VALUES
                    ($Ip, $Priv, $Country, $CC, $City, $Isp,
                     $Proxy, $Host, $AbuseScore, $AbuseReports,
                     $VtMal, $VtSusp, $Verdict, $Summary, $Now)
                ON CONFLICT(IpAddress) DO UPDATE SET
                    IsPrivateNetwork = excluded.IsPrivateNetwork,
                    Country = excluded.Country,
                    CountryCode = excluded.CountryCode,
                    City = excluded.City,
                    Isp = excluded.Isp,
                    IsProxyOrVpn = excluded.IsProxyOrVpn,
                    IsHosting = excluded.IsHosting,
                    AbuseConfidenceScore = excluded.AbuseConfidenceScore,
                    AbuseTotalReports = excluded.AbuseTotalReports,
                    VirusTotalMalicious = excluded.VirusTotalMalicious,
                    VirusTotalSuspicious = excluded.VirusTotalSuspicious,
                    RiskVerdict = excluded.RiskVerdict,
                    Summary = excluded.Summary,
                    CheckedAtUtc = excluded.CheckedAtUtc;
                """;
            cmd.Parameters.AddWithValue("$Ip", intel.IpAddress);
            cmd.Parameters.AddWithValue("$Priv", intel.IsPrivateNetwork ? 1 : 0);
            cmd.Parameters.AddWithValue("$Country", (object?)intel.Country ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$CC", (object?)intel.CountryCode ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$City", (object?)intel.City ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$Isp", (object?)intel.Isp ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$Proxy", intel.IsProxyOrVpn ? 1 : 0);
            cmd.Parameters.AddWithValue("$Host", intel.IsHosting ? 1 : 0);
            cmd.Parameters.AddWithValue("$AbuseScore", (object?)intel.AbuseConfidenceScore ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$AbuseReports", (object?)intel.AbuseTotalReports ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$VtMal", (object?)intel.VirusTotalMalicious ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$VtSusp", (object?)intel.VirusTotalSuspicious ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$Verdict", intel.RiskVerdict);
            cmd.Parameters.AddWithValue("$Summary", intel.Summary);
            cmd.Parameters.AddWithValue("$Now", ToIsoUtc(intel.CheckedAtUtc));
            await cmd.ExecuteNonQueryAsync(ct);
        }
        finally { _writeLock.Release(); }
    }

    private static string ToIsoUtc(DateTime dt) =>
        (dt.Kind == DateTimeKind.Utc ? dt : dt.ToUniversalTime())
            .ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    private static DateTime ParseIsoUtc(string value) =>
        DateTime.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
}
