using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SQLite;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Data
{
    public sealed class SqliteSiemRepository : ISiemRepository
    {
        private readonly string _connectionString;
        private readonly SemaphoreSlim _writeLock = new SemaphoreSlim(1, 1);

        public string ProviderName { get { return "SQLite"; } }

        public SqliteSiemRepository()
        {
            string dummy;
            AppConfigHelper.ResolveSqliteConnection(out _connectionString, out dummy);
        }

        private async Task<SQLiteConnection> OpenAsync(CancellationToken ct)
        {
            var conn = new SQLiteConnection(_connectionString);
            await conn.OpenAsync(ct);
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;";
                await cmd.ExecuteNonQueryAsync(ct);
            }
            return conn;
        }

        public async Task<int> InsertLogsBatchAsync(IReadOnlyList<SecurityLog> logs, CancellationToken ct = default(CancellationToken))
        {
            if (logs == null || logs.Count == 0) return 0;
            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                using (var tx = conn.BeginTransaction())
                using (var cmd = conn.CreateCommand())
                {
                    cmd.Transaction = tx;
                    cmd.CommandText = @"
INSERT OR IGNORE INTO SecurityLogs
    (EventRecordId, LogChannel, EventId, LevelName, Severity, ProviderName, MachineName,
     TargetUser, TargetDomain, SourceIp, SourcePort, TargetPort, LogonType, FailureReason,
     MessageSummary, RawXml, EventTimeUtc, IsSimulated)
VALUES
    (@EventRecordId, @LogChannel, @EventId, @LevelName, @Severity, @ProviderName, @MachineName,
     @TargetUser, @TargetDomain, @SourceIp, @SourcePort, @TargetPort, @LogonType, @FailureReason,
     @MessageSummary, @RawXml, @EventTimeUtc, @IsSimulated);";

                    var pRec = cmd.Parameters.Add("@EventRecordId", DbType.Int64);
                    var pChan = cmd.Parameters.Add("@LogChannel", DbType.String);
                    var pEid = cmd.Parameters.Add("@EventId", DbType.Int32);
                    var pLvl = cmd.Parameters.Add("@LevelName", DbType.String);
                    var pSev = cmd.Parameters.Add("@Severity", DbType.String);
                    var pProv = cmd.Parameters.Add("@ProviderName", DbType.String);
                    var pMach = cmd.Parameters.Add("@MachineName", DbType.String);
                    var pUser = cmd.Parameters.Add("@TargetUser", DbType.String);
                    var pDom = cmd.Parameters.Add("@TargetDomain", DbType.String);
                    var pIp = cmd.Parameters.Add("@SourceIp", DbType.String);
                    var pSPort = cmd.Parameters.Add("@SourcePort", DbType.Int32);
                    var pTPort = cmd.Parameters.Add("@TargetPort", DbType.Int32);
                    var pLogon = cmd.Parameters.Add("@LogonType", DbType.Int32);
                    var pFail = cmd.Parameters.Add("@FailureReason", DbType.String);
                    var pSum = cmd.Parameters.Add("@MessageSummary", DbType.String);
                    var pXml = cmd.Parameters.Add("@RawXml", DbType.String);
                    var pTime = cmd.Parameters.Add("@EventTimeUtc", DbType.String);
                    var pSim = cmd.Parameters.Add("@IsSimulated", DbType.Int32);

                    int inserted = 0;
                    foreach (var l in logs)
                    {
                        pRec.Value = l.EventRecordId;
                        pChan.Value = l.LogChannel;
                        pEid.Value = l.EventId;
                        pLvl.Value = l.LevelName;
                        pSev.Value = l.Severity;
                        pProv.Value = DbVal(l.ProviderName);
                        pMach.Value = l.MachineName;
                        pUser.Value = DbVal(l.TargetUser);
                        pDom.Value = DbVal(l.TargetDomain);
                        pIp.Value = DbVal(l.SourceIp);
                        pSPort.Value = DbVal(l.SourcePort);
                        pTPort.Value = DbVal(l.TargetPort);
                        pLogon.Value = DbVal(l.LogonType);
                        pFail.Value = DbVal(l.FailureReason);
                        pSum.Value = DbVal(l.MessageSummary);
                        pXml.Value = DbVal(l.RawXml);
                        pTime.Value = ToIsoUtc(l.EventTimeUtc);
                        pSim.Value = l.IsSimulated ? 1 : 0;
                        inserted += await cmd.ExecuteNonQueryAsync(ct);
                    }
                    tx.Commit();
                    return inserted;
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task<DetectionRunResult> RunAllDetectionsAsync(CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                {
                    var now = DateTime.UtcNow;
                    return new DetectionRunResult
                    {
                        BruteForceAlertsTriggered = await DetectBruteForceAsync(conn, now, ct),
                        PasswordSprayAlertsTriggered = await DetectPasswordSprayAsync(conn, now, ct),
                        CompromiseAlertsTriggered = await DetectBruteForceThenSuccessAsync(conn, now, ct),
                        CriticalEventAlertsTriggered = await DetectCriticalEventsAsync(conn, now, ct),
                        AfterHoursAlertsTriggered = await DetectAfterHoursAsync(conn, now, ct),
                        PortScanAlertsTriggered = await DetectPortScanAsync(conn, now, ct),
                        ExecutedAtUtc = now
                    };
                }
            }
            finally { _writeLock.Release(); }
        }

        private static async Task<DetectionRule> GetRuleByCodeAsync(SQLiteConnection conn, string code, CancellationToken ct)
        {
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT RuleId, RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled, UpdatedAtUtc FROM DetectionRules WHERE RuleCode = @Code;";
                cmd.Parameters.AddWithValue("@Code", code);
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    if (await r.ReadAsync(ct))
                    {
                        return new DetectionRule
                        {
                            RuleId = r.GetInt32(0), RuleCode = r.GetString(1), RuleName = r.GetString(2),
                            Description = r.IsDBNull(3) ? null : r.GetString(3), TargetEventId = r.GetInt32(4),
                            ThresholdCount = r.GetInt32(5), WindowMinutes = r.GetInt32(6), CooldownMinutes = r.GetInt32(7),
                            Severity = r.GetString(8), IsEnabled = r.GetInt32(9) == 1, UpdatedAtUtc = ParseIsoUtc(r.GetString(10))
                        };
                    }
                }
            }
            return null;
        }

        private static async Task<int> DetectBruteForceAsync(SQLiteConnection conn, DateTime nowUtc, CancellationToken ct)
        {
            var rule = await GetRuleByCodeAsync(conn, "BRUTE_FORCE_IP", ct);
            if (rule == null || !rule.IsEnabled) return 0;

            string windowStart = ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes));
            string cooldownStart = ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes));
            string nowStr = ToIsoUtc(nowUtc);

            var list = new List<Tuple<string, string, string, int, string, string>>();
            using (var q = conn.CreateCommand())
            {
                q.CommandText = @"
SELECT COALESCE(NULLIF(SourceIp, ''), 'Yerel/Bilinmiyor'), COALESCE(NULLIF(TargetUser, ''), 'Bilinmiyor'),
       MAX(MachineName), COUNT(*), MIN(EventTimeUtc), MAX(EventTimeUtc)
FROM SecurityLogs WHERE EventId = 4625 AND EventTimeUtc >= @Win
GROUP BY COALESCE(NULLIF(SourceIp, ''), 'Yerel/Bilinmiyor'), COALESCE(NULLIF(TargetUser, ''), 'Bilinmiyor')
HAVING COUNT(*) >= @Th;";
                q.Parameters.AddWithValue("@Win", windowStart);
                q.Parameters.AddWithValue("@Th", rule.ThresholdCount);
                using (var r = await q.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(Tuple.Create(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt32(3), r.GetString(4), r.GetString(5)));
                }
            }

            int triggered = 0;
            foreach (var c in list)
            {
                string desc = string.Format("Kaynak IP ({0}) son {1} dakikada \"{2}\" hesabı için {3} adet hatalı giriş denemesi (Event 4625) gerçekleştirdi.", c.Item1, rule.WindowMinutes, c.Item2, c.Item4);
                string sev = c.Item4 >= rule.ThresholdCount * 2 ? "Critical" : rule.Severity;

                long? existingId = null; int existingCount = 0; string existingLast = string.Empty;
                using (var f = conn.CreateCommand())
                {
                    f.CommandText = "SELECT AlertId, EventCount, LastSeenUtc FROM SecurityAlerts WHERE RuleCode = 'BRUTE_FORCE_IP' AND COALESCE(SourceIp, '') = @Ip AND COALESCE(TargetUser, '') = @User AND Status IN ('Open', 'Investigating') AND LastSeenUtc >= @Cd ORDER BY AlertId DESC LIMIT 1;";
                    f.Parameters.AddWithValue("@Ip", c.Item1);
                    f.Parameters.AddWithValue("@User", c.Item2);
                    f.Parameters.AddWithValue("@Cd", cooldownStart);
                    using (var r = await f.ExecuteReaderAsync(ct))
                    {
                        if (await r.ReadAsync(ct)) { existingId = r.GetInt64(0); existingCount = r.GetInt32(1); existingLast = r.GetString(2); }
                    }
                }

                if (existingId.HasValue)
                {
                    if (c.Item4 > existingCount || string.CompareOrdinal(c.Item6, existingLast) > 0)
                    {
                        using (var u = conn.CreateCommand())
                        {
                            u.CommandText = "UPDATE SecurityAlerts SET EventCount = @Cnt, LastSeenUtc = @Last, Severity = @Sev, Description = @Desc, UpdatedAtUtc = @Now WHERE AlertId = @Id;";
                            u.Parameters.AddWithValue("@Cnt", Math.Max(c.Item4, existingCount));
                            u.Parameters.AddWithValue("@Last", string.CompareOrdinal(c.Item6, existingLast) > 0 ? c.Item6 : existingLast);
                            u.Parameters.AddWithValue("@Sev", sev);
                            u.Parameters.AddWithValue("@Desc", desc);
                            u.Parameters.AddWithValue("@Now", nowStr);
                            u.Parameters.AddWithValue("@Id", existingId.Value);
                            triggered += await u.ExecuteNonQueryAsync(ct);
                        }
                    }
                }
                else
                {
                    using (var ins = conn.CreateCommand())
                    {
                        ins.CommandText = "INSERT INTO SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc) VALUES ('BRUTE_FORCE_IP', @Title, @Desc, @Sev, 'Open', @Ip, @User, @Mach, @Cnt, @First, @Last, @Now, @Now);";
                        ins.Parameters.AddWithValue("@Title", "Brute-Force Tespit Edildi: " + c.Item1 + " -> " + c.Item2);
                        ins.Parameters.AddWithValue("@Desc", desc);
                        ins.Parameters.AddWithValue("@Sev", sev);
                        ins.Parameters.AddWithValue("@Ip", c.Item1);
                        ins.Parameters.AddWithValue("@User", c.Item2);
                        ins.Parameters.AddWithValue("@Mach", c.Item3);
                        ins.Parameters.AddWithValue("@Cnt", c.Item4);
                        ins.Parameters.AddWithValue("@First", c.Item5);
                        ins.Parameters.AddWithValue("@Last", c.Item6);
                        ins.Parameters.AddWithValue("@Now", nowStr);
                        triggered += await ins.ExecuteNonQueryAsync(ct);
                    }
                }
            }
            return triggered;
        }

        private static async Task<int> DetectPasswordSprayAsync(SQLiteConnection conn, DateTime nowUtc, CancellationToken ct)
        {
            var rule = await GetRuleByCodeAsync(conn, "PASSWORD_SPRAY", ct);
            if (rule == null || !rule.IsEnabled) return 0;

            string windowStart = ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes));
            string cooldownStart = ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes));
            string nowStr = ToIsoUtc(nowUtc);

            var list = new List<Tuple<string, int, int, string, string, string>>();
            using (var q = conn.CreateCommand())
            {
                q.CommandText = "SELECT SourceIp, COUNT(DISTINCT TargetUser), COUNT(*), MAX(MachineName), MIN(EventTimeUtc), MAX(EventTimeUtc) FROM SecurityLogs WHERE EventId = 4625 AND SourceIp IS NOT NULL AND TargetUser IS NOT NULL AND EventTimeUtc >= @Win GROUP BY SourceIp HAVING COUNT(DISTINCT TargetUser) >= @Th;";
                q.Parameters.AddWithValue("@Win", windowStart);
                q.Parameters.AddWithValue("@Th", rule.ThresholdCount);
                using (var r = await q.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(Tuple.Create(r.GetString(0), r.GetInt32(1), r.GetInt32(2), r.GetString(3), r.GetString(4), r.GetString(5)));
                }
            }

            int triggered = 0;
            foreach (var c in list)
            {
                using (var ins = conn.CreateCommand())
                {
                    ins.CommandText = @"
INSERT INTO SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
SELECT 'PASSWORD_SPRAY', @Title, @Desc, @Sev, 'Open', @Ip, @Target, @Mach, @Cnt, @First, @Last, @Now, @Now
WHERE NOT EXISTS (SELECT 1 FROM SecurityAlerts WHERE RuleCode = 'PASSWORD_SPRAY' AND SourceIp = @Ip AND Status IN ('Open', 'Investigating') AND LastSeenUtc >= @Cd);";
                    ins.Parameters.AddWithValue("@Title", "Password Spraying Şüphesi: " + c.Item1 + " (" + c.Item2 + " hesap)");
                    ins.Parameters.AddWithValue("@Desc", string.Format("Kaynak IP ({0}) son {1} dakikada {2} farklı kullanıcı hesabına toplam {3} hatalı giriş denemesi yaptı.", c.Item1, rule.WindowMinutes, c.Item2, c.Item3));
                    ins.Parameters.AddWithValue("@Sev", rule.Severity);
                    ins.Parameters.AddWithValue("@Ip", c.Item1);
                    ins.Parameters.AddWithValue("@Target", c.Item2 + " farklı hesap");
                    ins.Parameters.AddWithValue("@Mach", c.Item4);
                    ins.Parameters.AddWithValue("@Cnt", c.Item3);
                    ins.Parameters.AddWithValue("@First", c.Item5);
                    ins.Parameters.AddWithValue("@Last", c.Item6);
                    ins.Parameters.AddWithValue("@Now", nowStr);
                    ins.Parameters.AddWithValue("@Cd", cooldownStart);
                    triggered += await ins.ExecuteNonQueryAsync(ct);
                }
            }
            return triggered;
        }

        private static async Task<int> DetectBruteForceThenSuccessAsync(SQLiteConnection conn, DateTime nowUtc, CancellationToken ct)
        {
            var rule = await GetRuleByCodeAsync(conn, "BRUTE_FORCE_SUCCESS", ct);
            if (rule == null || !rule.IsEnabled) return 0;

            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = @"
WITH FailedByIp AS (
    SELECT SourceIp, COUNT(*) AS FailCount, MIN(EventTimeUtc) AS FirstFailUtc
    FROM SecurityLogs WHERE EventId = 4625 AND SourceIp IS NOT NULL AND EventTimeUtc >= @Win
    GROUP BY SourceIp HAVING COUNT(*) >= @Th
),
SuccessAfterFail AS (
    SELECT s.SourceIp, COALESCE(s.TargetUser, 'Bilinmiyor') AS TargetUser, MAX(s.MachineName) AS MachineName,
           f.FailCount, f.FirstFailUtc, MAX(s.EventTimeUtc) AS SuccessUtc
    FROM SecurityLogs s INNER JOIN FailedByIp f ON f.SourceIp = s.SourceIp
    WHERE s.EventId = 4624 AND s.EventTimeUtc >= f.FirstFailUtc AND s.EventTimeUtc >= @Win
    GROUP BY s.SourceIp, COALESCE(s.TargetUser, 'Bilinmiyor'), f.FailCount, f.FirstFailUtc
)
INSERT INTO SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
SELECT 'BRUTE_FORCE_SUCCESS',
       'KRİTİK: Brute-Force Sonrası Başarılı Giriş (' || c.SourceIp || ')',
       'Kaynak IP (' || c.SourceIp || ') ' || c.FailCount || ' başarısız denemenin ardından ""' || c.TargetUser || '"" hesabına BAŞARILI giriş yaptı (4624)!',
       'Critical', 'Open', c.SourceIp, c.TargetUser, c.MachineName, c.FailCount + 1, c.FirstFailUtc, c.SuccessUtc, @Now, @Now
FROM SuccessAfterFail c
WHERE NOT EXISTS (SELECT 1 FROM SecurityAlerts a WHERE a.RuleCode = 'BRUTE_FORCE_SUCCESS' AND a.SourceIp = c.SourceIp AND COALESCE(a.TargetUser, '') = c.TargetUser AND a.Status IN ('Open', 'Investigating') AND a.LastSeenUtc >= @Cd);";
                cmd.Parameters.AddWithValue("@Win", ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes)));
                cmd.Parameters.AddWithValue("@Th", rule.ThresholdCount);
                cmd.Parameters.AddWithValue("@Cd", ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes)));
                cmd.Parameters.AddWithValue("@Now", ToIsoUtc(nowUtc));
                return await cmd.ExecuteNonQueryAsync(ct);
            }
        }

        private static async Task<int> DetectAfterHoursAsync(SQLiteConnection conn, DateTime nowUtc, CancellationToken ct)
        {
            var rule = await GetRuleByCodeAsync(conn, "AFTER_HOURS_ACCESS", ct);
            if (rule == null || !rule.IsEnabled) return 0;

            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = @"
WITH NightEvents AS (
    SELECT COALESCE(NULLIF(SourceIp, ''), 'Yerel') AS SourceIp, COALESCE(NULLIF(TargetUser, ''), 'Admin/Sistem') AS TargetUser,
           MAX(MachineName) AS MachineName, COUNT(*) AS EventCount, MIN(EventTimeUtc) AS FirstSeenUtc, MAX(EventTimeUtc) AS LastSeenUtc
    FROM SecurityLogs
    WHERE EventId IN (4672, 4663, 4624) AND EventTimeUtc >= @Win
      AND CAST(strftime('%H', EventTimeUtc, 'localtime') AS INTEGER) BETWEEN 2 AND 5
      AND (EventId IN (4672, 4663) OR TargetUser LIKE '%Admin%' OR TargetUser LIKE '%sa%')
    GROUP BY COALESCE(NULLIF(SourceIp, ''), 'Yerel'), COALESCE(NULLIF(TargetUser, ''), 'Admin/Sistem')
    HAVING COUNT(*) >= @Th
)
INSERT INTO SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
SELECT 'AFTER_HOURS_ACCESS',
       'Mesai Dışı Kritik Erişim (02:00-06:00): ' || c.TargetUser,
       'Gece 02:00 - 06:00 arasında ""' || c.TargetUser || '"" (' || c.SourceIp || ') üzerinden ' || c.EventCount || ' kritik erişim tespit edildi.',
       @Sev, 'Open', c.SourceIp, c.TargetUser, c.MachineName, c.EventCount, c.FirstSeenUtc, c.LastSeenUtc, @Now, @Now
FROM NightEvents c
WHERE NOT EXISTS (SELECT 1 FROM SecurityAlerts a WHERE a.RuleCode = 'AFTER_HOURS_ACCESS' AND COALESCE(a.TargetUser, '') = c.TargetUser AND COALESCE(a.SourceIp, '') = c.SourceIp AND a.Status IN ('Open', 'Investigating') AND a.LastSeenUtc >= @Cd);";
                cmd.Parameters.AddWithValue("@Win", ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes)));
                cmd.Parameters.AddWithValue("@Th", rule.ThresholdCount);
                cmd.Parameters.AddWithValue("@Sev", rule.Severity);
                cmd.Parameters.AddWithValue("@Cd", ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes)));
                cmd.Parameters.AddWithValue("@Now", ToIsoUtc(nowUtc));
                return await cmd.ExecuteNonQueryAsync(ct);
            }
        }

        private static async Task<int> DetectPortScanAsync(SQLiteConnection conn, DateTime nowUtc, CancellationToken ct)
        {
            var rule = await GetRuleByCodeAsync(conn, "PORT_SCAN", ct);
            if (rule == null || !rule.IsEnabled) return 0;

            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = @"
WITH PortScans AS (
    SELECT SourceIp, COUNT(DISTINCT TargetPort) AS DistinctPorts, COUNT(*) AS PacketCount,
           MAX(MachineName) AS MachineName, MIN(EventTimeUtc) AS FirstSeenUtc, MAX(EventTimeUtc) AS LastSeenUtc
    FROM SecurityLogs WHERE SourceIp IS NOT NULL AND TargetPort IS NOT NULL AND EventTimeUtc >= @Win
    GROUP BY SourceIp HAVING COUNT(DISTINCT TargetPort) >= @Th
)
INSERT INTO SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
SELECT 'PORT_SCAN',
       'Port Taraması Tespit Edildi: ' || c.SourceIp || ' (' || c.DistinctPorts || ' farklı port)',
       'Kaynak IP (' || c.SourceIp || ') son ' || @WMin || ' dakikada ' || c.DistinctPorts || ' farklı porta ' || c.PacketCount || ' tarama isteği gönderdi.',
       CASE WHEN c.DistinctPorts >= (@Th * 2) THEN 'Critical' ELSE @Sev END,
       'Open', c.SourceIp, c.DistinctPorts || ' port', c.MachineName, c.PacketCount, c.FirstSeenUtc, c.LastSeenUtc, @Now, @Now
FROM PortScans c
WHERE NOT EXISTS (SELECT 1 FROM SecurityAlerts a WHERE a.RuleCode = 'PORT_SCAN' AND a.SourceIp = c.SourceIp AND a.Status IN ('Open', 'Investigating') AND a.LastSeenUtc >= @Cd);";
                cmd.Parameters.AddWithValue("@Win", ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes)));
                cmd.Parameters.AddWithValue("@Th", rule.ThresholdCount);
                cmd.Parameters.AddWithValue("@WMin", rule.WindowMinutes);
                cmd.Parameters.AddWithValue("@Sev", rule.Severity);
                cmd.Parameters.AddWithValue("@Cd", ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes)));
                cmd.Parameters.AddWithValue("@Now", ToIsoUtc(nowUtc));
                return await cmd.ExecuteNonQueryAsync(ct);
            }
        }

        private static async Task<int> DetectCriticalEventsAsync(SQLiteConnection conn, DateTime nowUtc, CancellationToken ct)
        {
            var rule = await GetRuleByCodeAsync(conn, "ACCOUNT_LOCKOUT", ct);
            if (rule == null || !rule.IsEnabled) return 0;

            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = @"
INSERT INTO SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc)
SELECT 'ACCOUNT_LOCKOUT',
       CASE WHEN l.EventId = 1102 THEN 'KRİTİK: Güvenlik Günlüğü (Audit Log) Temizlendi!' ELSE 'Hesap Kilitlendi (Event 4740): ' || COALESCE(l.TargetUser, 'Bilinmiyor') END,
       COALESCE(l.MessageSummary, 'Kritik güvenlik olayı tespit edildi: Event ID ' || l.EventId),
       'Critical', 'Open', l.SourceIp, l.TargetUser, l.MachineName, COUNT(*), MIN(l.EventTimeUtc), MAX(l.EventTimeUtc), @Now, @Now
FROM SecurityLogs l
WHERE l.EventId IN (4740, 1102) AND l.EventTimeUtc >= @Win
GROUP BY l.EventId, l.SourceIp, l.TargetUser, l.MachineName, l.MessageSummary
HAVING NOT EXISTS (SELECT 1 FROM SecurityAlerts a WHERE a.RuleCode = 'ACCOUNT_LOCKOUT' AND COALESCE(a.TargetUser, '') = COALESCE(l.TargetUser, '') AND a.Status IN ('Open', 'Investigating') AND a.LastSeenUtc >= @Cd);";
                cmd.Parameters.AddWithValue("@Win", ToIsoUtc(nowUtc.AddMinutes(-rule.WindowMinutes)));
                cmd.Parameters.AddWithValue("@Cd", ToIsoUtc(nowUtc.AddMinutes(-rule.CooldownMinutes)));
                cmd.Parameters.AddWithValue("@Now", ToIsoUtc(nowUtc));
                return await cmd.ExecuteNonQueryAsync(ct);
            }
        }

        public async Task<DashboardSummary> GetDashboardSummaryAsync(CancellationToken ct = default(CancellationToken))
        {
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT * FROM vw_DashboardSummary;";
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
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
                            LastEventTimeUtc = r.IsDBNull(7) ? (DateTime?)null : ParseIsoUtc(r.GetString(7)),
                            BlockedIpCount = r.GetInt32(8)
                        };
                        RiskScoreCalculator.Apply(s);
                        return s;
                    }
                }
            }
            return new DashboardSummary();
        }

        public async Task<List<HourlyTrendPoint>> GetHourlyTrendAsync(CancellationToken ct = default(CancellationToken))
        {
            var list = new List<HourlyTrendPoint>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT HourBucketUtc, TotalEvents, FailedLogins, HighOrCriticalEvents FROM vw_HourlyLogTrend ORDER BY HourBucketUtc ASC;";
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(new HourlyTrendPoint { HourBucketUtc = ParseIsoUtc(r.GetString(0)), TotalEvents = r.GetInt32(1), FailedLogins = r.GetInt32(2), HighOrCriticalEvents = r.GetInt32(3) });
                }
            }
            return list;
        }

        public async Task<List<SuspiciousIpItem>> GetTopSuspiciousIpsAsync(int top = 10, CancellationToken ct = default(CancellationToken))
        {
            var list = new List<SuspiciousIpItem>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT SourceIp, FailedAttempts, DistinctTargetUsers, FirstAttemptUtc, LastAttemptUtc, SuccessfulLogins, IsBlocked FROM vw_TopSuspiciousIps ORDER BY FailedAttempts DESC LIMIT @Top;";
                cmd.Parameters.AddWithValue("@Top", Clamp(top, 1, 50));
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                    {
                        list.Add(new SuspiciousIpItem
                        {
                            SourceIp = r.GetString(0), FailedAttempts = r.GetInt32(1), DistinctTargetUsers = r.GetInt32(2),
                            FirstAttemptUtc = ParseIsoUtc(r.GetString(3)), LastAttemptUtc = ParseIsoUtc(r.GetString(4)),
                            SuccessfulLogins = r.GetInt32(5), IsBlocked = r.GetInt32(6) == 1
                        });
                    }
                }
            }
            return list;
        }

        public async Task<List<TopEventTypeItem>> GetTopEventTypesAsync(int top = 8, CancellationToken ct = default(CancellationToken))
        {
            var list = new List<TopEventTypeItem>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT EventId, Severity, EventCount FROM vw_TopEventTypes ORDER BY EventCount DESC LIMIT @Top;";
                cmd.Parameters.AddWithValue("@Top", Clamp(top, 1, 20));
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                    {
                        int eid = r.GetInt32(0);
                        list.Add(new TopEventTypeItem { EventId = eid, EventLabel = RiskScoreCalculator.DescribeEventId(eid), Severity = r.GetString(1), EventCount = r.GetInt32(2) });
                    }
                }
            }
            return list;
        }

        public async Task<List<ChannelDistributionItem>> GetChannelDistributionAsync(CancellationToken ct = default(CancellationToken))
        {
            var list = new List<ChannelDistributionItem>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT LogChannel, EventCount, HighOrCriticalCount FROM vw_ChannelDistribution ORDER BY EventCount DESC;";
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(new ChannelDistributionItem { LogChannel = r.GetString(0), EventCount = r.GetInt32(1), HighOrCriticalCount = r.GetInt32(2) });
                }
            }
            return list;
        }

        public async Task<List<SeverityDistributionItem>> GetSeverityDistributionAsync(CancellationToken ct = default(CancellationToken))
        {
            var list = new List<SeverityDistributionItem>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT Severity, EventCount FROM vw_SeverityDistribution;";
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(new SeverityDistributionItem { Severity = r.GetString(0), EventCount = r.GetInt32(1) });
                }
            }
            return list;
        }

        public async Task<List<SecurityLog>> SearchLogsAsync(string channel, string severity, int? eventId, string search, int top = 100, CancellationToken ct = default(CancellationToken))
        {
            var list = new List<SecurityLog>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = @"
SELECT LogId, EventRecordId, LogChannel, EventId, LevelName, Severity, ProviderName, MachineName,
       TargetUser, TargetDomain, SourceIp, SourcePort, TargetPort, LogonType, FailureReason,
       MessageSummary, EventTimeUtc, IngestedAtUtc, IsSimulated
FROM SecurityLogs
WHERE (@Channel IS NULL OR @Channel = '' OR LogChannel = @Channel)
  AND (@Severity IS NULL OR @Severity = '' OR Severity = @Severity)
  AND (@EventId IS NULL OR EventId = @EventId)
  AND (@Search IS NULL OR @Search = '' OR SourceIp LIKE '%' || @Search || '%' OR TargetUser LIKE '%' || @Search || '%' OR MessageSummary LIKE '%' || @Search || '%' OR ProviderName LIKE '%' || @Search || '%')
ORDER BY EventTimeUtc DESC, LogId DESC LIMIT @Top;";
                cmd.Parameters.AddWithValue("@Channel", DbVal(channel));
                cmd.Parameters.AddWithValue("@Severity", DbVal(severity));
                cmd.Parameters.AddWithValue("@EventId", DbVal(eventId));
                cmd.Parameters.AddWithValue("@Search", DbVal(search));
                cmd.Parameters.AddWithValue("@Top", Clamp(top, 1, 500));

                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                    {
                        list.Add(new SecurityLog
                        {
                            LogId = r.GetInt64(0), EventRecordId = r.GetInt64(1), LogChannel = r.GetString(2), EventId = r.GetInt32(3),
                            LevelName = r.GetString(4), Severity = r.GetString(5), ProviderName = r.IsDBNull(6) ? null : r.GetString(6),
                            MachineName = r.GetString(7), TargetUser = r.IsDBNull(8) ? null : r.GetString(8), TargetDomain = r.IsDBNull(9) ? null : r.GetString(9),
                            SourceIp = r.IsDBNull(10) ? null : r.GetString(10), SourcePort = r.IsDBNull(11) ? (int?)null : r.GetInt32(11),
                            TargetPort = r.IsDBNull(12) ? (int?)null : r.GetInt32(12), LogonType = r.IsDBNull(13) ? (int?)null : r.GetInt32(13),
                            FailureReason = r.IsDBNull(14) ? null : r.GetString(14), MessageSummary = r.IsDBNull(15) ? null : r.GetString(15),
                            EventTimeUtc = ParseIsoUtc(r.GetString(16)), IngestedAtUtc = ParseIsoUtc(r.GetString(17)), IsSimulated = r.GetInt32(18) == 1
                        });
                    }
                }
            }
            return list;
        }

        public async Task<List<SecurityAlert>> GetAlertsAsync(string status = null, int top = 100, CancellationToken ct = default(CancellationToken))
        {
            var list = new List<SecurityAlert>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = @"
SELECT AlertId, RuleCode, RuleName, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName,
       EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc, AnalystNote
FROM vw_AlertsDetail
WHERE (@Status IS NULL OR @Status = '' OR Status = @Status)
ORDER BY CASE Status WHEN 'Open' THEN 0 WHEN 'Investigating' THEN 1 ELSE 2 END,
         CASE Severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 ELSE 2 END, LastSeenUtc DESC LIMIT @Top;";
                cmd.Parameters.AddWithValue("@Status", DbVal(status));
                cmd.Parameters.AddWithValue("@Top", Clamp(top, 1, 200));
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct)) list.Add(MapAlert(r));
                }
            }
            return list;
        }

        public async Task<List<SecurityAlert>> GetRecentAlertsSinceAsync(DateTime sinceUtc, CancellationToken ct = default(CancellationToken))
        {
            var list = new List<SecurityAlert>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT AlertId, RuleCode, RuleName, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc, CreatedAtUtc, UpdatedAtUtc, AnalystNote FROM vw_AlertsDetail WHERE UpdatedAtUtc >= @Since AND Status IN ('Open', 'Investigating') ORDER BY AlertId DESC LIMIT 25;";
                cmd.Parameters.AddWithValue("@Since", ToIsoUtc(sinceUtc));
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct)) list.Add(MapAlert(r));
                }
            }
            return list;
        }

        private static SecurityAlert MapAlert(System.Data.Common.DbDataReader r)
        {
            return new SecurityAlert
            {
                AlertId = r.GetInt64(0), RuleCode = r.GetString(1), RuleName = r.GetString(2), Title = r.GetString(3),
                Description = r.GetString(4), Severity = r.GetString(5), Status = r.GetString(6),
                SourceIp = r.IsDBNull(7) ? null : r.GetString(7), TargetUser = r.IsDBNull(8) ? null : r.GetString(8),
                MachineName = r.IsDBNull(9) ? null : r.GetString(9), EventCount = r.GetInt32(10),
                FirstSeenUtc = ParseIsoUtc(r.GetString(11)), LastSeenUtc = ParseIsoUtc(r.GetString(12)),
                CreatedAtUtc = ParseIsoUtc(r.GetString(13)), UpdatedAtUtc = ParseIsoUtc(r.GetString(14)),
                AnalystNote = r.IsDBNull(15) ? null : r.GetString(15)
            };
        }

        public async Task<bool> UpdateAlertStatusAsync(long alertId, string status, string note, CancellationToken ct = default(CancellationToken))
        {
            var allowed = new[] { "Open", "Investigating", "Resolved", "FalsePositive" };
            if (!allowed.Any(a => a.Equals(status, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException("Geçersiz alarm durumu.");

            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = "UPDATE SecurityAlerts SET Status = @Status, AnalystNote = COALESCE(@Note, AnalystNote), UpdatedAtUtc = @Now WHERE AlertId = @Id;";
                    cmd.Parameters.AddWithValue("@Id", alertId);
                    cmd.Parameters.AddWithValue("@Status", status);
                    cmd.Parameters.AddWithValue("@Note", DbVal(note));
                    cmd.Parameters.AddWithValue("@Now", ToIsoUtc(DateTime.UtcNow));
                    return await cmd.ExecuteNonQueryAsync(ct) > 0;
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task<List<DetectionRule>> GetRulesAsync(CancellationToken ct = default(CancellationToken))
        {
            var list = new List<DetectionRule>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT RuleId, RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled, UpdatedAtUtc FROM DetectionRules ORDER BY RuleId ASC;";
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                    {
                        list.Add(new DetectionRule
                        {
                            RuleId = r.GetInt32(0), RuleCode = r.GetString(1), RuleName = r.GetString(2),
                            Description = r.IsDBNull(3) ? null : r.GetString(3), TargetEventId = r.GetInt32(4),
                            ThresholdCount = r.GetInt32(5), WindowMinutes = r.GetInt32(6), CooldownMinutes = r.GetInt32(7),
                            Severity = r.GetString(8), IsEnabled = r.GetInt32(9) == 1, UpdatedAtUtc = ParseIsoUtc(r.GetString(10))
                        });
                    }
                }
            }
            return list;
        }

        public async Task<bool> UpdateRuleAsync(int ruleId, UpdateRuleRequest req, CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    string sev = (req.Severity == "Medium" || req.Severity == "High" || req.Severity == "Critical") ? req.Severity : "High";
                    cmd.CommandText = "UPDATE DetectionRules SET ThresholdCount = @Th, WindowMinutes = @Win, CooldownMinutes = @Cd, Severity = @Sev, IsEnabled = @En, UpdatedAtUtc = @Now WHERE RuleId = @Id;";
                    cmd.Parameters.AddWithValue("@Id", ruleId);
                    cmd.Parameters.AddWithValue("@Th", Clamp(req.ThresholdCount, 1, 1000));
                    cmd.Parameters.AddWithValue("@Win", Clamp(req.WindowMinutes, 1, 1440));
                    cmd.Parameters.AddWithValue("@Cd", Clamp(req.CooldownMinutes, 1, 1440));
                    cmd.Parameters.AddWithValue("@Sev", sev);
                    cmd.Parameters.AddWithValue("@En", req.IsEnabled ? 1 : 0);
                    cmd.Parameters.AddWithValue("@Now", ToIsoUtc(DateTime.UtcNow));
                    return await cmd.ExecuteNonQueryAsync(ct) > 0;
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task<CollectorChannelState> GetCollectorStateAsync(string channel, CancellationToken ct = default(CancellationToken))
        {
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT LogChannel, LastEventRecordId, LastSyncUtc, LastStatus, EventsCollected FROM CollectorState WHERE LogChannel = @Channel;";
                cmd.Parameters.AddWithValue("@Channel", channel);
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    if (await r.ReadAsync(ct))
                        return new CollectorChannelState { LogChannel = r.GetString(0), LastEventRecordId = r.GetInt64(1), LastSyncUtc = r.IsDBNull(2) ? (DateTime?)null : ParseIsoUtc(r.GetString(2)), LastStatus = r.IsDBNull(3) ? null : r.GetString(3), EventsCollected = r.GetInt64(4) };
                }
            }
            return null;
        }

        public async Task<List<CollectorChannelState>> GetAllCollectorStatesAsync(CancellationToken ct = default(CancellationToken))
        {
            var list = new List<CollectorChannelState>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT LogChannel, LastEventRecordId, LastSyncUtc, LastStatus, EventsCollected FROM CollectorState ORDER BY LogChannel;";
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(new CollectorChannelState { LogChannel = r.GetString(0), LastEventRecordId = r.GetInt64(1), LastSyncUtc = r.IsDBNull(2) ? (DateTime?)null : ParseIsoUtc(r.GetString(2)), LastStatus = r.IsDBNull(3) ? null : r.GetString(3), EventsCollected = r.GetInt64(4) });
                }
            }
            return list;
        }

        public async Task UpsertCollectorStateAsync(string channel, long lastRecordId, string status, int newlyCollected, CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = @"
INSERT INTO CollectorState (LogChannel, LastEventRecordId, LastSyncUtc, LastStatus, EventsCollected)
VALUES (@Channel, @LastRec, @Now, @Status, @Newly)
ON CONFLICT(LogChannel) DO UPDATE SET
    LastEventRecordId = CASE WHEN excluded.LastEventRecordId > CollectorState.LastEventRecordId THEN excluded.LastEventRecordId ELSE CollectorState.LastEventRecordId END,
    LastSyncUtc = excluded.LastSyncUtc,
    LastStatus = excluded.LastStatus,
    EventsCollected = CollectorState.EventsCollected + excluded.EventsCollected;";
                    cmd.Parameters.AddWithValue("@Channel", channel);
                    cmd.Parameters.AddWithValue("@LastRec", lastRecordId);
                    cmd.Parameters.AddWithValue("@Now", ToIsoUtc(DateTime.UtcNow));
                    cmd.Parameters.AddWithValue("@Status", status);
                    cmd.Parameters.AddWithValue("@Newly", newlyCollected);
                    await cmd.ExecuteNonQueryAsync(ct);
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task<List<BlockedIpRecord>> GetBlockedIpsAsync(bool activeOnly = false, CancellationToken ct = default(CancellationToken))
        {
            var list = new List<BlockedIpRecord>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = activeOnly
                    ? "SELECT BlockId, IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc, UnblockedAtUtc FROM BlockedIps WHERE IsActive = 1 ORDER BY BlockedAtUtc DESC;"
                    : "SELECT BlockId, IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc, UnblockedAtUtc FROM BlockedIps ORDER BY IsActive DESC, BlockedAtUtc DESC LIMIT 100;";
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(new BlockedIpRecord { BlockId = r.GetInt64(0), IpAddress = r.GetString(1), Reason = r.GetString(2), Mode = r.GetString(3), FirewallRuleName = r.GetString(4), IsActive = r.GetInt32(5) == 1, BlockedAtUtc = ParseIsoUtc(r.GetString(6)), ExpiresAtUtc = r.IsDBNull(7) ? (DateTime?)null : ParseIsoUtc(r.GetString(7)), UnblockedAtUtc = r.IsDBNull(8) ? (DateTime?)null : ParseIsoUtc(r.GetString(8)) });
                }
            }
            return list;
        }

        public async Task<List<BlockedIpRecord>> GetExpiredBlockedIpsAsync(CancellationToken ct = default(CancellationToken))
        {
            var list = new List<BlockedIpRecord>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT BlockId, IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc FROM BlockedIps WHERE IsActive = 1 AND ExpiresAtUtc IS NOT NULL AND ExpiresAtUtc <= @Now;";
                cmd.Parameters.AddWithValue("@Now", ToIsoUtc(DateTime.UtcNow));
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(new BlockedIpRecord { BlockId = r.GetInt64(0), IpAddress = r.GetString(1), Reason = r.GetString(2), Mode = r.GetString(3), FirewallRuleName = r.GetString(4), IsActive = true, BlockedAtUtc = ParseIsoUtc(r.GetString(6)), ExpiresAtUtc = r.IsDBNull(7) ? (DateTime?)null : ParseIsoUtc(r.GetString(7)) });
                }
            }
            return list;
        }

        public async Task<bool> IsIpBlockedAsync(string ipAddress, CancellationToken ct = default(CancellationToken))
        {
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT COUNT(*) FROM BlockedIps WHERE IpAddress = @Ip AND IsActive = 1;";
                cmd.Parameters.AddWithValue("@Ip", ipAddress);
                return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct)) > 0;
            }
        }

        public async Task<BlockedIpRecord> AddBlockedIpAsync(string ipAddress, string reason, string mode, string ruleName, DateTime? expiresAtUtc, CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                var now = DateTime.UtcNow;
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = "INSERT INTO BlockedIps (IpAddress, Reason, Mode, FirewallRuleName, IsActive, BlockedAtUtc, ExpiresAtUtc) VALUES (@Ip, @Reason, @Mode, @Rule, 1, @Now, @Exp); SELECT last_insert_rowid();";
                    cmd.Parameters.AddWithValue("@Ip", ipAddress);
                    cmd.Parameters.AddWithValue("@Reason", reason);
                    cmd.Parameters.AddWithValue("@Mode", mode);
                    cmd.Parameters.AddWithValue("@Rule", ruleName);
                    cmd.Parameters.AddWithValue("@Now", ToIsoUtc(now));
                    cmd.Parameters.AddWithValue("@Exp", expiresAtUtc.HasValue ? (object)ToIsoUtc(expiresAtUtc.Value) : DBNull.Value);
                    long id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
                    return new BlockedIpRecord { BlockId = id, IpAddress = ipAddress, Reason = reason, Mode = mode, FirewallRuleName = ruleName, IsActive = true, BlockedAtUtc = now, ExpiresAtUtc = expiresAtUtc };
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task<bool> MarkIpUnblockedAsync(string ipAddress, CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = "UPDATE BlockedIps SET IsActive = 0, UnblockedAtUtc = @Now WHERE IpAddress = @Ip AND IsActive = 1;";
                    cmd.Parameters.AddWithValue("@Ip", ipAddress);
                    cmd.Parameters.AddWithValue("@Now", ToIsoUtc(DateTime.UtcNow));
                    return await cmd.ExecuteNonQueryAsync(ct) > 0;
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task<List<WhitelistIpRecord>> GetWhitelistAsync(CancellationToken ct = default(CancellationToken))
        {
            var list = new List<WhitelistIpRecord>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT WhitelistId, IpOrCidr, Label, AddedAtUtc FROM IpWhitelist ORDER BY WhitelistId ASC;";
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(new WhitelistIpRecord { WhitelistId = r.GetInt64(0), IpOrCidr = r.GetString(1), Label = r.GetString(2), AddedAtUtc = ParseIsoUtc(r.GetString(3)) });
                }
            }
            return list;
        }

        public async Task<WhitelistIpRecord> AddWhitelistAsync(string ipOrCidr, string label, CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                var now = DateTime.UtcNow;
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = "INSERT INTO IpWhitelist (IpOrCidr, Label, AddedAtUtc) VALUES (@Ip, @Label, @Now) ON CONFLICT(IpOrCidr) DO UPDATE SET Label = excluded.Label; SELECT WhitelistId FROM IpWhitelist WHERE IpOrCidr = @Ip;";
                    cmd.Parameters.AddWithValue("@Ip", ipOrCidr);
                    cmd.Parameters.AddWithValue("@Label", label);
                    cmd.Parameters.AddWithValue("@Now", ToIsoUtc(now));
                    long id = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
                    return new WhitelistIpRecord { WhitelistId = id, IpOrCidr = ipOrCidr, Label = label, AddedAtUtc = now };
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task<bool> RemoveWhitelistAsync(long whitelistId, CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = "DELETE FROM IpWhitelist WHERE WhitelistId = @Id AND IpOrCidr <> '127.0.0.1';";
                    cmd.Parameters.AddWithValue("@Id", whitelistId);
                    return await cmd.ExecuteNonQueryAsync(ct) > 0;
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task<SoarSettings> GetSoarSettingsAsync(CancellationToken ct = default(CancellationToken))
        {
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT DiscordWebhookUrl, TelegramBotToken, TelegramChatId, AutoNotifyCriticalAndHigh, AutoBlockFirewallEnabled, FirewallSimulationMode, DefaultBanDurationMinutes, AbuseIpDbApiKey, VirusTotalApiKey, WatchFolderPath, UpdatedAtUtc FROM SoarSettings WHERE SettingsId = 1;";
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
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
                            WatchFolderPath = r.IsDBNull(9) ? AppConfigHelper.GetDefaultWatchFolderPath() : r.GetString(9),
                            UpdatedAtUtc = ParseIsoUtc(r.GetString(10))
                        };
                    }
                }
            }
            return new SoarSettings { WatchFolderPath = AppConfigHelper.GetDefaultWatchFolderPath() };
        }

        public async Task SaveSoarSettingsAsync(SoarSettings s, CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = "UPDATE SoarSettings SET DiscordWebhookUrl = @Discord, TelegramBotToken = @TgToken, TelegramChatId = @TgChat, AutoNotifyCriticalAndHigh = @AutoNotify, AutoBlockFirewallEnabled = @AutoBlock, FirewallSimulationMode = @SimMode, DefaultBanDurationMinutes = @BanMin, AbuseIpDbApiKey = @Abuse, VirusTotalApiKey = @Vt, WatchFolderPath = @Watch, UpdatedAtUtc = @Now WHERE SettingsId = 1;";
                    cmd.Parameters.AddWithValue("@Discord", DbVal(s.DiscordWebhookUrl));
                    cmd.Parameters.AddWithValue("@TgToken", DbVal(s.TelegramBotToken));
                    cmd.Parameters.AddWithValue("@TgChat", DbVal(s.TelegramChatId));
                    cmd.Parameters.AddWithValue("@AutoNotify", s.AutoNotifyCriticalAndHigh ? 1 : 0);
                    cmd.Parameters.AddWithValue("@AutoBlock", s.AutoBlockFirewallEnabled ? 1 : 0);
                    cmd.Parameters.AddWithValue("@SimMode", s.FirewallSimulationMode ? 1 : 0);
                    cmd.Parameters.AddWithValue("@BanMin", Clamp(s.DefaultBanDurationMinutes, 0, 43200));
                    cmd.Parameters.AddWithValue("@Abuse", DbVal(s.AbuseIpDbApiKey));
                    cmd.Parameters.AddWithValue("@Vt", DbVal(s.VirusTotalApiKey));
                    cmd.Parameters.AddWithValue("@Watch", DbVal(s.WatchFolderPath));
                    cmd.Parameters.AddWithValue("@Now", ToIsoUtc(DateTime.UtcNow));
                    await cmd.ExecuteNonQueryAsync(ct);
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task AddSoarActionLogAsync(string actionType, string target, string result, string details, CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = "INSERT INTO SoarActionLogs (ActionType, Target, Result, Details, ExecutedAtUtc) VALUES (@Type, @Target, @Res, @Det, @Now);";
                    cmd.Parameters.AddWithValue("@Type", actionType);
                    cmd.Parameters.AddWithValue("@Target", target);
                    cmd.Parameters.AddWithValue("@Res", result);
                    cmd.Parameters.AddWithValue("@Det", details);
                    cmd.Parameters.AddWithValue("@Now", ToIsoUtc(DateTime.UtcNow));
                    await cmd.ExecuteNonQueryAsync(ct);
                }
            }
            finally { _writeLock.Release(); }
        }

        public async Task<List<SoarActionLog>> GetSoarActionLogsAsync(int top = 50, CancellationToken ct = default(CancellationToken))
        {
            var list = new List<SoarActionLog>();
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT ActionId, ActionType, Target, Result, Details, ExecutedAtUtc FROM SoarActionLogs ORDER BY ActionId DESC LIMIT @Top;";
                cmd.Parameters.AddWithValue("@Top", Clamp(top, 1, 200));
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    while (await r.ReadAsync(ct))
                        list.Add(new SoarActionLog { ActionId = r.GetInt64(0), ActionType = r.GetString(1), Target = r.GetString(2), Result = r.GetString(3), Details = r.GetString(4), ExecutedAtUtc = ParseIsoUtc(r.GetString(5)) });
                }
            }
            return list;
        }

        public async Task<ThreatIntelResult> GetCachedThreatIntelAsync(string ipAddress, TimeSpan maxAge, CancellationToken ct = default(CancellationToken))
        {
            using (var conn = await OpenAsync(ct))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT IpAddress, IsPrivateNetwork, Country, CountryCode, City, Isp, IsProxyOrVpn, IsHosting, AbuseConfidenceScore, AbuseTotalReports, VirusTotalMalicious, VirusTotalSuspicious, RiskVerdict, Summary, CheckedAtUtc FROM ThreatIntelCache WHERE IpAddress = @Ip;";
                cmd.Parameters.AddWithValue("@Ip", ipAddress);
                using (var r = await cmd.ExecuteReaderAsync(ct))
                {
                    if (await r.ReadAsync(ct))
                    {
                        var checkedAt = ParseIsoUtc(r.GetString(14));
                        if (DateTime.UtcNow - checkedAt > maxAge) return null;
                        return new ThreatIntelResult
                        {
                            IpAddress = r.GetString(0), IsPrivateNetwork = r.GetInt32(1) == 1,
                            Country = r.IsDBNull(2) ? null : r.GetString(2), CountryCode = r.IsDBNull(3) ? null : r.GetString(3),
                            City = r.IsDBNull(4) ? null : r.GetString(4), Isp = r.IsDBNull(5) ? null : r.GetString(5),
                            IsProxyOrVpn = r.GetInt32(6) == 1, IsHosting = r.GetInt32(7) == 1,
                            AbuseConfidenceScore = r.IsDBNull(8) ? (int?)null : r.GetInt32(8), AbuseTotalReports = r.IsDBNull(9) ? (int?)null : r.GetInt32(9),
                            VirusTotalMalicious = r.IsDBNull(10) ? (int?)null : r.GetInt32(10), VirusTotalSuspicious = r.IsDBNull(11) ? (int?)null : r.GetInt32(11),
                            RiskVerdict = r.GetString(12), Summary = r.GetString(13), CheckedAtUtc = checkedAt, FromCache = true
                        };
                    }
                }
            }
            return null;
        }

        public async Task SaveThreatIntelCacheAsync(ThreatIntelResult intel, CancellationToken ct = default(CancellationToken))
        {
            await _writeLock.WaitAsync(ct);
            try
            {
                using (var conn = await OpenAsync(ct))
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = @"
INSERT INTO ThreatIntelCache (IpAddress, IsPrivateNetwork, Country, CountryCode, City, Isp, IsProxyOrVpn, IsHosting, AbuseConfidenceScore, AbuseTotalReports, VirusTotalMalicious, VirusTotalSuspicious, RiskVerdict, Summary, CheckedAtUtc)
VALUES (@Ip, @Priv, @Country, @CC, @City, @Isp, @Proxy, @Host, @AbuseS, @AbuseR, @VtM, @VtS, @Verdict, @Sum, @Now)
ON CONFLICT(IpAddress) DO UPDATE SET
    IsPrivateNetwork = excluded.IsPrivateNetwork, Country = excluded.Country, CountryCode = excluded.CountryCode, City = excluded.City, Isp = excluded.Isp,
    IsProxyOrVpn = excluded.IsProxyOrVpn, IsHosting = excluded.IsHosting, AbuseConfidenceScore = excluded.AbuseConfidenceScore, AbuseTotalReports = excluded.AbuseTotalReports,
    VirusTotalMalicious = excluded.VirusTotalMalicious, VirusTotalSuspicious = excluded.VirusTotalSuspicious, RiskVerdict = excluded.RiskVerdict, Summary = excluded.Summary, CheckedAtUtc = excluded.CheckedAtUtc;";
                    cmd.Parameters.AddWithValue("@Ip", intel.IpAddress);
                    cmd.Parameters.AddWithValue("@Priv", intel.IsPrivateNetwork ? 1 : 0);
                    cmd.Parameters.AddWithValue("@Country", DbVal(intel.Country));
                    cmd.Parameters.AddWithValue("@CC", DbVal(intel.CountryCode));
                    cmd.Parameters.AddWithValue("@City", DbVal(intel.City));
                    cmd.Parameters.AddWithValue("@Isp", DbVal(intel.Isp));
                    cmd.Parameters.AddWithValue("@Proxy", intel.IsProxyOrVpn ? 1 : 0);
                    cmd.Parameters.AddWithValue("@Host", intel.IsHosting ? 1 : 0);
                    cmd.Parameters.AddWithValue("@AbuseS", DbVal(intel.AbuseConfidenceScore));
                    cmd.Parameters.AddWithValue("@AbuseR", DbVal(intel.AbuseTotalReports));
                    cmd.Parameters.AddWithValue("@VtM", DbVal(intel.VirusTotalMalicious));
                    cmd.Parameters.AddWithValue("@VtS", DbVal(intel.VirusTotalSuspicious));
                    cmd.Parameters.AddWithValue("@Verdict", intel.RiskVerdict);
                    cmd.Parameters.AddWithValue("@Sum", intel.Summary);
                    cmd.Parameters.AddWithValue("@Now", ToIsoUtc(intel.CheckedAtUtc));
                    await cmd.ExecuteNonQueryAsync(ct);
                }
            }
            finally { _writeLock.Release(); }
        }

        private static object DbVal(object v) { return v ?? DBNull.Value; }
        private static int Clamp(int v, int min, int max) { return v < min ? min : (v > max ? max : v); }
        private static string ToIsoUtc(DateTime dt)
        {
            var utc = dt.Kind == DateTimeKind.Utc ? dt : dt.ToUniversalTime();
            return utc.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
        }
        private static DateTime ParseIsoUtc(string value)
        {
            return DateTime.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
        }
    }
}
