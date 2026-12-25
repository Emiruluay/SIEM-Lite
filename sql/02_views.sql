-- ============================================================================
-- SIEM Lite - Güvenlik Logları Analiz Sistemi (Geliştirici: Emir Uluay)
-- 02_views.sql : Analitik & Yönetici (YBS) SQL View'ları
-- ============================================================================

USE SiemLiteDb;
GO

CREATE OR ALTER VIEW dbo.vw_DashboardSummary
AS
SELECT
    (SELECT COUNT_BIG(*) FROM dbo.SecurityLogs) AS TotalLogs,
    (SELECT COUNT_BIG(*) FROM dbo.SecurityLogs
      WHERE EventTimeUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME())) AS LogsLast24Hours,
    (SELECT COUNT_BIG(*) FROM dbo.SecurityLogs
      WHERE EventId = 4625
        AND EventTimeUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME())) AS FailedLoginsLast24Hours,
    (SELECT COUNT_BIG(*) FROM dbo.SecurityAlerts
      WHERE Status IN (N'Open', N'Investigating')) AS OpenAlerts,
    (SELECT COUNT_BIG(*) FROM dbo.SecurityAlerts
      WHERE Status IN (N'Open', N'Investigating') AND Severity = N'Critical') AS CriticalOpenAlerts,
    (SELECT COUNT_BIG(*) FROM dbo.SecurityAlerts
      WHERE Status IN (N'Open', N'Investigating') AND Severity = N'High') AS HighOpenAlerts,
    (SELECT COUNT(DISTINCT SourceIp) FROM dbo.SecurityLogs
      WHERE EventId = 4625
        AND SourceIp IS NOT NULL
        AND EventTimeUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME())) AS SuspiciousUniqueIps24Hours,
    (SELECT MAX(EventTimeUtc) FROM dbo.SecurityLogs) AS LastEventTimeUtc,
    (SELECT COUNT(*) FROM dbo.BlockedIps WHERE IsActive = 1) AS BlockedIpCount;
GO

CREATE OR ALTER VIEW dbo.vw_HourlyLogTrend
AS
SELECT
    DATEADD(HOUR, DATEDIFF(HOUR, 0, EventTimeUtc), 0) AS HourBucketUtc,
    COUNT(*) AS TotalEvents,
    SUM(CASE WHEN EventId = 4625 THEN 1 ELSE 0 END) AS FailedLogins,
    SUM(CASE WHEN Severity IN (N'High', N'Critical') THEN 1 ELSE 0 END) AS HighOrCriticalEvents
FROM dbo.SecurityLogs
WHERE EventTimeUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME())
GROUP BY DATEADD(HOUR, DATEDIFF(HOUR, 0, EventTimeUtc), 0);
GO

CREATE OR ALTER VIEW dbo.vw_TopSuspiciousIps
AS
SELECT
    l.SourceIp,
    SUM(CASE WHEN l.EventId = 4625 THEN 1 ELSE 0 END) AS FailedAttempts,
    COUNT(DISTINCT CASE WHEN l.EventId = 4625 THEN l.TargetUser END) AS DistinctTargetUsers,
    MIN(l.EventTimeUtc) AS FirstAttemptUtc,
    MAX(l.EventTimeUtc) AS LastAttemptUtc,
    SUM(CASE WHEN l.EventId = 4624 THEN 1 ELSE 0 END) AS SuccessfulLogins,
    CAST(CASE WHEN EXISTS (SELECT 1 FROM dbo.BlockedIps b WHERE b.IpAddress = l.SourceIp AND b.IsActive = 1) THEN 1 ELSE 0 END AS BIT) AS IsBlocked
FROM dbo.SecurityLogs l
WHERE l.SourceIp IS NOT NULL
  AND l.EventId IN (4625, 4624, 5157, 9001)
  AND l.EventTimeUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME())
GROUP BY l.SourceIp
HAVING SUM(CASE WHEN l.EventId IN (4625, 5157, 9001) THEN 1 ELSE 0 END) > 0;
GO

CREATE OR ALTER VIEW dbo.vw_TopEventTypes
AS
SELECT
    EventId,
    MAX(Severity) AS Severity,
    COUNT(*) AS EventCount
FROM dbo.SecurityLogs
WHERE EventTimeUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME())
GROUP BY EventId;
GO

CREATE OR ALTER VIEW dbo.vw_ChannelDistribution
AS
SELECT
    LogChannel,
    COUNT(*) AS EventCount,
    SUM(CASE WHEN Severity IN (N'High', N'Critical') THEN 1 ELSE 0 END) AS HighOrCriticalCount
FROM dbo.SecurityLogs
GROUP BY LogChannel;
GO

CREATE OR ALTER VIEW dbo.vw_SeverityDistribution
AS
SELECT
    Severity,
    COUNT(*) AS EventCount
FROM dbo.SecurityLogs
GROUP BY Severity;
GO

CREATE OR ALTER VIEW dbo.vw_AlertsDetail
AS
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
FROM dbo.SecurityAlerts a
INNER JOIN dbo.DetectionRules r ON r.RuleCode = a.RuleCode;
GO
