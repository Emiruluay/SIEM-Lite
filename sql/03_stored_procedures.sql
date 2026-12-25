-- ============================================================================
-- SIEM Lite - Güvenlik Logları Analiz Sistemi (Geliştirici: Emir Uluay)
-- 03_stored_procedures.sql : T-SQL Akıllı Korelasyon & Kural Motoru
-- ============================================================================

USE SiemLiteDb;
GO

-- 1. sp_DetectBruteForce (Varsayılan: 1 dakikada 5+ adet Event 4625)
CREATE OR ALTER PROCEDURE dbo.sp_DetectBruteForce
    @TriggeredCount INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @TriggeredCount = 0;

    DECLARE @Threshold INT, @WindowMinutes INT, @CooldownMinutes INT, @Severity NVARCHAR(20), @IsEnabled BIT;
    SELECT @Threshold = ThresholdCount, @WindowMinutes = WindowMinutes, @CooldownMinutes = CooldownMinutes, @Severity = Severity, @IsEnabled = IsEnabled
    FROM dbo.DetectionRules WHERE RuleCode = N'BRUTE_FORCE_IP';

    IF @IsEnabled IS NULL OR @IsEnabled = 0 RETURN;

    DECLARE @NowUtc DATETIME2(3) = SYSUTCDATETIME();
    DECLARE @WindowStartUtc DATETIME2(3) = DATEADD(MINUTE, -@WindowMinutes, @NowUtc);
    DECLARE @CooldownStartUtc DATETIME2(3) = DATEADD(MINUTE, -@CooldownMinutes, @NowUtc);

    SELECT
        ISNULL(NULLIF(SourceIp, N''), N'Yerel/Bilinmiyor') AS SourceIp,
        ISNULL(NULLIF(TargetUser, N''), N'Bilinmiyor')     AS TargetUser,
        MAX(MachineName) AS MachineName,
        COUNT(*) AS AttemptCount,
        MIN(EventTimeUtc) AS FirstSeenUtc,
        MAX(EventTimeUtc) AS LastSeenUtc
    INTO #BruteCandidates
    FROM dbo.SecurityLogs
    WHERE EventId = 4625 AND EventTimeUtc >= @WindowStartUtc
    GROUP BY ISNULL(NULLIF(SourceIp, N''), N'Yerel/Bilinmiyor'), ISNULL(NULLIF(TargetUser, N''), N'Bilinmiyor')
    HAVING COUNT(*) >= @Threshold;

    UPDATE a
    SET a.EventCount = CASE WHEN c.AttemptCount > a.EventCount THEN c.AttemptCount ELSE a.EventCount END,
        a.LastSeenUtc = CASE WHEN c.LastSeenUtc > a.LastSeenUtc THEN c.LastSeenUtc ELSE a.LastSeenUtc END,
        a.Description = CONCAT(N'Kaynak IP (', c.SourceIp, N') son ', @WindowMinutes, N' dakikada "', c.TargetUser, N'" hesabı için ', c.AttemptCount, N' adet hatalı giriş denemesi (Event 4625) gerçekleştirdi.'),
        a.UpdatedAtUtc = @NowUtc
    FROM dbo.SecurityAlerts a
    INNER JOIN #BruteCandidates c
        ON a.RuleCode = N'BRUTE_FORCE_IP'
       AND ISNULL(a.SourceIp, N'') = c.SourceIp
       AND ISNULL(a.TargetUser, N'') = c.TargetUser
       AND a.Status IN (N'Open', N'Investigating')
       AND a.LastSeenUtc >= @CooldownStartUtc
    WHERE c.AttemptCount > a.EventCount OR c.LastSeenUtc > a.LastSeenUtc;

    SET @TriggeredCount = @TriggeredCount + @@ROWCOUNT;

    INSERT INTO dbo.SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc)
    SELECT
        N'BRUTE_FORCE_IP',
        CONCAT(N'Brute-Force Tespit Edildi: ', c.SourceIp, N' -> ', c.TargetUser),
        CONCAT(N'Kaynak IP (', c.SourceIp, N') son ', @WindowMinutes, N' dakikada "', c.TargetUser, N'" hesabı için ', c.AttemptCount, N' adet hatalı giriş denemesi (Event 4625) gerçekleştirdi.'),
        CASE WHEN c.AttemptCount >= (@Threshold * 2) THEN N'Critical' ELSE @Severity END,
        N'Open', c.SourceIp, c.TargetUser, c.MachineName, c.AttemptCount, c.FirstSeenUtc, c.LastSeenUtc
    FROM #BruteCandidates c
    WHERE NOT EXISTS (
        SELECT 1 FROM dbo.SecurityAlerts a
        WHERE a.RuleCode = N'BRUTE_FORCE_IP'
          AND ISNULL(a.SourceIp, N'') = c.SourceIp
          AND ISNULL(a.TargetUser, N'') = c.TargetUser
          AND a.Status IN (N'Open', N'Investigating')
          AND a.LastSeenUtc >= @CooldownStartUtc
    );

    SET @TriggeredCount = @TriggeredCount + @@ROWCOUNT;
    DROP TABLE #BruteCandidates;
END
GO

-- 2. sp_DetectPasswordSpray
CREATE OR ALTER PROCEDURE dbo.sp_DetectPasswordSpray
    @TriggeredCount INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @TriggeredCount = 0;

    DECLARE @Threshold INT, @WindowMinutes INT, @CooldownMinutes INT, @Severity NVARCHAR(20), @IsEnabled BIT;
    SELECT @Threshold = ThresholdCount, @WindowMinutes = WindowMinutes, @CooldownMinutes = CooldownMinutes, @Severity = Severity, @IsEnabled = IsEnabled
    FROM dbo.DetectionRules WHERE RuleCode = N'PASSWORD_SPRAY';

    IF @IsEnabled IS NULL OR @IsEnabled = 0 RETURN;

    DECLARE @NowUtc DATETIME2(3) = SYSUTCDATETIME();
    DECLARE @WindowStartUtc DATETIME2(3) = DATEADD(MINUTE, -@WindowMinutes, @NowUtc);
    DECLARE @CooldownStartUtc DATETIME2(3) = DATEADD(MINUTE, -@CooldownMinutes, @NowUtc);

    SELECT SourceIp, COUNT(DISTINCT TargetUser) AS DistinctUsers, COUNT(*) AS AttemptCount,
           MAX(MachineName) AS MachineName, MIN(EventTimeUtc) AS FirstSeenUtc, MAX(EventTimeUtc) AS LastSeenUtc
    INTO #SprayCandidates
    FROM dbo.SecurityLogs
    WHERE EventId = 4625 AND SourceIp IS NOT NULL AND TargetUser IS NOT NULL AND EventTimeUtc >= @WindowStartUtc
    GROUP BY SourceIp
    HAVING COUNT(DISTINCT TargetUser) >= @Threshold;

    UPDATE a
    SET a.EventCount = c.AttemptCount, a.LastSeenUtc = c.LastSeenUtc,
        a.Description = CONCAT(N'Kaynak IP (', c.SourceIp, N') son ', @WindowMinutes, N' dakikada ', c.DistinctUsers, N' farklı kullanıcı hesabına toplam ', c.AttemptCount, N' hatalı giriş denemesi yaptı.'),
        a.UpdatedAtUtc = @NowUtc
    FROM dbo.SecurityAlerts a
    INNER JOIN #SprayCandidates c
        ON a.RuleCode = N'PASSWORD_SPRAY' AND a.SourceIp = c.SourceIp
       AND a.Status IN (N'Open', N'Investigating') AND a.LastSeenUtc >= @CooldownStartUtc
    WHERE c.AttemptCount > a.EventCount OR c.LastSeenUtc > a.LastSeenUtc;

    SET @TriggeredCount = @TriggeredCount + @@ROWCOUNT;

    INSERT INTO dbo.SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc)
    SELECT N'PASSWORD_SPRAY',
           CONCAT(N'Password Spraying Şüphesi: ', c.SourceIp, N' (', c.DistinctUsers, N' hesap)'),
           CONCAT(N'Kaynak IP (', c.SourceIp, N') son ', @WindowMinutes, N' dakikada ', c.DistinctUsers, N' farklı kullanıcı hesabına toplam ', c.AttemptCount, N' hatalı giriş denemesi yaptı.'),
           @Severity, N'Open', c.SourceIp, CONCAT(c.DistinctUsers, N' farklı hesap'), c.MachineName, c.AttemptCount, c.FirstSeenUtc, c.LastSeenUtc
    FROM #SprayCandidates c
    WHERE NOT EXISTS (
        SELECT 1 FROM dbo.SecurityAlerts a
        WHERE a.RuleCode = N'PASSWORD_SPRAY' AND a.SourceIp = c.SourceIp
          AND a.Status IN (N'Open', N'Investigating') AND a.LastSeenUtc >= @CooldownStartUtc
    );

    SET @TriggeredCount = @TriggeredCount + @@ROWCOUNT;
    DROP TABLE #SprayCandidates;
END
GO

-- 3. sp_DetectBruteForceThenSuccess
CREATE OR ALTER PROCEDURE dbo.sp_DetectBruteForceThenSuccess
    @TriggeredCount INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @TriggeredCount = 0;

    DECLARE @Threshold INT, @WindowMinutes INT, @CooldownMinutes INT, @IsEnabled BIT;
    SELECT @Threshold = ThresholdCount, @WindowMinutes = WindowMinutes, @CooldownMinutes = CooldownMinutes, @IsEnabled = IsEnabled
    FROM dbo.DetectionRules WHERE RuleCode = N'BRUTE_FORCE_SUCCESS';

    IF @IsEnabled IS NULL OR @IsEnabled = 0 RETURN;

    DECLARE @NowUtc DATETIME2(3) = SYSUTCDATETIME();
    DECLARE @WindowStartUtc DATETIME2(3) = DATEADD(MINUTE, -@WindowMinutes, @NowUtc);
    DECLARE @CooldownStartUtc DATETIME2(3) = DATEADD(MINUTE, -@CooldownMinutes, @NowUtc);

    ;WITH FailedByIp AS (
        SELECT SourceIp, COUNT(*) AS FailCount, MIN(EventTimeUtc) AS FirstFailUtc
        FROM dbo.SecurityLogs
        WHERE EventId = 4625 AND SourceIp IS NOT NULL AND EventTimeUtc >= @WindowStartUtc
        GROUP BY SourceIp HAVING COUNT(*) >= @Threshold
    ),
    SuccessAfterFail AS (
        SELECT s.SourceIp, ISNULL(s.TargetUser, N'Bilinmiyor') AS TargetUser, MAX(s.MachineName) AS MachineName,
               f.FailCount, f.FirstFailUtc, MAX(s.EventTimeUtc) AS SuccessUtc
        FROM dbo.SecurityLogs s
        INNER JOIN FailedByIp f ON f.SourceIp = s.SourceIp
        WHERE s.EventId = 4624 AND s.EventTimeUtc >= f.FirstFailUtc AND s.EventTimeUtc >= @WindowStartUtc
        GROUP BY s.SourceIp, ISNULL(s.TargetUser, N'Bilinmiyor'), f.FailCount, f.FirstFailUtc
    )
    INSERT INTO dbo.SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc)
    SELECT N'BRUTE_FORCE_SUCCESS',
           CONCAT(N'KRİTİK: Brute-Force Sonrası Başarılı Giriş (', c.SourceIp, N')'),
           CONCAT(N'Kaynak IP (', c.SourceIp, N') ', c.FailCount, N' adet başarısız giriş denemesinin ardından "', c.TargetUser, N'" hesabına BAŞARILI oturum açtı (Event 4624)!'),
           N'Critical', N'Open', c.SourceIp, c.TargetUser, c.MachineName, c.FailCount + 1, c.FirstFailUtc, c.SuccessUtc
    FROM SuccessAfterFail c
    WHERE NOT EXISTS (
        SELECT 1 FROM dbo.SecurityAlerts a
        WHERE a.RuleCode = N'BRUTE_FORCE_SUCCESS' AND a.SourceIp = c.SourceIp
          AND ISNULL(a.TargetUser, N'') = c.TargetUser AND a.Status IN (N'Open', N'Investigating')
          AND a.LastSeenUtc >= @CooldownStartUtc
    );

    SET @TriggeredCount = @@ROWCOUNT;
END
GO

-- 4. sp_DetectAfterHoursAccess (Gece 02:00 - 06:00 arası kritik erişim / admin girişi)
CREATE OR ALTER PROCEDURE dbo.sp_DetectAfterHoursAccess
    @LocalOffsetMinutes INT = 180,
    @TriggeredCount INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @TriggeredCount = 0;

    DECLARE @Threshold INT, @WindowMinutes INT, @CooldownMinutes INT, @Severity NVARCHAR(20), @IsEnabled BIT;
    SELECT @Threshold = ThresholdCount, @WindowMinutes = WindowMinutes, @CooldownMinutes = CooldownMinutes, @Severity = Severity, @IsEnabled = IsEnabled
    FROM dbo.DetectionRules WHERE RuleCode = N'AFTER_HOURS_ACCESS';

    IF @IsEnabled IS NULL OR @IsEnabled = 0 RETURN;

    DECLARE @NowUtc DATETIME2(3) = SYSUTCDATETIME();
    DECLARE @WindowStartUtc DATETIME2(3) = DATEADD(MINUTE, -@WindowMinutes, @NowUtc);
    DECLARE @CooldownStartUtc DATETIME2(3) = DATEADD(MINUTE, -@CooldownMinutes, @NowUtc);

    SELECT
        ISNULL(NULLIF(SourceIp, N''), N'Yerel') AS SourceIp,
        ISNULL(NULLIF(TargetUser, N''), N'Admin/Sistem') AS TargetUser,
        MAX(MachineName) AS MachineName,
        COUNT(*) AS EventCount,
        MIN(EventTimeUtc) AS FirstSeenUtc,
        MAX(EventTimeUtc) AS LastSeenUtc
    INTO #AfterHours
    FROM dbo.SecurityLogs
    WHERE EventId IN (4672, 4663, 4624)
      AND EventTimeUtc >= @WindowStartUtc
      AND DATEPART(HOUR, DATEADD(MINUTE, @LocalOffsetMinutes, EventTimeUtc)) BETWEEN 2 AND 5
      AND (EventId IN (4672, 4663) OR TargetUser LIKE N'%Admin%' OR TargetUser LIKE N'%sa%')
    GROUP BY ISNULL(NULLIF(SourceIp, N''), N'Yerel'), ISNULL(NULLIF(TargetUser, N''), N'Admin/Sistem')
    HAVING COUNT(*) >= @Threshold;

    INSERT INTO dbo.SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc)
    SELECT
        N'AFTER_HOURS_ACCESS',
        CONCAT(N'Mesai Dışı Kritik Erişim (02:00-06:00): ', c.TargetUser),
        CONCAT(N'Gece mesai dışı saatlerde (02:00-06:00) "', c.TargetUser, N'" hesabı / ', c.SourceIp, N' kaynağından ', c.EventCount, N' adet kritik erişim veya yönetici oturumu tespit edildi.'),
        @Severity, N'Open', c.SourceIp, c.TargetUser, c.MachineName, c.EventCount, c.FirstSeenUtc, c.LastSeenUtc
    FROM #AfterHours c
    WHERE NOT EXISTS (
        SELECT 1 FROM dbo.SecurityAlerts a
        WHERE a.RuleCode = N'AFTER_HOURS_ACCESS'
          AND ISNULL(a.TargetUser, N'') = c.TargetUser
          AND ISNULL(a.SourceIp, N'') = c.SourceIp
          AND a.Status IN (N'Open', N'Investigating')
          AND a.LastSeenUtc >= @CooldownStartUtc
    );

    SET @TriggeredCount = @@ROWCOUNT;
    DROP TABLE #AfterHours;
END
GO

-- 5. sp_DetectPortScan (Kısa sürede çok fazla farklı porta istek atan IP)
CREATE OR ALTER PROCEDURE dbo.sp_DetectPortScan
    @TriggeredCount INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @TriggeredCount = 0;

    DECLARE @Threshold INT, @WindowMinutes INT, @CooldownMinutes INT, @Severity NVARCHAR(20), @IsEnabled BIT;
    SELECT @Threshold = ThresholdCount, @WindowMinutes = WindowMinutes, @CooldownMinutes = CooldownMinutes, @Severity = Severity, @IsEnabled = IsEnabled
    FROM dbo.DetectionRules WHERE RuleCode = N'PORT_SCAN';

    IF @IsEnabled IS NULL OR @IsEnabled = 0 RETURN;

    DECLARE @NowUtc DATETIME2(3) = SYSUTCDATETIME();
    DECLARE @WindowStartUtc DATETIME2(3) = DATEADD(MINUTE, -@WindowMinutes, @NowUtc);
    DECLARE @CooldownStartUtc DATETIME2(3) = DATEADD(MINUTE, -@CooldownMinutes, @NowUtc);

    SELECT
        SourceIp,
        COUNT(DISTINCT TargetPort) AS DistinctPorts,
        COUNT(*) AS PacketCount,
        MAX(MachineName) AS MachineName,
        MIN(EventTimeUtc) AS FirstSeenUtc,
        MAX(EventTimeUtc) AS LastSeenUtc
    INTO #PortScanCandidates
    FROM dbo.SecurityLogs
    WHERE SourceIp IS NOT NULL
      AND TargetPort IS NOT NULL
      AND EventTimeUtc >= @WindowStartUtc
    GROUP BY SourceIp
    HAVING COUNT(DISTINCT TargetPort) >= @Threshold;

    INSERT INTO dbo.SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc)
    SELECT
        N'PORT_SCAN',
        CONCAT(N'Port Taraması Tespit Edildi: ', c.SourceIp, N' (', c.DistinctPorts, N' farklı port)'),
        CONCAT(N'Kaynak IP (', c.SourceIp, N') son ', @WindowMinutes, N' dakikada ', c.DistinctPorts, N' farklı hedef porta toplam ', c.PacketCount, N' bağlantı/tarama isteği gönderdi.'),
        CASE WHEN c.DistinctPorts >= (@Threshold * 2) THEN N'Critical' ELSE @Severity END,
        N'Open', c.SourceIp, CONCAT(c.DistinctPorts, N' port'), c.MachineName, c.PacketCount, c.FirstSeenUtc, c.LastSeenUtc
    FROM #PortScanCandidates c
    WHERE NOT EXISTS (
        SELECT 1 FROM dbo.SecurityAlerts a
        WHERE a.RuleCode = N'PORT_SCAN'
          AND a.SourceIp = c.SourceIp
          AND a.Status IN (N'Open', N'Investigating')
          AND a.LastSeenUtc >= @CooldownStartUtc
    );

    SET @TriggeredCount = @@ROWCOUNT;
    DROP TABLE #PortScanCandidates;
END
GO

-- 6. sp_DetectCriticalSecurityEvents
CREATE OR ALTER PROCEDURE dbo.sp_DetectCriticalSecurityEvents
    @TriggeredCount INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @TriggeredCount = 0;

    DECLARE @WindowMinutes INT, @CooldownMinutes INT, @IsEnabled BIT;
    SELECT @WindowMinutes = WindowMinutes, @CooldownMinutes = CooldownMinutes, @IsEnabled = IsEnabled
    FROM dbo.DetectionRules WHERE RuleCode = N'ACCOUNT_LOCKOUT';

    IF @IsEnabled IS NULL OR @IsEnabled = 0 RETURN;

    DECLARE @NowUtc DATETIME2(3) = SYSUTCDATETIME();
    DECLARE @WindowStartUtc DATETIME2(3) = DATEADD(MINUTE, -@WindowMinutes, @NowUtc);
    DECLARE @CooldownStartUtc DATETIME2(3) = DATEADD(MINUTE, -@CooldownMinutes, @NowUtc);

    INSERT INTO dbo.SecurityAlerts (RuleCode, Title, Description, Severity, Status, SourceIp, TargetUser, MachineName, EventCount, FirstSeenUtc, LastSeenUtc)
    SELECT N'ACCOUNT_LOCKOUT',
           CASE WHEN l.EventId = 1102 THEN N'KRİTİK: Güvenlik Günlüğü (Audit Log) Temizlendi!'
                ELSE CONCAT(N'Hesap Kilitlendi (Event 4740): ', ISNULL(l.TargetUser, N'Bilinmiyor')) END,
           ISNULL(l.MessageSummary, CONCAT(N'Kritik güvenlik olayı tespit edildi: Event ID ', l.EventId)),
           N'Critical', N'Open', l.SourceIp, l.TargetUser, l.MachineName, COUNT(*), MIN(l.EventTimeUtc), MAX(l.EventTimeUtc)
    FROM dbo.SecurityLogs l
    WHERE l.EventId IN (4740, 1102) AND l.EventTimeUtc >= @WindowStartUtc
    GROUP BY l.EventId, l.SourceIp, l.TargetUser, l.MachineName, l.MessageSummary
    HAVING NOT EXISTS (
        SELECT 1 FROM dbo.SecurityAlerts a
        WHERE a.RuleCode = N'ACCOUNT_LOCKOUT'
          AND ISNULL(a.TargetUser, N'') = ISNULL(l.TargetUser, N'')
          AND a.Status IN (N'Open', N'Investigating')
          AND a.LastSeenUtc >= @CooldownStartUtc
    );

    SET @TriggeredCount = @@ROWCOUNT;
END
GO

-- 7. sp_RunAllDetections
CREATE OR ALTER PROCEDURE dbo.sp_RunAllDetections
    @LocalOffsetMinutes INT = 180
AS
BEGIN
    SET NOCOUNT ON;

    DECLARE @BruteForce INT = 0, @PasswordSpray INT = 0, @Compromise INT = 0,
            @CriticalEvents INT = 0, @AfterHours INT = 0, @PortScan INT = 0;

    EXEC dbo.sp_DetectBruteForce @TriggeredCount = @BruteForce OUTPUT;
    EXEC dbo.sp_DetectPasswordSpray @TriggeredCount = @PasswordSpray OUTPUT;
    EXEC dbo.sp_DetectBruteForceThenSuccess @TriggeredCount = @Compromise OUTPUT;
    EXEC dbo.sp_DetectCriticalSecurityEvents @TriggeredCount = @CriticalEvents OUTPUT;
    EXEC dbo.sp_DetectAfterHoursAccess @LocalOffsetMinutes = @LocalOffsetMinutes, @TriggeredCount = @AfterHours OUTPUT;
    EXEC dbo.sp_DetectPortScan @TriggeredCount = @PortScan OUTPUT;

    SELECT
        @BruteForce     AS BruteForceAlertsTriggered,
        @PasswordSpray  AS PasswordSprayAlertsTriggered,
        @Compromise     AS CompromiseAlertsTriggered,
        @CriticalEvents AS CriticalEventAlertsTriggered,
        @AfterHours     AS AfterHoursAlertsTriggered,
        @PortScan       AS PortScanAlertsTriggered,
        SYSUTCDATETIME() AS ExecutedAtUtc;
END
GO

-- 8. sp_SearchSecurityLogs
CREATE OR ALTER PROCEDURE dbo.sp_SearchSecurityLogs
    @Channel  NVARCHAR(50)  = NULL,
    @Severity NVARCHAR(20)  = NULL,
    @EventId  INT           = NULL,
    @Search   NVARCHAR(150) = NULL,
    @Top      INT           = 100
AS
BEGIN
    SET NOCOUNT ON;
    IF @Top IS NULL OR @Top < 1 SET @Top = 100;
    IF @Top > 500 SET @Top = 500;

    SELECT TOP (@Top)
        LogId, EventRecordId, LogChannel, EventId, LevelName, Severity,
        ProviderName, MachineName, TargetUser, TargetDomain, SourceIp,
        SourcePort, TargetPort, LogonType, FailureReason, MessageSummary,
        EventTimeUtc, IngestedAtUtc, IsSimulated
    FROM dbo.SecurityLogs
    WHERE (@Channel IS NULL OR @Channel = N'' OR LogChannel = @Channel)
      AND (@Severity IS NULL OR @Severity = N'' OR Severity = @Severity)
      AND (@EventId IS NULL OR EventId = @EventId)
      AND (@Search IS NULL OR @Search = N''
           OR SourceIp LIKE N'%' + @Search + N'%'
           OR TargetUser LIKE N'%' + @Search + N'%'
           OR MessageSummary LIKE N'%' + @Search + N'%'
           OR ProviderName LIKE N'%' + @Search + N'%')
    ORDER BY EventTimeUtc DESC, LogId DESC;
END
GO
