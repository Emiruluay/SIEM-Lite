-- ============================================================================
-- SIEM Lite - Güvenlik Logları Analiz Sistemi (Geliştirici: Emir Uluay)
-- 01_schema.sql : Veritabanı, Tablolar, SOAR / Threat Intel & İndeksler
-- ============================================================================

IF DB_ID(N'SiemLiteDb') IS NULL
BEGIN
    CREATE DATABASE SiemLiteDb;
END
GO

USE SiemLiteDb;
GO

-- 1. Toplanan Güvenlik Log Kayıtları
IF OBJECT_ID(N'dbo.SecurityLogs', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SecurityLogs
    (
        LogId            BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_SecurityLogs PRIMARY KEY,
        EventRecordId    BIGINT               NOT NULL,
        LogChannel       NVARCHAR(50)         NOT NULL,  -- Security, System, Application, FileWatcher
        EventId          INT                  NOT NULL,  -- 4625, 4624, 4672, 4663, 4740, 1102, 5157, 9001 vb.
        LevelName        NVARCHAR(30)         NOT NULL,
        Severity         NVARCHAR(20)         NOT NULL,  -- Low, Medium, High, Critical
        ProviderName     NVARCHAR(200)        NULL,
        MachineName      NVARCHAR(150)        NOT NULL,
        TargetUser       NVARCHAR(150)        NULL,
        TargetDomain     NVARCHAR(150)        NULL,
        SourceIp         NVARCHAR(64)         NULL,
        SourcePort       INT                  NULL,
        TargetPort       INT                  NULL,      -- Port taraması tespiti için hedef port
        LogonType        INT                  NULL,
        FailureReason    NVARCHAR(250)        NULL,
        MessageSummary   NVARCHAR(1000)       NULL,
        RawXml           NVARCHAR(MAX)        NULL,
        EventTimeUtc     DATETIME2(3)         NOT NULL,
        IngestedAtUtc    DATETIME2(3)         NOT NULL CONSTRAINT DF_SecurityLogs_IngestedAt DEFAULT SYSUTCDATETIME(),
        IsSimulated      BIT                  NOT NULL CONSTRAINT DF_SecurityLogs_IsSimulated DEFAULT (0)
    );

    CREATE UNIQUE NONCLUSTERED INDEX UX_SecurityLogs_Dedup
        ON dbo.SecurityLogs (MachineName, LogChannel, EventRecordId);

    CREATE NONCLUSTERED INDEX IX_SecurityLogs_BruteForce
        ON dbo.SecurityLogs (EventId, EventTimeUtc DESC, SourceIp, TargetUser)
        INCLUDE (MachineName, LogonType, Severity, TargetPort);

    CREATE NONCLUSTERED INDEX IX_SecurityLogs_Channel_Time
        ON dbo.SecurityLogs (LogChannel, EventTimeUtc DESC)
        INCLUDE (EventId, Severity, SourceIp, TargetUser, TargetPort);
END
ELSE IF COL_LENGTH(N'dbo.SecurityLogs', N'TargetPort') IS NULL
BEGIN
    ALTER TABLE dbo.SecurityLogs ADD TargetPort INT NULL;
END
GO

-- 2. Tespit Kuralları
IF OBJECT_ID(N'dbo.DetectionRules', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.DetectionRules
    (
        RuleId            INT IDENTITY(1,1) NOT NULL CONSTRAINT PK_DetectionRules PRIMARY KEY,
        RuleCode          NVARCHAR(50)      NOT NULL CONSTRAINT UQ_DetectionRules_Code UNIQUE,
        RuleName          NVARCHAR(150)     NOT NULL,
        Description       NVARCHAR(500)     NULL,
        TargetEventId     INT               NOT NULL,
        ThresholdCount    INT               NOT NULL,
        WindowMinutes     INT               NOT NULL,
        CooldownMinutes   INT               NOT NULL CONSTRAINT DF_DetectionRules_Cooldown DEFAULT (15),
        Severity          NVARCHAR(20)      NOT NULL,
        IsEnabled         BIT               NOT NULL CONSTRAINT DF_DetectionRules_IsEnabled DEFAULT (1),
        UpdatedAtUtc      DATETIME2(3)      NOT NULL CONSTRAINT DF_DetectionRules_Updated DEFAULT SYSUTCDATETIME()
    );
END
GO

IF NOT EXISTS (SELECT 1 FROM dbo.DetectionRules WHERE RuleCode = N'BRUTE_FORCE_IP')
    INSERT INTO dbo.DetectionRules (RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled)
    VALUES (N'BRUTE_FORCE_IP', N'Brute-Force Saldırısı (1 Dk / 5+ Deneme)',
            N'Aynı IP adresinden 1 dakika içinde 5 veya daha fazla başarısız oturum açma denemesi (Event ID 4625) tespit edildi.',
            4625, 5, 1, 10, N'High', 1);

IF NOT EXISTS (SELECT 1 FROM dbo.DetectionRules WHERE RuleCode = N'PASSWORD_SPRAY')
    INSERT INTO dbo.DetectionRules (RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled)
    VALUES (N'PASSWORD_SPRAY', N'Password Spraying Saldırısı',
            N'Aynı IP adresinden kısa sürede birden fazla farklı kullanıcı hesabına hatalı giriş denemesi tespit edildi.',
            4625, 3, 10, 20, N'High', 1);

IF NOT EXISTS (SELECT 1 FROM dbo.DetectionRules WHERE RuleCode = N'BRUTE_FORCE_SUCCESS')
    INSERT INTO dbo.DetectionRules (RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled)
    VALUES (N'BRUTE_FORCE_SUCCESS', N'Brute-Force Sonrası Başarılı Giriş',
            N'Çoklu hatalı giriş denemesinin ardından aynı IP adresinden başarılı oturum açma (Event ID 4624) gerçekleşti.',
            4624, 5, 10, 30, N'Critical', 1);

IF NOT EXISTS (SELECT 1 FROM dbo.DetectionRules WHERE RuleCode = N'AFTER_HOURS_ACCESS')
    INSERT INTO dbo.DetectionRules (RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled)
    VALUES (N'AFTER_HOURS_ACCESS', N'Mesai Dışı Kritik Erişim (02:00 - 06:00)',
            N'Gece 02:00 - 06:00 saatleri arasında yönetici oturumu (4672/4624) veya kritik dosya erişimi (4663) tespit edildi.',
            4672, 1, 1440, 60, N'High', 1);

IF NOT EXISTS (SELECT 1 FROM dbo.DetectionRules WHERE RuleCode = N'PORT_SCAN')
    INSERT INTO dbo.DetectionRules (RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled)
    VALUES (N'PORT_SCAN', N'Port Taraması / Anormal Ağ Trafiği',
            N'Aynı kaynak IP adresinden kısa sürede çok sayıda farklı hedef porta erişim/tarama isteği tespit edildi.',
            5157, 8, 2, 15, N'High', 1);

IF NOT EXISTS (SELECT 1 FROM dbo.DetectionRules WHERE RuleCode = N'ACCOUNT_LOCKOUT')
    INSERT INTO dbo.DetectionRules (RuleCode, RuleName, Description, TargetEventId, ThresholdCount, WindowMinutes, CooldownMinutes, Severity, IsEnabled)
    VALUES (N'ACCOUNT_LOCKOUT', N'Hesap Kilitleme / Denetim Günlüğü Temizleme',
            N'Kullanıcı hesabı kilitlendi (Event ID 4740) veya denetim günlüğü temizlendi (Event ID 1102).',
            4740, 1, 15, 15, N'Critical', 1);
GO

-- 3. Üretilen Güvenlik Alarmları
IF OBJECT_ID(N'dbo.SecurityAlerts', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SecurityAlerts
    (
        AlertId          BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_SecurityAlerts PRIMARY KEY,
        RuleCode         NVARCHAR(50)         NOT NULL,
        Title            NVARCHAR(200)        NOT NULL,
        Description      NVARCHAR(1000)       NOT NULL,
        Severity         NVARCHAR(20)         NOT NULL,
        Status           NVARCHAR(30)         NOT NULL CONSTRAINT DF_SecurityAlerts_Status DEFAULT (N'Open'),
        SourceIp         NVARCHAR(64)         NULL,
        TargetUser       NVARCHAR(150)        NULL,
        MachineName      NVARCHAR(150)        NULL,
        EventCount       INT                  NOT NULL,
        FirstSeenUtc     DATETIME2(3)         NOT NULL,
        LastSeenUtc      DATETIME2(3)         NOT NULL,
        CreatedAtUtc     DATETIME2(3)         NOT NULL CONSTRAINT DF_SecurityAlerts_Created DEFAULT SYSUTCDATETIME(),
        UpdatedAtUtc     DATETIME2(3)         NOT NULL CONSTRAINT DF_SecurityAlerts_Updated DEFAULT SYSUTCDATETIME(),
        AnalystNote      NVARCHAR(500)        NULL,
        CONSTRAINT FK_SecurityAlerts_Rules FOREIGN KEY (RuleCode) REFERENCES dbo.DetectionRules(RuleCode)
    );

    CREATE NONCLUSTERED INDEX IX_SecurityAlerts_Status_Time
        ON dbo.SecurityAlerts (Status, CreatedAtUtc DESC)
        INCLUDE (RuleCode, Severity, SourceIp, TargetUser, EventCount);
END
GO

-- 4. Toplayıcı Durumu
IF OBJECT_ID(N'dbo.CollectorState', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.CollectorState
    (
        LogChannel         NVARCHAR(50)  NOT NULL CONSTRAINT PK_CollectorState PRIMARY KEY,
        LastEventRecordId  BIGINT        NOT NULL CONSTRAINT DF_CollectorState_RecordId DEFAULT (0),
        LastSyncUtc        DATETIME2(3)  NULL,
        LastStatus         NVARCHAR(300) NULL,
        EventsCollected    BIGINT        NOT NULL CONSTRAINT DF_CollectorState_Count DEFAULT (0)
    );
END
GO

-- 5. SOAR Engellenen IP'ler (Windows Firewall / Simülasyon + Süreli Fail2Ban)
IF OBJECT_ID(N'dbo.BlockedIps', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.BlockedIps
    (
        BlockId          BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_BlockedIps PRIMARY KEY,
        IpAddress        NVARCHAR(64)         NOT NULL,
        Reason           NVARCHAR(500)        NOT NULL,
        Mode             NVARCHAR(30)         NOT NULL, -- RealFirewall | Simulation
        FirewallRuleName NVARCHAR(200)        NOT NULL,
        IsActive         BIT                  NOT NULL CONSTRAINT DF_BlockedIps_Active DEFAULT (1),
        BlockedAtUtc     DATETIME2(3)         NOT NULL CONSTRAINT DF_BlockedIps_Blocked DEFAULT SYSUTCDATETIME(),
        ExpiresAtUtc     DATETIME2(3)         NULL,
        UnblockedAtUtc   DATETIME2(3)         NULL
    );
    CREATE NONCLUSTERED INDEX IX_BlockedIps_Active ON dbo.BlockedIps (IpAddress, IsActive);
END
ELSE IF COL_LENGTH(N'dbo.BlockedIps', N'ExpiresAtUtc') IS NULL
BEGIN
    ALTER TABLE dbo.BlockedIps ADD ExpiresAtUtc DATETIME2(3) NULL;
END
GO

-- 5b. Güvenli IP Beyaz Listesi (Whitelist — tek IP veya CIDR alt ağı asla engellenmez)
IF OBJECT_ID(N'dbo.IpWhitelist', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.IpWhitelist
    (
        WhitelistId BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_IpWhitelist PRIMARY KEY,
        IpOrCidr    NVARCHAR(64)         NOT NULL CONSTRAINT UQ_IpWhitelist_Ip UNIQUE,
        Label       NVARCHAR(200)        NOT NULL,
        AddedAtUtc  DATETIME2(3)         NOT NULL CONSTRAINT DF_IpWhitelist_Added DEFAULT SYSUTCDATETIME()
    );
    INSERT INTO dbo.IpWhitelist (IpOrCidr, Label) VALUES (N'127.0.0.1', N'Yerel Makine (Sistem Koruması)');
END
GO

-- 6. SOAR & Entegrasyon Ayarları (Tek Satır)
IF OBJECT_ID(N'dbo.SoarSettings', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SoarSettings
    (
        SettingsId                INT            NOT NULL CONSTRAINT PK_SoarSettings PRIMARY KEY,
        DiscordWebhookUrl         NVARCHAR(500)  NULL,
        TelegramBotToken          NVARCHAR(250)  NULL,
        TelegramChatId            NVARCHAR(100)  NULL,
        AutoNotifyCriticalAndHigh BIT            NOT NULL DEFAULT (1),
        AutoBlockFirewallEnabled  BIT            NOT NULL DEFAULT (0),
        FirewallSimulationMode    BIT            NOT NULL DEFAULT (1),
        DefaultBanDurationMinutes INT            NOT NULL DEFAULT (30),
        AbuseIpDbApiKey           NVARCHAR(250)  NULL,
        VirusTotalApiKey          NVARCHAR(250)  NULL,
        WatchFolderPath           NVARCHAR(400)  NULL,
        UpdatedAtUtc              DATETIME2(3)   NOT NULL DEFAULT SYSUTCDATETIME()
    );
    INSERT INTO dbo.SoarSettings (SettingsId) VALUES (1);
END
ELSE IF COL_LENGTH(N'dbo.SoarSettings', N'DefaultBanDurationMinutes') IS NULL
BEGIN
    ALTER TABLE dbo.SoarSettings ADD DefaultBanDurationMinutes INT NOT NULL CONSTRAINT DF_SoarSettings_BanMin DEFAULT (30);
END
GO

-- 7. SOAR Aksiyon Denetim Günlüğü
IF OBJECT_ID(N'dbo.SoarActionLogs', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.SoarActionLogs
    (
        ActionId      BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_SoarActionLogs PRIMARY KEY,
        ActionType    NVARCHAR(50)         NOT NULL,
        Target        NVARCHAR(200)        NOT NULL,
        Result        NVARCHAR(30)         NOT NULL,
        Details       NVARCHAR(1000)       NOT NULL,
        ExecutedAtUtc DATETIME2(3)         NOT NULL CONSTRAINT DF_SoarActionLogs_Exec DEFAULT SYSUTCDATETIME()
    );
END
GO

-- 8. Tehdit İstihbaratı Önbelleği (GeoIP / AbuseIPDB / VirusTotal)
IF OBJECT_ID(N'dbo.ThreatIntelCache', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.ThreatIntelCache
    (
        IpAddress            NVARCHAR(64)  NOT NULL CONSTRAINT PK_ThreatIntelCache PRIMARY KEY,
        IsPrivateNetwork     BIT           NOT NULL DEFAULT (0),
        Country              NVARCHAR(100) NULL,
        CountryCode          NVARCHAR(10)  NULL,
        City                 NVARCHAR(100) NULL,
        Isp                  NVARCHAR(200) NULL,
        IsProxyOrVpn         BIT           NOT NULL DEFAULT (0),
        IsHosting            BIT           NOT NULL DEFAULT (0),
        AbuseConfidenceScore INT           NULL,
        AbuseTotalReports    INT           NULL,
        VirusTotalMalicious  INT           NULL,
        VirusTotalSuspicious INT           NULL,
        RiskVerdict          NVARCHAR(50)  NOT NULL,
        Summary              NVARCHAR(1000) NOT NULL,
        CheckedAtUtc         DATETIME2(3)  NOT NULL DEFAULT SYSUTCDATETIME()
    );
END
GO
