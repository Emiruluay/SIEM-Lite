namespace SiemLite.Web.Models;

public sealed class SecurityLog
{
    public long LogId { get; set; }
    public long EventRecordId { get; set; }
    public string LogChannel { get; set; } = string.Empty;
    public int EventId { get; set; }
    public string LevelName { get; set; } = "Information";
    public string Severity { get; set; } = "Low";
    public string? ProviderName { get; set; }
    public string MachineName { get; set; } = Environment.MachineName;
    public string? TargetUser { get; set; }
    public string? TargetDomain { get; set; }
    public string? SourceIp { get; set; }
    public int? SourcePort { get; set; }
    public int? TargetPort { get; set; }
    public int? LogonType { get; set; }
    public string? FailureReason { get; set; }
    public string? MessageSummary { get; set; }
    public string? RawXml { get; set; }
    public DateTime EventTimeUtc { get; set; }
    public DateTime IngestedAtUtc { get; set; }
    public bool IsSimulated { get; set; }
}

public sealed class SecurityAlert
{
    public long AlertId { get; set; }
    public string RuleCode { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Severity { get; set; } = "High";
    public string Status { get; set; } = "Open";
    public string? SourceIp { get; set; }
    public string? TargetUser { get; set; }
    public string? MachineName { get; set; }
    public int EventCount { get; set; }
    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
    public string? AnalystNote { get; set; }
}

public sealed class DetectionRule
{
    public int RuleId { get; set; }
    public string RuleCode { get; set; } = string.Empty;
    public string RuleName { get; set; } = string.Empty;
    public string? Description { get; set; }
    public int TargetEventId { get; set; }
    public int ThresholdCount { get; set; }
    public int WindowMinutes { get; set; }
    public int CooldownMinutes { get; set; }
    public string Severity { get; set; } = "High";
    public bool IsEnabled { get; set; }
    public DateTime UpdatedAtUtc { get; set; }
}

public sealed class CollectorChannelState
{
    public string LogChannel { get; set; } = string.Empty;
    public long LastEventRecordId { get; set; }
    public DateTime? LastSyncUtc { get; set; }
    public string? LastStatus { get; set; }
    public long EventsCollected { get; set; }
}

public sealed class DashboardSummary
{
    public long TotalLogs { get; set; }
    public long LogsLast24Hours { get; set; }
    public long FailedLoginsLast24Hours { get; set; }
    public long OpenAlerts { get; set; }
    public long CriticalOpenAlerts { get; set; }
    public long HighOpenAlerts { get; set; }
    public long SuspiciousUniqueIps24Hours { get; set; }
    public DateTime? LastEventTimeUtc { get; set; }
    public int RiskScore { get; set; }
    public string RiskLevel { get; set; } = "Düşük";
    public int BlockedIpCount { get; set; }
}

public sealed class HourlyTrendPoint
{
    public DateTime HourBucketUtc { get; set; }
    public int TotalEvents { get; set; }
    public int FailedLogins { get; set; }
    public int HighOrCriticalEvents { get; set; }
}

public sealed class SuspiciousIpItem
{
    public string SourceIp { get; set; } = string.Empty;
    public int FailedAttempts { get; set; }
    public int DistinctTargetUsers { get; set; }
    public DateTime FirstAttemptUtc { get; set; }
    public DateTime LastAttemptUtc { get; set; }
    public int SuccessfulLogins { get; set; }
    public bool IsBlocked { get; set; }
}

public sealed class TopEventTypeItem
{
    public int EventId { get; set; }
    public string EventLabel { get; set; } = string.Empty;
    public int EventCount { get; set; }
    public string Severity { get; set; } = "Low";
}

public sealed class ChannelDistributionItem
{
    public string LogChannel { get; set; } = string.Empty;
    public int EventCount { get; set; }
    public int HighOrCriticalCount { get; set; }
}

public sealed class SeverityDistributionItem
{
    public string Severity { get; set; } = string.Empty;
    public int EventCount { get; set; }
}

public sealed class DetectionRunResult
{
    public int BruteForceAlertsTriggered { get; set; }
    public int PasswordSprayAlertsTriggered { get; set; }
    public int CompromiseAlertsTriggered { get; set; }
    public int CriticalEventAlertsTriggered { get; set; }
    public int AfterHoursAlertsTriggered { get; set; }
    public int PortScanAlertsTriggered { get; set; }
    public int TotalTriggered =>
        BruteForceAlertsTriggered +
        PasswordSprayAlertsTriggered +
        CompromiseAlertsTriggered +
        CriticalEventAlertsTriggered +
        AfterHoursAlertsTriggered +
        PortScanAlertsTriggered;
    public DateTime ExecutedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class BlockedIpRecord
{
    public long BlockId { get; set; }
    public string IpAddress { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string Mode { get; set; } = "Simulation"; // RealFirewall | Simulation
    public string FirewallRuleName { get; set; } = string.Empty;
    public bool IsActive { get; set; }
    public DateTime BlockedAtUtc { get; set; }
    public DateTime? ExpiresAtUtc { get; set; }
    public DateTime? UnblockedAtUtc { get; set; }
}

public sealed class WhitelistIpRecord
{
    public long WhitelistId { get; set; }
    public string IpOrCidr { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public DateTime AddedAtUtc { get; set; }
}

public sealed class AddWhitelistRequest
{
    public string IpOrCidr { get; set; } = string.Empty;
    public string? Label { get; set; }
}

public sealed class SoarSettings
{
    public string? DiscordWebhookUrl { get; set; }
    public string? TelegramBotToken { get; set; }
    public string? TelegramChatId { get; set; }
    public bool AutoNotifyCriticalAndHigh { get; set; } = true;
    public bool AutoBlockFirewallEnabled { get; set; } = false;
    public bool FirewallSimulationMode { get; set; } = true;
    public int DefaultBanDurationMinutes { get; set; } = 30; // 0 = Kalıcı
    public string? AbuseIpDbApiKey { get; set; }
    public string? VirusTotalApiKey { get; set; }
    public string? WatchFolderPath { get; set; }
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class SoarActionLog
{
    public long ActionId { get; set; }
    public string ActionType { get; set; } = string.Empty; // Discord, Telegram, FirewallBlock, FirewallUnblock, ThreatIntel, FileWatcher
    public string Target { get; set; } = string.Empty;
    public string Result { get; set; } = string.Empty; // Success, Failed, Simulated
    public string Details { get; set; } = string.Empty;
    public DateTime ExecutedAtUtc { get; set; }
}

public sealed class ThreatIntelResult
{
    public string IpAddress { get; set; } = string.Empty;
    public bool IsPrivateNetwork { get; set; }
    public string? Country { get; set; }
    public string? CountryCode { get; set; }
    public string? City { get; set; }
    public string? Isp { get; set; }
    public bool IsProxyOrVpn { get; set; }
    public bool IsHosting { get; set; }
    public int? AbuseConfidenceScore { get; set; }
    public int? AbuseTotalReports { get; set; }
    public int? VirusTotalMalicious { get; set; }
    public int? VirusTotalSuspicious { get; set; }
    public string RiskVerdict { get; set; } = "Bilinmiyor";
    public string Summary { get; set; } = string.Empty;
    public DateTime CheckedAtUtc { get; set; } = DateTime.UtcNow;
    public bool FromCache { get; set; }
}

public sealed class UpdateAlertStatusRequest
{
    public string Status { get; set; } = "Investigating";
    public string? AnalystNote { get; set; }
}

public sealed class UpdateRuleRequest
{
    public int ThresholdCount { get; set; }
    public int WindowMinutes { get; set; }
    public int CooldownMinutes { get; set; }
    public string Severity { get; set; } = "High";
    public bool IsEnabled { get; set; }
}

public sealed class BlockIpRequest
{
    public string IpAddress { get; set; } = string.Empty;
    public string? Reason { get; set; }
    public bool? ForceRealFirewall { get; set; }
    public int? DurationMinutes { get; set; } // 0 = Kalıcı, null = SoarSettings varsayılanı
}

public sealed class BruteForceSimulationRequest
{
    public string? SourceIp { get; set; }
    public string? TargetUser { get; set; }
    public int AttemptCount { get; set; } = 8;
    public bool IncludeSuccessfulLoginAfter { get; set; } = false;
    public bool IncludePasswordSpray { get; set; } = false;
    public bool SimulateAfterHoursAccess { get; set; } = false;
    public bool SimulatePortScan { get; set; } = false;
}
