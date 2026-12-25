using System;

namespace SiemLite.VS2017.Models
{
    public sealed class SecurityLog
    {
        public long LogId { get; set; }
        public long EventRecordId { get; set; }
        public string LogChannel { get; set; }
        public int EventId { get; set; }
        public string LevelName { get; set; }
        public string Severity { get; set; }
        public string ProviderName { get; set; }
        public string MachineName { get; set; }
        public string TargetUser { get; set; }
        public string TargetDomain { get; set; }
        public string SourceIp { get; set; }
        public int? SourcePort { get; set; }
        public int? TargetPort { get; set; }
        public int? LogonType { get; set; }
        public string FailureReason { get; set; }
        public string MessageSummary { get; set; }
        public string RawXml { get; set; }
        public DateTime EventTimeUtc { get; set; }
        public DateTime IngestedAtUtc { get; set; }
        public bool IsSimulated { get; set; }

        public SecurityLog()
        {
            LogChannel = string.Empty;
            LevelName = "Information";
            Severity = "Low";
            MachineName = Environment.MachineName;
        }
    }

    public sealed class SecurityAlert
    {
        public long AlertId { get; set; }
        public string RuleCode { get; set; }
        public string RuleName { get; set; }
        public string Title { get; set; }
        public string Description { get; set; }
        public string Severity { get; set; }
        public string Status { get; set; }
        public string SourceIp { get; set; }
        public string TargetUser { get; set; }
        public string MachineName { get; set; }
        public int EventCount { get; set; }
        public DateTime FirstSeenUtc { get; set; }
        public DateTime LastSeenUtc { get; set; }
        public DateTime CreatedAtUtc { get; set; }
        public DateTime UpdatedAtUtc { get; set; }
        public string AnalystNote { get; set; }
    }

    public sealed class DetectionRule
    {
        public int RuleId { get; set; }
        public string RuleCode { get; set; }
        public string RuleName { get; set; }
        public string Description { get; set; }
        public int TargetEventId { get; set; }
        public int ThresholdCount { get; set; }
        public int WindowMinutes { get; set; }
        public int CooldownMinutes { get; set; }
        public string Severity { get; set; }
        public bool IsEnabled { get; set; }
        public DateTime UpdatedAtUtc { get; set; }
    }

    public sealed class CollectorChannelState
    {
        public string LogChannel { get; set; }
        public long LastEventRecordId { get; set; }
        public DateTime? LastSyncUtc { get; set; }
        public string LastStatus { get; set; }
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
        public string RiskLevel { get; set; }
        public int BlockedIpCount { get; set; }

        public DashboardSummary()
        {
            RiskLevel = "Düşük";
        }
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
        public string SourceIp { get; set; }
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
        public string EventLabel { get; set; }
        public int EventCount { get; set; }
        public string Severity { get; set; }
    }

    public sealed class ChannelDistributionItem
    {
        public string LogChannel { get; set; }
        public int EventCount { get; set; }
        public int HighOrCriticalCount { get; set; }
    }

    public sealed class SeverityDistributionItem
    {
        public string Severity { get; set; }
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
        public int TotalTriggered
        {
            get
            {
                return BruteForceAlertsTriggered + PasswordSprayAlertsTriggered +
                       CompromiseAlertsTriggered + CriticalEventAlertsTriggered +
                       AfterHoursAlertsTriggered + PortScanAlertsTriggered;
            }
        }
        public DateTime ExecutedAtUtc { get; set; }

        public DetectionRunResult()
        {
            ExecutedAtUtc = DateTime.UtcNow;
        }
    }

    public sealed class BlockedIpRecord
    {
        public long BlockId { get; set; }
        public string IpAddress { get; set; }
        public string Reason { get; set; }
        public string Mode { get; set; }
        public string FirewallRuleName { get; set; }
        public bool IsActive { get; set; }
        public DateTime BlockedAtUtc { get; set; }
        public DateTime? ExpiresAtUtc { get; set; }
        public DateTime? UnblockedAtUtc { get; set; }
    }

    public sealed class WhitelistIpRecord
    {
        public long WhitelistId { get; set; }
        public string IpOrCidr { get; set; }
        public string Label { get; set; }
        public DateTime AddedAtUtc { get; set; }
    }

    public sealed class AddWhitelistRequest
    {
        public string IpOrCidr { get; set; }
        public string Label { get; set; }
    }

    public sealed class SoarSettings
    {
        public string DiscordWebhookUrl { get; set; }
        public string TelegramBotToken { get; set; }
        public string TelegramChatId { get; set; }
        public bool AutoNotifyCriticalAndHigh { get; set; }
        public bool AutoBlockFirewallEnabled { get; set; }
        public bool FirewallSimulationMode { get; set; }
        public int DefaultBanDurationMinutes { get; set; }
        public string AbuseIpDbApiKey { get; set; }
        public string VirusTotalApiKey { get; set; }
        public string WatchFolderPath { get; set; }
        public DateTime UpdatedAtUtc { get; set; }

        public SoarSettings()
        {
            AutoNotifyCriticalAndHigh = true;
            FirewallSimulationMode = true;
            DefaultBanDurationMinutes = 30;
            UpdatedAtUtc = DateTime.UtcNow;
        }
    }

    public sealed class SoarActionLog
    {
        public long ActionId { get; set; }
        public string ActionType { get; set; }
        public string Target { get; set; }
        public string Result { get; set; }
        public string Details { get; set; }
        public DateTime ExecutedAtUtc { get; set; }
    }

    public sealed class ThreatIntelResult
    {
        public string IpAddress { get; set; }
        public bool IsPrivateNetwork { get; set; }
        public string Country { get; set; }
        public string CountryCode { get; set; }
        public string City { get; set; }
        public string Isp { get; set; }
        public bool IsProxyOrVpn { get; set; }
        public bool IsHosting { get; set; }
        public int? AbuseConfidenceScore { get; set; }
        public int? AbuseTotalReports { get; set; }
        public int? VirusTotalMalicious { get; set; }
        public int? VirusTotalSuspicious { get; set; }
        public string RiskVerdict { get; set; }
        public string Summary { get; set; }
        public DateTime CheckedAtUtc { get; set; }
        public bool FromCache { get; set; }

        public ThreatIntelResult()
        {
            RiskVerdict = "Bilinmiyor";
            Summary = string.Empty;
            CheckedAtUtc = DateTime.UtcNow;
        }
    }

    public sealed class UpdateAlertStatusRequest
    {
        public string Status { get; set; }
        public string AnalystNote { get; set; }
    }

    public sealed class UpdateRuleRequest
    {
        public int ThresholdCount { get; set; }
        public int WindowMinutes { get; set; }
        public int CooldownMinutes { get; set; }
        public string Severity { get; set; }
        public bool IsEnabled { get; set; }
    }

    public sealed class BlockIpRequest
    {
        public string IpAddress { get; set; }
        public string Reason { get; set; }
        public bool? ForceRealFirewall { get; set; }
        public int? DurationMinutes { get; set; }
    }

    public sealed class BruteForceSimulationRequest
    {
        public string SourceIp { get; set; }
        public string TargetUser { get; set; }
        public int AttemptCount { get; set; }
        public bool IncludeSuccessfulLoginAfter { get; set; }
        public bool IncludePasswordSpray { get; set; }
        public bool SimulateAfterHoursAccess { get; set; }
        public bool SimulatePortScan { get; set; }

        public BruteForceSimulationRequest()
        {
            AttemptCount = 8;
        }
    }
}
