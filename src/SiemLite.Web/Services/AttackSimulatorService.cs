using SiemLite.Web.Data;
using SiemLite.Web.Models;

namespace SiemLite.Web.Services;

/// <summary>
/// Brute-Force, Password Spraying, Brute-Force Sonrası Başarılı Giriş, Mesai Dışı Erişim (02:00-06:00)
/// ve Port Taraması senaryolarını gerçekçi formatta üreterek tüm korelasyon & SOAR akışını test eder.
/// </summary>
public sealed class AttackSimulatorService
{
    private readonly ISiemRepository _repository;
    private readonly SoarOrchestratorService _soar;
    private static long _simCounter = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    private static readonly string[] SampleIps =
    [
        "185.220.101.42",
        "91.134.188.75",
        "45.155.205.99",
        "103.27.14.118",
        "194.26.135.88"
    ];

    private static readonly string[] SampleUsers =
    [
        "Administrator",
        "sa_backup",
        "emir.admin",
        "finance_rdp",
        "svc_sql"
    ];

    public AttackSimulatorService(ISiemRepository repository, SoarOrchestratorService soar)
    {
        _repository = repository;
        _soar = soar;
    }

    public async Task<(int InsertedEvents, DetectionRunResult DetectionResult, string UsedIp, string UsedUser)>
        SimulateAsync(BruteForceSimulationRequest request, CancellationToken ct = default)
    {
        var rng = Random.Shared;
        string sourceIp = string.IsNullOrWhiteSpace(request.SourceIp)
            ? SampleIps[rng.Next(SampleIps.Length)]
            : request.SourceIp.Trim();

        string targetUser = string.IsNullOrWhiteSpace(request.TargetUser)
            ? SampleUsers[rng.Next(SampleUsers.Length)]
            : request.TargetUser.Trim();

        var now = DateTime.UtcNow;
        var logs = new List<SecurityLog>();

        if (request.SimulateAfterHoursAccess)
        {
            // Bugün yerel saat 03:15'e karşılık gelen UTC zaman damgası üret
            var localToday = DateTime.Now.Date.AddHours(3).AddMinutes(15);
            if (localToday > DateTime.Now) localToday = localToday.AddDays(-1);
            var nightUtc = localToday.ToUniversalTime();

            logs.Add(new SecurityLog
            {
                EventRecordId = Interlocked.Increment(ref _simCounter),
                LogChannel = "Security",
                EventId = 4672,
                LevelName = "AuditSuccess",
                Severity = "Medium",
                ProviderName = "Microsoft-Windows-Security-Auditing",
                MachineName = Environment.MachineName,
                TargetUser = targetUser,
                SourceIp = sourceIp,
                MessageSummary = $"[SİMÜLASYON] Mesai dışı (03:15) yönetici yetkisi atandı (Event 4672) | Kullanıcı: {targetUser} | IP: {sourceIp}",
                EventTimeUtc = nightUtc,
                IsSimulated = true
            });

            logs.Add(new SecurityLog
            {
                EventRecordId = Interlocked.Increment(ref _simCounter),
                LogChannel = "Security",
                EventId = 4663,
                LevelName = "AuditSuccess",
                Severity = "High",
                ProviderName = "Microsoft-Windows-Security-Auditing",
                MachineName = Environment.MachineName,
                TargetUser = targetUser,
                SourceIp = sourceIp,
                MessageSummary = $"[SİMÜLASYON] Mesai dışı (03:16) kritik dosya erişimi: C:\\Confidential\\Finance_2026.xlsx | Kullanıcı: {targetUser}",
                EventTimeUtc = nightUtc.AddMinutes(1),
                IsSimulated = true
            });
        }
        else if (request.SimulatePortScan)
        {
            int[] ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 8080];
            for (int i = 0; i < ports.Length; i++)
            {
                logs.Add(new SecurityLog
                {
                    EventRecordId = Interlocked.Increment(ref _simCounter),
                    LogChannel = "Security",
                    EventId = 5157,
                    LevelName = "AuditFailure",
                    Severity = "High",
                    ProviderName = "Microsoft-Windows-Security-Auditing",
                    MachineName = Environment.MachineName,
                    SourceIp = sourceIp,
                    SourcePort = rng.Next(40000, 65000),
                    TargetPort = ports[i],
                    MessageSummary = $"[SİMÜLASYON] Port taraması tespit paketi | Kaynak IP: {sourceIp} -> Hedef Port: {ports[i]}/TCP (Engellendi)",
                    EventTimeUtc = now.AddSeconds(-(ports.Length - i) * 2),
                    IsSimulated = true
                });
            }
        }
        else
        {
            int attempts = Math.Clamp(request.AttemptCount, 3, 50);
            for (int i = 0; i < attempts; i++)
            {
                string user = request.IncludePasswordSpray
                    ? SampleUsers[i % SampleUsers.Length]
                    : targetUser;

                long recId = Interlocked.Increment(ref _simCounter);
                logs.Add(new SecurityLog
                {
                    EventRecordId = recId,
                    LogChannel = "Security",
                    EventId = 4625,
                    LevelName = "AuditFailure",
                    Severity = "High",
                    ProviderName = "Microsoft-Windows-Security-Auditing",
                    MachineName = Environment.MachineName,
                    TargetUser = user,
                    TargetDomain = Environment.UserDomainName,
                    SourceIp = sourceIp,
                    SourcePort = rng.Next(41000, 65000),
                    TargetPort = 3389,
                    LogonType = 10,
                    FailureReason = "Yanlış parola (0xC000006A)",
                    MessageSummary = $"[SİMÜLASYON] Hatalı RDP oturum açma denemesi | Kullanıcı: {user} | IP: {sourceIp} | Deneme #{i + 1}",
                    EventTimeUtc = now.AddSeconds(-(attempts - i) * 3),
                    IsSimulated = true
                });
            }

            if (request.IncludeSuccessfulLoginAfter)
            {
                logs.Add(new SecurityLog
                {
                    EventRecordId = Interlocked.Increment(ref _simCounter),
                    LogChannel = "Security",
                    EventId = 4624,
                    LevelName = "AuditSuccess",
                    Severity = "Medium",
                    ProviderName = "Microsoft-Windows-Security-Auditing",
                    MachineName = Environment.MachineName,
                    TargetUser = targetUser,
                    TargetDomain = Environment.UserDomainName,
                    SourceIp = sourceIp,
                    SourcePort = rng.Next(41000, 65000),
                    TargetPort = 3389,
                    LogonType = 10,
                    MessageSummary = $"[SİMÜLASYON] Başarılı RDP oturum açma (Brute-Force sonrası!) | Kullanıcı: {targetUser} | IP: {sourceIp}",
                    EventTimeUtc = now.AddSeconds(1),
                    IsSimulated = true
                });
            }
        }

        int inserted = await _repository.InsertLogsBatchAsync(logs, ct);
        var detectionResult = await _soar.RunDetectionAndRespondAsync("AttackSimulator", ct);

        return (inserted, detectionResult, sourceIp, targetUser);
    }
}
