using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using SiemLite.VS2017.Data;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Services
{
    public sealed class AttackSimulatorService
    {
        private readonly ISiemRepository _repository;
        private readonly SoarOrchestratorService _soar;
        private static long _simCounter = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        private static readonly Random Rng = new Random();
        private static readonly string[] SampleIps = new[] { "185.220.101.42", "91.134.188.75", "45.155.205.99", "103.27.14.118", "194.26.135.88" };
        private static readonly string[] SampleUsers = new[] { "Administrator", "sa_backup", "emir.admin", "finance_rdp", "svc_sql" };

        public AttackSimulatorService(ISiemRepository repository, SoarOrchestratorService soar)
        {
            _repository = repository;
            _soar = soar;
        }

        public async Task<Tuple<int, DetectionRunResult, string, string>> SimulateAsync(BruteForceSimulationRequest req, CancellationToken ct = default(CancellationToken))
        {
            string ip;
            string user;
            lock (Rng)
            {
                ip = string.IsNullOrWhiteSpace(req.SourceIp) ? SampleIps[Rng.Next(SampleIps.Length)] : req.SourceIp.Trim();
                user = string.IsNullOrWhiteSpace(req.TargetUser) ? SampleUsers[Rng.Next(SampleUsers.Length)] : req.TargetUser.Trim();
            }

            var now = DateTime.UtcNow;
            var logs = new List<SecurityLog>();

            if (req.SimulateAfterHoursAccess)
            {
                var localNight = DateTime.Now.Date.AddHours(3).AddMinutes(15);
                if (localNight > DateTime.Now) localNight = localNight.AddDays(-1);
                var nightUtc = localNight.ToUniversalTime();

                logs.Add(new SecurityLog
                {
                    EventRecordId = Interlocked.Increment(ref _simCounter), LogChannel = "Security", EventId = 4672,
                    LevelName = "AuditSuccess", Severity = "Medium", ProviderName = "Microsoft-Windows-Security-Auditing",
                    TargetUser = user, SourceIp = ip,
                    MessageSummary = "[SİMÜLASYON] Mesai dışı (03:15) yönetici yetkisi atandı (Event 4672) | Kullanıcı: " + user,
                    EventTimeUtc = nightUtc, IsSimulated = true
                });
                logs.Add(new SecurityLog
                {
                    EventRecordId = Interlocked.Increment(ref _simCounter), LogChannel = "Security", EventId = 4663,
                    LevelName = "AuditSuccess", Severity = "High", ProviderName = "Microsoft-Windows-Security-Auditing",
                    TargetUser = user, SourceIp = ip,
                    MessageSummary = "[SİMÜLASYON] Mesai dışı (03:16) kritik dosya erişimi: C:\\Confidential\\Finance_2026.xlsx",
                    EventTimeUtc = nightUtc.AddMinutes(1), IsSimulated = true
                });
            }
            else if (req.SimulatePortScan)
            {
                int[] ports = new[] { 21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 8080 };
                for (int i = 0; i < ports.Length; i++)
                {
                    logs.Add(new SecurityLog
                    {
                        EventRecordId = Interlocked.Increment(ref _simCounter), LogChannel = "Security", EventId = 5157,
                        LevelName = "AuditFailure", Severity = "High", ProviderName = "Microsoft-Windows-Security-Auditing",
                        SourceIp = ip, SourcePort = 41000 + i, TargetPort = ports[i],
                        MessageSummary = "[SİMÜLASYON] Port taraması tespit paketi | " + ip + " -> Port " + ports[i] + "/TCP",
                        EventTimeUtc = now.AddSeconds(-(ports.Length - i) * 2), IsSimulated = true
                    });
                }
            }
            else
            {
                int attempts = req.AttemptCount < 3 ? 3 : (req.AttemptCount > 50 ? 50 : req.AttemptCount);
                for (int i = 0; i < attempts; i++)
                {
                    string u = req.IncludePasswordSpray ? SampleUsers[i % SampleUsers.Length] : user;
                    logs.Add(new SecurityLog
                    {
                        EventRecordId = Interlocked.Increment(ref _simCounter), LogChannel = "Security", EventId = 4625,
                        LevelName = "AuditFailure", Severity = "High", ProviderName = "Microsoft-Windows-Security-Auditing",
                        TargetUser = u, TargetDomain = Environment.UserDomainName, SourceIp = ip,
                        SourcePort = 42000 + i, TargetPort = 3389, LogonType = 10,
                        FailureReason = "Yanlış parola (0xC000006A)",
                        MessageSummary = "[SİMÜLASYON] Hatalı RDP giriş denemesi | Kullanıcı: " + u + " | IP: " + ip + " | Deneme #" + (i + 1),
                        EventTimeUtc = now.AddSeconds(-(attempts - i) * 3), IsSimulated = true
                    });
                }
                if (req.IncludeSuccessfulLoginAfter)
                {
                    logs.Add(new SecurityLog
                    {
                        EventRecordId = Interlocked.Increment(ref _simCounter), LogChannel = "Security", EventId = 4624,
                        LevelName = "AuditSuccess", Severity = "Medium", ProviderName = "Microsoft-Windows-Security-Auditing",
                        TargetUser = user, TargetDomain = Environment.UserDomainName, SourceIp = ip,
                        SourcePort = 43000, TargetPort = 3389, LogonType = 10,
                        MessageSummary = "[SİMÜLASYON] Başarılı RDP girişi (Brute-Force sonrası!) | Kullanıcı: " + user + " | IP: " + ip,
                        EventTimeUtc = now.AddSeconds(1), IsSimulated = true
                    });
                }
            }

            int inserted = await _repository.InsertLogsBatchAsync(logs, ct);
            var det = await _soar.RunDetectionAndRespondAsync("AttackSimulator", ct);
            return Tuple.Create(inserted, det, ip, user);
        }
    }
}
