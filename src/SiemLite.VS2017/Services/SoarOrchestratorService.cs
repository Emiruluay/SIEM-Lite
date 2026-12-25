using System;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using SiemLite.VS2017.Data;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Services
{
    public sealed class SoarOrchestratorService
    {
        private readonly ISiemRepository _repository;
        private readonly NotificationService _notifications;
        private readonly FirewallService _firewall;

        public SoarOrchestratorService(ISiemRepository repository, NotificationService notifications, FirewallService firewall)
        {
            _repository = repository;
            _notifications = notifications;
            _firewall = firewall;
        }

        public async Task<DetectionRunResult> RunDetectionAndRespondAsync(string triggerSource, CancellationToken ct = default(CancellationToken))
        {
            var beforeUtc = DateTime.UtcNow.AddSeconds(-1);
            var result = await _repository.RunAllDetectionsAsync(ct);
            if (result.TotalTriggered <= 0) return result;

            try
            {
                var settings = await _repository.GetSoarSettingsAsync(ct);
                var recent = await _repository.GetRecentAlertsSinceAsync(beforeUtc, ct);
                foreach (var alert in recent)
                {
                    bool highOrCrit = string.Equals(alert.Severity, "Critical", StringComparison.OrdinalIgnoreCase) ||
                                      string.Equals(alert.Severity, "High", StringComparison.OrdinalIgnoreCase);

                    if (settings.AutoNotifyCriticalAndHigh && highOrCrit)
                        await _notifications.NotifyAlertAsync(alert, settings, ct);

                    IPAddress parsed;
                    if (settings.AutoBlockFirewallEnabled && highOrCrit &&
                        !string.IsNullOrWhiteSpace(alert.SourceIp) &&
                        IPAddress.TryParse(alert.SourceIp, out parsed) &&
                        !IPAddress.IsLoopback(parsed))
                    {
                        await _firewall.BlockIpAsync(alert.SourceIp, "Otomatik SOAR engeli (" + alert.RuleCode + " - " + triggerSource + ")", null, null, ct);
                    }
                }
            }
            catch { }

            return result;
        }
    }
}
