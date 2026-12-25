using System.Net;
using SiemLite.Web.Data;
using SiemLite.Web.Models;

namespace SiemLite.Web.Services;

/// <summary>
/// SQL kural motorunu çalıştırır ve yeni tetiklenen Kritik/Yüksek alarmlar için
/// otomatik SOAR aksiyonlarını (Discord/Telegram bildirimi + isteğe bağlı Firewall engelleme) koordine eder.
/// </summary>
public sealed class SoarOrchestratorService
{
    private readonly ISiemRepository _repository;
    private readonly NotificationService _notifications;
    private readonly FirewallService _firewall;
    private readonly ILogger<SoarOrchestratorService> _logger;

    public SoarOrchestratorService(
        ISiemRepository repository,
        NotificationService notifications,
        FirewallService firewall,
        ILogger<SoarOrchestratorService> logger)
    {
        _repository = repository;
        _notifications = notifications;
        _firewall = firewall;
        _logger = logger;
    }

    public async Task<DetectionRunResult> RunDetectionAndRespondAsync(string triggerSource, CancellationToken ct = default)
    {
        var beforeUtc = DateTime.UtcNow.AddSeconds(-1);
        var result = await _repository.RunAllDetectionsAsync(ct);

        if (result.TotalTriggered <= 0)
        {
            return result;
        }

        try
        {
            var settings = await _repository.GetSoarSettingsAsync(ct);
            var recentAlerts = await _repository.GetRecentAlertsSinceAsync(beforeUtc, ct);

            foreach (var alert in recentAlerts)
            {
                bool isHighOrCritical =
                    alert.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ||
                    alert.Severity.Equals("High", StringComparison.OrdinalIgnoreCase);

                if (settings.AutoNotifyCriticalAndHigh && isHighOrCritical)
                {
                    await _notifications.NotifyAlertAsync(alert, settings, ct);
                }

                if (settings.AutoBlockFirewallEnabled &&
                    isHighOrCritical &&
                    !string.IsNullOrWhiteSpace(alert.SourceIp) &&
                    IPAddress.TryParse(alert.SourceIp, out var ip) &&
                    !IPAddress.IsLoopback(ip))
                {
                    await _firewall.BlockIpAsync(
                        alert.SourceIp,
                        $"Otomatik SOAR engeli ({alert.RuleCode} - {triggerSource})",
                        forceRealFirewall: null,
                        durationMinutes: null,
                        ct);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SOAR otomatik yanıt adımı sırasında hata oluştu.");
        }

        return result;
    }
}
