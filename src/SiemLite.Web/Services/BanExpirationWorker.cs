namespace SiemLite.Web.Services;

/// <summary>
/// Fail2Ban zamanlayıcı servisi: Her 20 saniyede bir süresi dolan geçici IP banlarını
/// kontrol edip Windows Güvenlik Duvarı'ndan ve veritabanından otomatik kaldırır.
/// </summary>
public sealed class BanExpirationWorker : BackgroundService
{
    private readonly FirewallService _firewall;
    private readonly ILogger<BanExpirationWorker> _logger;

    public BanExpirationWorker(FirewallService firewall, ILogger<BanExpirationWorker> logger)
    {
        _firewall = firewall;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                int unblocked = await _firewall.ProcessExpiredBansAsync(stoppingToken);
                if (unblocked > 0)
                {
                    _logger.LogInformation("Fail2Ban: Süresi dolan {Count} IP engeli otomatik kaldırıldı.", unblocked);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Otomatik ban kaldırma döngüsünde hata.");
            }

            await Task.Delay(TimeSpan.FromSeconds(20), stoppingToken);
        }
    }
}
