using System.Text;
using System.Text.Json;
using SiemLite.Web.Data;
using SiemLite.Web.Models;

namespace SiemLite.Web.Services;

/// <summary>
/// Kritik / Yüksek güvenlik alarmlarında Discord Webhook ve Telegram Bot API üzerinden
/// anlık SOAR bildirimi gönderir.
/// </summary>
public sealed class NotificationService
{
    private readonly ISiemRepository _repository;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<NotificationService> _logger;

    public NotificationService(
        ISiemRepository repository,
        IHttpClientFactory httpClientFactory,
        ILogger<NotificationService> logger)
    {
        _repository = repository;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    public async Task NotifyAlertAsync(SecurityAlert alert, SoarSettings settings, CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(settings.DiscordWebhookUrl))
        {
            await SendDiscordAsync(settings.DiscordWebhookUrl, alert, ct);
        }

        if (!string.IsNullOrWhiteSpace(settings.TelegramBotToken) &&
            !string.IsNullOrWhiteSpace(settings.TelegramChatId))
        {
            await SendTelegramAsync(settings.TelegramBotToken, settings.TelegramChatId, alert, ct);
        }
    }

    public async Task<(bool DiscordSent, bool TelegramSent, string Message)> SendTestAsync(CancellationToken ct = default)
    {
        var settings = await _repository.GetSoarSettingsAsync(ct);
        var testAlert = new SecurityAlert
        {
            AlertId = 0,
            RuleCode = "TEST_NOTIFICATION",
            RuleName = "SOAR Bildirim Testi",
            Title = "SIEM Lite — Canlı Bildirim Bağlantı Testi",
            Description = "Bu mesaj SIEM Lite (Geliştirici: Emir Uluay) SOAR bildirim motorunun başarıyla bağlandığını doğrular.",
            Severity = "High",
            SourceIp = "185.220.101.42",
            TargetUser = "Administrator",
            MachineName = Environment.MachineName,
            EventCount = 5,
            LastSeenUtc = DateTime.UtcNow
        };

        bool discordOk = false;
        bool telegramOk = false;
        var notes = new List<string>();

        if (!string.IsNullOrWhiteSpace(settings.DiscordWebhookUrl))
        {
            discordOk = await SendDiscordAsync(settings.DiscordWebhookUrl, testAlert, ct);
            notes.Add(discordOk ? "Discord: Başarılı" : "Discord: Gönderilemedi");
        }

        if (!string.IsNullOrWhiteSpace(settings.TelegramBotToken) && !string.IsNullOrWhiteSpace(settings.TelegramChatId))
        {
            telegramOk = await SendTelegramAsync(settings.TelegramBotToken, settings.TelegramChatId, testAlert, ct);
            notes.Add(telegramOk ? "Telegram: Başarılı" : "Telegram: Gönderilemedi");
        }

        if (notes.Count == 0)
        {
            return (false, false, "Önce Discord Webhook URL veya Telegram Bot Token + Chat ID kaydedin.");
        }

        return (discordOk, telegramOk, string.Join(" | ", notes));
    }

    private async Task<bool> SendDiscordAsync(string webhookUrl, SecurityAlert alert, CancellationToken ct)
    {
        try
        {
            var client = _httpClientFactory.CreateClient("SoarHttp");
            int color = alert.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? 0xEF4444 : 0xF59E0B;

            var payload = new
            {
                username = "SIEM Lite SOAR",
                embeds = new[]
                {
                    new
                    {
                        title = $"🚨 [{alert.Severity.ToUpperInvariant()}] {alert.Title}",
                        description = alert.Description,
                        color,
                        fields = new[]
                        {
                            new { name = "Kural", value = alert.RuleCode, inline = true },
                            new { name = "Kaynak IP", value = alert.SourceIp ?? "-", inline = true },
                            new { name = "Hedef", value = alert.TargetUser ?? "-", inline = true },
                            new { name = "Olay Sayısı", value = alert.EventCount.ToString(), inline = true },
                            new { name = "Makine", value = alert.MachineName ?? Environment.MachineName, inline = true }
                        },
                        footer = new { text = "SIEM Lite — Güvenlik Logları Analiz Sistemi • Emir Uluay" },
                        timestamp = DateTime.UtcNow.ToString("O")
                    }
                }
            };

            using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var resp = await client.PostAsync(webhookUrl.Trim(), content, ct);

            bool ok = resp.IsSuccessStatusCode;
            await _repository.AddSoarActionLogAsync(
                "Discord",
                alert.SourceIp ?? alert.RuleCode,
                ok ? "Success" : "Failed",
                ok ? $"Discord bildirimi gönderildi: {alert.Title}" : $"Discord HTTP {(int)resp.StatusCode}",
                ct);
            return ok;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Discord bildirimi gönderilemedi.");
            await _repository.AddSoarActionLogAsync("Discord", alert.RuleCode, "Failed", $"Hata: {ex.Message}", ct);
            return false;
        }
    }

    private async Task<bool> SendTelegramAsync(string botToken, string chatId, SecurityAlert alert, CancellationToken ct)
    {
        try
        {
            var client = _httpClientFactory.CreateClient("SoarHttp");
            string url = $"https://api.telegram.org/bot{botToken.Trim()}/sendMessage";

            string text =
                $"🚨 SIEM Lite [{alert.Severity.ToUpperInvariant()}]\n" +
                $"Başlık: {alert.Title}\n" +
                $"Kural: {alert.RuleCode}\n" +
                $"Kaynak IP: {alert.SourceIp ?? "-"}\n" +
                $"Hedef: {alert.TargetUser ?? "-"}\n" +
                $"Olay Sayısı: {alert.EventCount}\n" +
                $"Detay: {alert.Description}\n" +
                $"— SIEM Lite (Emir Uluay)";

            var payload = new { chat_id = chatId.Trim(), text };
            using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var resp = await client.PostAsync(url, content, ct);

            bool ok = resp.IsSuccessStatusCode;
            await _repository.AddSoarActionLogAsync(
                "Telegram",
                alert.SourceIp ?? alert.RuleCode,
                ok ? "Success" : "Failed",
                ok ? $"Telegram bildirimi gönderildi: {alert.Title}" : $"Telegram HTTP {(int)resp.StatusCode}",
                ct);
            return ok;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Telegram bildirimi gönderilemedi.");
            await _repository.AddSoarActionLogAsync("Telegram", alert.RuleCode, "Failed", $"Hata: {ex.Message}", ct);
            return false;
        }
    }
}
