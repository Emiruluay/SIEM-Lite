using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json;
using SiemLite.VS2017.Data;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Services
{
    public sealed class NotificationService
    {
        private readonly ISiemRepository _repository;
        private readonly HttpClient _http;

        public NotificationService(ISiemRepository repository, HttpClient http)
        {
            _repository = repository;
            _http = http;
        }

        public async Task NotifyAlertAsync(SecurityAlert alert, SoarSettings settings, CancellationToken ct = default(CancellationToken))
        {
            if (!string.IsNullOrWhiteSpace(settings.DiscordWebhookUrl))
                await SendDiscordAsync(settings.DiscordWebhookUrl, alert, ct);

            if (!string.IsNullOrWhiteSpace(settings.TelegramBotToken) && !string.IsNullOrWhiteSpace(settings.TelegramChatId))
                await SendTelegramAsync(settings.TelegramBotToken, settings.TelegramChatId, alert, ct);
        }

        public async Task<Tuple<bool, bool, string>> SendTestAsync(CancellationToken ct = default(CancellationToken))
        {
            var settings = await _repository.GetSoarSettingsAsync(ct);
            var testAlert = new SecurityAlert
            {
                RuleCode = "TEST_NOTIFICATION",
                Title = "SIEM Lite — Canlı Bildirim Bağlantı Testi",
                Description = "Bu mesaj SIEM Lite (Geliştirici: Emir Uluay) SOAR bildirim motorunun başarıyla bağlandığını doğrular.",
                Severity = "High",
                SourceIp = "185.220.101.42",
                TargetUser = "Administrator",
                MachineName = Environment.MachineName,
                EventCount = 5,
                LastSeenUtc = DateTime.UtcNow
            };

            bool dOk = false, tOk = false;
            var notes = new List<string>();
            if (!string.IsNullOrWhiteSpace(settings.DiscordWebhookUrl))
            {
                dOk = await SendDiscordAsync(settings.DiscordWebhookUrl, testAlert, ct);
                notes.Add(dOk ? "Discord: Başarılı" : "Discord: Gönderilemedi");
            }
            if (!string.IsNullOrWhiteSpace(settings.TelegramBotToken) && !string.IsNullOrWhiteSpace(settings.TelegramChatId))
            {
                tOk = await SendTelegramAsync(settings.TelegramBotToken, settings.TelegramChatId, testAlert, ct);
                notes.Add(tOk ? "Telegram: Başarılı" : "Telegram: Gönderilemedi");
            }
            if (notes.Count == 0)
                return Tuple.Create(false, false, "Önce Discord Webhook URL veya Telegram Bot Token + Chat ID kaydedin.");

            return Tuple.Create(dOk, tOk, string.Join(" | ", notes));
        }

        private async Task<bool> SendDiscordAsync(string webhookUrl, SecurityAlert alert, CancellationToken ct)
        {
            try
            {
                int color = string.Equals(alert.Severity, "Critical", StringComparison.OrdinalIgnoreCase) ? 0xEF4444 : 0xF59E0B;
                var payload = new
                {
                    username = "SIEM Lite SOAR",
                    embeds = new[]
                    {
                        new
                        {
                            title = "🚨 [" + alert.Severity.ToUpperInvariant() + "] " + alert.Title,
                            description = alert.Description,
                            color = color,
                            fields = new[]
                            {
                                new { name = "Kural", value = alert.RuleCode ?? "-", inline = true },
                                new { name = "Kaynak IP", value = alert.SourceIp ?? "-", inline = true },
                                new { name = "Hedef", value = alert.TargetUser ?? "-", inline = true },
                                new { name = "Olay Sayısı", value = alert.EventCount.ToString(), inline = true }
                            },
                            footer = new { text = "SIEM Lite — Emir Uluay" },
                            timestamp = DateTime.UtcNow.ToString("O")
                        }
                    }
                };
                using (var content = new StringContent(JsonConvert.SerializeObject(payload), Encoding.UTF8, "application/json"))
                using (var resp = await _http.PostAsync(webhookUrl.Trim(), content, ct))
                {
                    bool ok = resp.IsSuccessStatusCode;
                    await _repository.AddSoarActionLogAsync("Discord", alert.SourceIp ?? alert.RuleCode, ok ? "Success" : "Failed", ok ? "Discord bildirimi gönderildi: " + alert.Title : "Discord HTTP " + (int)resp.StatusCode, ct);
                    return ok;
                }
            }
            catch (Exception ex)
            {
                await _repository.AddSoarActionLogAsync("Discord", alert.RuleCode ?? "Alert", "Failed", "Hata: " + ex.Message, ct);
                return false;
            }
        }

        private async Task<bool> SendTelegramAsync(string botToken, string chatId, SecurityAlert alert, CancellationToken ct)
        {
            try
            {
                string url = "https://api.telegram.org/bot" + botToken.Trim() + "/sendMessage";
                string text = "🚨 SIEM Lite [" + alert.Severity.ToUpperInvariant() + "]\n" +
                              "Başlık: " + alert.Title + "\n" +
                              "Kaynak IP: " + (alert.SourceIp ?? "-") + "\n" +
                              "Hedef: " + (alert.TargetUser ?? "-") + "\n" +
                              "Detay: " + alert.Description + "\n— SIEM Lite (Emir Uluay)";
                var payload = new { chat_id = chatId.Trim(), text = text };
                using (var content = new StringContent(JsonConvert.SerializeObject(payload), Encoding.UTF8, "application/json"))
                using (var resp = await _http.PostAsync(url, content, ct))
                {
                    bool ok = resp.IsSuccessStatusCode;
                    await _repository.AddSoarActionLogAsync("Telegram", alert.SourceIp ?? alert.RuleCode, ok ? "Success" : "Failed", ok ? "Telegram bildirimi gönderildi: " + alert.Title : "Telegram HTTP " + (int)resp.StatusCode, ct);
                    return ok;
                }
            }
            catch (Exception ex)
            {
                await _repository.AddSoarActionLogAsync("Telegram", alert.RuleCode ?? "Alert", "Failed", "Hata: " + ex.Message, ct);
                return false;
            }
        }
    }
}
