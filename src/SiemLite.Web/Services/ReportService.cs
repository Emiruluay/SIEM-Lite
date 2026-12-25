using System.Net;
using System.Text;
using SiemLite.Web.Data;

namespace SiemLite.Web.Services;

/// <summary>
/// Tek tıkla yazdırılabilir PDF Olay Müdahale Raporu (HTML Print-to-PDF) ve
/// Türkçe Microsoft Excel uyumlu UTF-8 BOM CSV raporları üretir.
/// </summary>
public sealed class ReportService
{
    private readonly ISiemRepository _repository;
    private readonly IDatabaseInitializer _dbInitializer;

    public ReportService(ISiemRepository repository, IDatabaseInitializer dbInitializer)
    {
        _repository = repository;
        _dbInitializer = dbInitializer;
    }

    public async Task<string> BuildIncidentReportHtmlAsync(CancellationToken ct = default)
    {
        var summary = await _repository.GetDashboardSummaryAsync(ct);
        var alerts = await _repository.GetAlertsAsync(null, 50, ct);
        var ips = await _repository.GetTopSuspiciousIpsAsync(15, ct);
        var blocked = await _repository.GetBlockedIpsAsync(activeOnly: false, ct);
        var actions = await _repository.GetSoarActionLogsAsync(25, ct);

        string generatedLocal = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
        string riskColor = summary.RiskScore >= 75 ? "#dc2626" : summary.RiskScore >= 45 ? "#d97706" : summary.RiskScore >= 20 ? "#0284c7" : "#059669";

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"tr\"><head><meta charset=\"UTF-8\">");
        sb.AppendLine("<title>SIEM Lite — Olay Müdahale Raporu</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("""
            body { font-family: 'Segoe UI', Arial, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 24px; line-height: 1.5; }
            .report { max-width: 960px; margin: 0 auto; background: #fff; padding: 32px 36px; border-radius: 12px; box-shadow: 0 4px 20px rgba(15,23,42,0.08); }
            .toolbar { max-width: 960px; margin: 0 auto 14px; display: flex; justify-content: space-between; align-items: center; }
            .btn-print { background: #1d4ed8; color: #fff; border: none; padding: 10px 18px; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 14px; }
            .btn-print:hover { background: #1e40af; }
            .header { border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 22px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; }
            .header h1 { margin: 0; font-size: 22px; color: #0f172a; }
            .meta { font-size: 12px; color: #475569; text-align: right; }
            .kpi-row { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }
            .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
            .kpi .lbl { font-size: 11px; color: #64748b; text-transform: uppercase; }
            .kpi .val { font-size: 22px; font-weight: 800; margin-top: 4px; }
            h2 { font-size: 15px; border-left: 4px solid #1d4ed8; padding-left: 10px; margin: 24px 0 10px; color: #0f172a; }
            table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 16px; }
            th, td { border: 1px solid #cbd5e1; padding: 7px 9px; text-align: left; vertical-align: top; }
            th { background: #e2e8f0; font-weight: 700; }
            .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-weight: 700; font-size: 11px; }
            .sev-Critical { background: #fee2e2; color: #991b1b; }
            .sev-High { background: #fef3c7; color: #92400e; }
            .sev-Medium { background: #e0f2fe; color: #075985; }
            .footer { margin-top: 28px; padding-top: 12px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
            @media print {
                body { background: #fff; padding: 0; }
                .toolbar { display: none; }
                .report { box-shadow: none; padding: 0; max-width: 100%; }
            }
            """);
        sb.AppendLine("</style></head><body>");

        sb.AppendLine("<div class=\"toolbar\">");
        sb.AppendLine("  <span style=\"font-size:13px;color:#475569;\">Tarayıcı yazdırma ekranında <strong>PDF olarak kaydet</strong> seçeneğini seçebilirsiniz.</span>");
        sb.AppendLine("  <button class=\"btn-print\" onclick=\"window.print()\">🖨️ PDF Olarak Kaydet / Yazdır</button>");
        sb.AppendLine("</div>");

        sb.AppendLine("<div class=\"report\">");
        sb.AppendLine("<div class=\"header\">");
        sb.AppendLine("  <div>");
        sb.AppendLine("    <h1>🛡️ SIEM Lite — Olay Müdahale ve Güvenlik Özeti Raporu</h1>");
        sb.AppendLine("    <div style=\"font-size:13px;color:#475569;margin-top:4px;\">Güvenlik Logları Analiz ve Otomatik Müdahale (SOAR) Raporu</div>");
        sb.AppendLine("  </div>");
        sb.AppendLine($"  <div class=\"meta\"><div><strong>Hazırlayan:</strong> Emir Uluay</div><div><strong>Sistem:</strong> {Enc(Environment.MachineName)}</div><div><strong>Veritabanı:</strong> {Enc(_dbInitializer.ProviderName)}</div><div><strong>Rapor Tarihi:</strong> {generatedLocal}</div></div>");
        sb.AppendLine("</div>");

        sb.AppendLine("<div class=\"kpi-row\">");
        sb.AppendLine($"  <div class=\"kpi\"><div class=\"lbl\">Risk Skoru</div><div class=\"val\" style=\"color:{riskColor};\">{summary.RiskScore}/100 ({Enc(summary.RiskLevel)})</div></div>");
        sb.AppendLine($"  <div class=\"kpi\"><div class=\"lbl\">Toplam Log</div><div class=\"val\">{summary.TotalLogs:N0}</div></div>");
        sb.AppendLine($"  <div class=\"kpi\"><div class=\"lbl\">Hatalı Giriş (24s)</div><div class=\"val\">{summary.FailedLoginsLast24Hours:N0}</div></div>");
        sb.AppendLine($"  <div class=\"kpi\"><div class=\"lbl\">Açık Alarm</div><div class=\"val\" style=\"color:#dc2626;\">{summary.OpenAlerts}</div></div>");
        sb.AppendLine($"  <div class=\"kpi\"><div class=\"lbl\">Engellenen IP</div><div class=\"val\">{summary.BlockedIpCount}</div></div>");
        sb.AppendLine("</div>");

        sb.AppendLine("<h2>1. Tespit Edilen Güvenlik Alarmları</h2>");
        sb.AppendLine("<table><thead><tr><th>ID</th><th>Şiddet</th><th>Kural &amp; Başlık</th><th>Kaynak IP</th><th>Hedef</th><th>Sayı</th><th>Son Görülme</th><th>Durum</th></tr></thead><tbody>");
        if (alerts.Count == 0)
        {
            sb.AppendLine("<tr><td colspan=\"8\" style=\"text-align:center;color:#64748b;\">Kayıtlı güvenlik alarmı bulunmamaktadır.</td></tr>");
        }
        else
        {
            foreach (var a in alerts)
            {
                sb.AppendLine($"<tr><td>#{a.AlertId}</td><td><span class=\"badge sev-{Enc(a.Severity)}\">{Enc(a.Severity)}</span></td><td><strong>{Enc(a.Title)}</strong><br><span style=\"color:#475569;\">{Enc(a.Description)}</span></td><td>{Enc(a.SourceIp ?? "-")}</td><td>{Enc(a.TargetUser ?? "-")}</td><td>{a.EventCount}</td><td>{a.LastSeenUtc.ToLocalTime():dd.MM.yyyy HH:mm:ss}</td><td>{Enc(a.Status)}</td></tr>");
            }
        }
        sb.AppendLine("</tbody></table>");

        sb.AppendLine("<h2>2. Şüpheli Kaynak IP Adresleri (Son 24 Saat)</h2>");
        sb.AppendLine("<table><thead><tr><th>Kaynak IP</th><th>Hatalı Giriş (4625)</th><th>Farklı Hesap</th><th>Başarılı Giriş (4624)</th><th>Firewall Durumu</th></tr></thead><tbody>");
        if (ips.Count == 0)
        {
            sb.AppendLine("<tr><td colspan=\"5\" style=\"text-align:center;color:#64748b;\">Son 24 saatte şüpheli IP tespit edilmedi.</td></tr>");
        }
        else
        {
            foreach (var ip in ips)
            {
                sb.AppendLine($"<tr><td><strong>{Enc(ip.SourceIp)}</strong></td><td>{ip.FailedAttempts}</td><td>{ip.DistinctTargetUsers}</td><td>{ip.SuccessfulLogins}</td><td>{(ip.IsBlocked ? "🚫 Engelli" : "İzleniyor")}</td></tr>");
            }
        }
        sb.AppendLine("</tbody></table>");

        sb.AppendLine("<h2>3. Firewall Engelleri ve SOAR Müdahale Günlüğü</h2>");
        sb.AppendLine("<table><thead><tr><th>Zaman</th><th>Aksiyon</th><th>Hedef</th><th>Sonuç</th><th>Detay</th></tr></thead><tbody>");
        if (actions.Count == 0 && blocked.Count == 0)
        {
            sb.AppendLine("<tr><td colspan=\"5\" style=\"text-align:center;color:#64748b;\">Henüz SOAR aksiyonu kaydedilmedi.</td></tr>");
        }
        else
        {
            foreach (var act in actions)
            {
                sb.AppendLine($"<tr><td>{act.ExecutedAtUtc.ToLocalTime():dd.MM.yyyy HH:mm:ss}</td><td><strong>{Enc(act.ActionType)}</strong></td><td>{Enc(act.Target)}</td><td>{Enc(act.Result)}</td><td>{Enc(act.Details)}</td></tr>");
            }
        }
        sb.AppendLine("</tbody></table>");

        sb.AppendLine("<div class=\"footer\">");
        sb.AppendLine("  <span>SIEM Lite — Güvenlik Logları Analiz Sistemi (v1.0.0)</span>");
        sb.AppendLine("  <span>Geliştirici: Emir Uluay • Otomatik Oluşturulmuş Olay Müdahale Raporu</span>");
        sb.AppendLine("</div>");
        sb.AppendLine("</div></body></html>");
        return sb.ToString();
    }

    public async Task<byte[]> BuildAlertsCsvAsync(CancellationToken ct = default)
    {
        var alerts = await _repository.GetAlertsAsync(null, 500, ct);
        var sb = new StringBuilder();
        sb.AppendLine("AlertId;RuleCode;RuleName;Severity;Status;SourceIp;TargetUser;EventCount;FirstSeenLocal;LastSeenLocal;Title;Description");

        foreach (var a in alerts)
        {
            sb.AppendLine(string.Join(';',
                a.AlertId,
                Csv(a.RuleCode),
                Csv(a.RuleName),
                Csv(a.Severity),
                Csv(a.Status),
                Csv(a.SourceIp),
                Csv(a.TargetUser),
                a.EventCount,
                Csv(a.FirstSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")),
                Csv(a.LastSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")),
                Csv(a.Title),
                Csv(a.Description)));
        }

        // UTF-8 BOM ekle ki Microsoft Excel Türkçe karakterleri bozmadan açsın
        return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
    }

    public async Task<byte[]> BuildLogsCsvAsync(string? channel, string? severity, int? eventId, string? search, CancellationToken ct = default)
    {
        var logs = await _repository.SearchLogsAsync(channel, severity, eventId, search, 500, ct);
        var sb = new StringBuilder();
        sb.AppendLine("LogId;EventTimeLocal;LogChannel;EventId;Severity;TargetUser;SourceIp;TargetPort;MachineName;IsSimulated;MessageSummary");

        foreach (var l in logs)
        {
            sb.AppendLine(string.Join(';',
                l.LogId,
                Csv(l.EventTimeUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")),
                Csv(l.LogChannel),
                l.EventId,
                Csv(l.Severity),
                Csv(l.TargetUser),
                Csv(l.SourceIp),
                l.TargetPort?.ToString() ?? "",
                Csv(l.MachineName),
                l.IsSimulated ? "Evet" : "Hayır",
                Csv(l.MessageSummary)));
        }

        return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
    }

    private static string Enc(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

    private static string Csv(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        string cleaned = s.Replace("\r", " ").Replace("\n", " ").Replace("\"", "\"\"");
        return $"\"{cleaned}\"";
    }
}
