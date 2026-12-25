using System;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using SiemLite.VS2017.Data;

namespace SiemLite.VS2017.Services
{
    public sealed class ReportService
    {
        private readonly ISiemRepository _repository;
        private readonly IDatabaseInitializer _dbInit;

        public ReportService(ISiemRepository repository, IDatabaseInitializer dbInit)
        {
            _repository = repository;
            _dbInit = dbInit;
        }

        public async Task<string> BuildIncidentReportHtmlAsync(CancellationToken ct = default(CancellationToken))
        {
            var summary = await _repository.GetDashboardSummaryAsync(ct);
            var alerts = await _repository.GetAlertsAsync(null, 50, ct);
            var ips = await _repository.GetTopSuspiciousIpsAsync(15, ct);
            var actions = await _repository.GetSoarActionLogsAsync(25, ct);

            string riskColor = summary.RiskScore >= 75 ? "#dc2626" : (summary.RiskScore >= 45 ? "#d97706" : (summary.RiskScore >= 20 ? "#0284c7" : "#059669"));
            var sb = new StringBuilder();
            sb.AppendLine("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"UTF-8\"><title>SIEM Lite — Olay Müdahale Raporu</title><style>");
            sb.AppendLine("body{font-family:'Segoe UI',Arial,sans-serif;color:#0f172a;background:#f8fafc;margin:0;padding:24px;line-height:1.5}");
            sb.AppendLine(".report{max-width:960px;margin:0 auto;background:#fff;padding:32px;border-radius:12px;box-shadow:0 4px 20px rgba(15,23,42,.08)}");
            sb.AppendLine(".toolbar{max-width:960px;margin:0 auto 14px;display:flex;justify-content:space-between;align-items:center}");
            sb.AppendLine(".btn-print{background:#1d4ed8;color:#fff;border:none;padding:10px 18px;border-radius:8px;font-weight:600;cursor:pointer}");
            sb.AppendLine(".header{border-bottom:2px solid #0f172a;padding-bottom:14px;margin-bottom:20px;display:flex;justify-content:space-between;align-items:flex-end}");
            sb.AppendLine(".kpi-row{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:22px}.kpi{border:1px solid #cbd5e1;border-radius:8px;padding:12px;background:#f8fafc}");
            sb.AppendLine("h2{font-size:15px;border-left:4px solid #1d4ed8;padding-left:10px;margin:22px 0 10px}table{width:100%;border-collapse:collapse;font-size:12px;margin-bottom:16px}");
            sb.AppendLine("th,td{border:1px solid #cbd5e1;padding:7px 9px;text-align:left}th{background:#e2e8f0}@media print{.toolbar{display:none}body{background:#fff;padding:0}.report{box-shadow:none;padding:0}}");
            sb.AppendLine("</style></head><body>");
            sb.AppendLine("<div class=\"toolbar\"><span>Yazdırma ekranında <strong>PDF olarak kaydet</strong> seçebilirsiniz.</span><button class=\"btn-print\" onclick=\"window.print()\">🖨️ PDF Olarak Kaydet / Yazdır</button></div>");
            sb.AppendLine("<div class=\"report\"><div class=\"header\"><div><h1 style=\"margin:0;font-size:21px;\">🛡️ SIEM Lite — Olay Müdahale Raporu</h1><div style=\"font-size:13px;color:#475569;\">Güvenlik Logları Analiz &amp; SOAR Özeti</div></div>");
            sb.AppendLine("<div style=\"font-size:12px;text-align:right;color:#475569;\"><div><strong>Hazırlayan:</strong> Emir Uluay</div><div><strong>Sistem:</strong> " + Enc(Environment.MachineName) + "</div><div><strong>Veritabanı:</strong> " + Enc(_dbInit.ProviderName) + "</div><div><strong>Tarih:</strong> " + DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss") + "</div></div></div>");
            sb.AppendLine("<div class=\"kpi-row\">");
            sb.AppendLine("<div class=\"kpi\"><div style=\"font-size:11px;color:#64748b;\">RİSK SKORU</div><div style=\"font-size:20px;font-weight:800;color:" + riskColor + ";\">" + summary.RiskScore + "/100 (" + Enc(summary.RiskLevel) + ")</div></div>");
            sb.AppendLine("<div class=\"kpi\"><div style=\"font-size:11px;color:#64748b;\">TOPLAM LOG</div><div style=\"font-size:20px;font-weight:800;\">" + summary.TotalLogs.ToString("N0") + "</div></div>");
            sb.AppendLine("<div class=\"kpi\"><div style=\"font-size:11px;color:#64748b;\">HATALI GİRİŞ (24S)</div><div style=\"font-size:20px;font-weight:800;\">" + summary.FailedLoginsLast24Hours.ToString("N0") + "</div></div>");
            sb.AppendLine("<div class=\"kpi\"><div style=\"font-size:11px;color:#64748b;\">AÇIK ALARM</div><div style=\"font-size:20px;font-weight:800;color:#dc2626;\">" + summary.OpenAlerts + "</div></div>");
            sb.AppendLine("<div class=\"kpi\"><div style=\"font-size:11px;color:#64748b;\">ENGELLENEN IP</div><div style=\"font-size:20px;font-weight:800;\">" + summary.BlockedIpCount + "</div></div></div>");

            sb.AppendLine("<h2>1. Tespit Edilen Güvenlik Alarmları</h2><table><thead><tr><th>ID</th><th>Şiddet</th><th>Başlık &amp; Açıklama</th><th>Kaynak IP</th><th>Sayı</th><th>Son Görülme</th><th>Durum</th></tr></thead><tbody>");
            if (alerts.Count == 0) sb.AppendLine("<tr><td colspan=\"7\" style=\"text-align:center;\">Alarm yok.</td></tr>");
            foreach (var a in alerts)
                sb.AppendLine("<tr><td>#" + a.AlertId + "</td><td><strong>" + Enc(a.Severity) + "</strong></td><td><strong>" + Enc(a.Title) + "</strong><br>" + Enc(a.Description) + "</td><td>" + Enc(a.SourceIp ?? "-") + "</td><td>" + a.EventCount + "</td><td>" + a.LastSeenUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss") + "</td><td>" + Enc(a.Status) + "</td></tr>");
            sb.AppendLine("</tbody></table>");

            sb.AppendLine("<h2>2. Şüpheli Kaynak IP Adresleri</h2><table><thead><tr><th>IP</th><th>Hatalı (4625)</th><th>Başarılı (4624)</th><th>Firewall</th></tr></thead><tbody>");
            if (ips.Count == 0) sb.AppendLine("<tr><td colspan=\"4\" style=\"text-align:center;\">Şüpheli IP yok.</td></tr>");
            foreach (var ip in ips)
                sb.AppendLine("<tr><td><strong>" + Enc(ip.SourceIp) + "</strong></td><td>" + ip.FailedAttempts + "</td><td>" + ip.SuccessfulLogins + "</td><td>" + (ip.IsBlocked ? "🚫 Engelli" : "İzleniyor") + "</td></tr>");
            sb.AppendLine("</tbody></table>");

            sb.AppendLine("<h2>3. SOAR Müdahale Günlüğü</h2><table><thead><tr><th>Zaman</th><th>Aksiyon</th><th>Hedef</th><th>Sonuç</th><th>Detay</th></tr></thead><tbody>");
            if (actions.Count == 0) sb.AppendLine("<tr><td colspan=\"5\" style=\"text-align:center;\">SOAR aksiyonu yok.</td></tr>");
            foreach (var act in actions)
                sb.AppendLine("<tr><td>" + act.ExecutedAtUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss") + "</td><td>" + Enc(act.ActionType) + "</td><td>" + Enc(act.Target) + "</td><td>" + Enc(act.Result) + "</td><td>" + Enc(act.Details) + "</td></tr>");
            sb.AppendLine("</tbody></table>");
            sb.AppendLine("<div style=\"margin-top:24px;padding-top:10px;border-top:1px solid #cbd5e1;font-size:11px;color:#64748b;display:flex;justify-content:space-between;\"><span>SIEM Lite v1.0.0 (VS 2017 Edition)</span><span>Geliştirici: Emir Uluay</span></div></div></body></html>");
            return sb.ToString();
        }

        public async Task<byte[]> BuildAlertsCsvAsync(CancellationToken ct = default(CancellationToken))
        {
            var alerts = await _repository.GetAlertsAsync(null, 500, ct);
            var sb = new StringBuilder();
            sb.AppendLine("AlertId;RuleCode;RuleName;Severity;Status;SourceIp;TargetUser;EventCount;LastSeenLocal;Title;Description");
            foreach (var a in alerts)
                sb.AppendLine(string.Join(";", a.AlertId, Csv(a.RuleCode), Csv(a.RuleName), Csv(a.Severity), Csv(a.Status), Csv(a.SourceIp), Csv(a.TargetUser), a.EventCount, Csv(a.LastSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")), Csv(a.Title), Csv(a.Description)));
            return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
        }

        public async Task<byte[]> BuildLogsCsvAsync(string channel, string severity, int? eventId, string search, CancellationToken ct = default(CancellationToken))
        {
            var logs = await _repository.SearchLogsAsync(channel, severity, eventId, search, 500, ct);
            var sb = new StringBuilder();
            sb.AppendLine("LogId;EventTimeLocal;LogChannel;EventId;Severity;TargetUser;SourceIp;TargetPort;MachineName;MessageSummary");
            foreach (var l in logs)
                sb.AppendLine(string.Join(";", l.LogId, Csv(l.EventTimeUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")), Csv(l.LogChannel), l.EventId, Csv(l.Severity), Csv(l.TargetUser), Csv(l.SourceIp), l.TargetPort.HasValue ? l.TargetPort.Value.ToString() : "", Csv(l.MachineName), Csv(l.MessageSummary)));
            return Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
        }

        private static string Enc(string s) { return WebUtility.HtmlEncode(s ?? string.Empty); }
        private static string Csv(string s) { return string.IsNullOrEmpty(s) ? "" : "\"" + s.Replace("\r", " ").Replace("\n", " ").Replace("\"", "\"\"") + "\""; }
    }
}
