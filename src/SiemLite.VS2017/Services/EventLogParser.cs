using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Xml.Linq;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Services
{
    public static class EventLogParser
    {
        private const long AuditFailureKeyword = 0x10000000000000;
        private const long AuditSuccessKeyword = 0x20000000000000;

        public static SecurityLog Parse(EventRecord record, string channelName)
        {
            string rawXml = string.Empty;
            try { rawXml = record.ToXml(); } catch { }

            var data = ParseEventData(rawXml);
            string targetUser = GetFirst(data, "TargetUserName", "SubjectUserName", "AccountName", "User");
            if (targetUser == "-") targetUser = null;

            string targetDomain = GetFirst(data, "TargetDomainName", "SubjectDomainName");
            if (targetDomain == "-") targetDomain = null;

            string sourceIp = NormalizeIp(GetFirst(data, "IpAddress", "SourceAddress", "ClientAddress", "WorkstationName"));
            int? sourcePort = TryParseInt(GetFirst(data, "IpPort", "SourcePort"));
            int? targetPort = TryParseInt(GetFirst(data, "DestPort", "TargetPort", "DestinationPort"));
            int? logonType = TryParseInt(GetFirst(data, "LogonType"));
            string objectName = GetFirst(data, "ObjectName", "FileName");
            string failureReason = MapFailureReason(GetFirst(data, "SubStatus", "Status", "FailureReason"));

            string levelName = ResolveLevel(record);
            string severity = ClassifySeverity(record.Id, levelName);
            string summary = BuildSummary(record, channelName, targetUser, sourceIp, targetPort, logonType, failureReason, objectName);

            return new SecurityLog
            {
                EventRecordId = record.RecordId ?? 0,
                LogChannel = channelName,
                EventId = record.Id,
                LevelName = levelName,
                Severity = severity,
                ProviderName = Truncate(record.ProviderName, 200),
                MachineName = Truncate(record.MachineName ?? Environment.MachineName, 150),
                TargetUser = Truncate(targetUser, 150),
                TargetDomain = Truncate(targetDomain, 150),
                SourceIp = Truncate(sourceIp, 64),
                SourcePort = sourcePort,
                TargetPort = targetPort,
                LogonType = logonType,
                FailureReason = Truncate(failureReason, 250),
                MessageSummary = Truncate(summary, 1000),
                RawXml = rawXml.Length > 16000 ? rawXml.Substring(0, 16000) : rawXml,
                EventTimeUtc = record.TimeCreated.HasValue ? record.TimeCreated.Value.ToUniversalTime() : DateTime.UtcNow,
                IsSimulated = false
            };
        }

        private static Dictionary<string, string> ParseEventData(string rawXml)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrWhiteSpace(rawXml)) return map;
            try
            {
                var doc = XDocument.Parse(rawXml);
                foreach (var el in doc.Descendants().Where(e => e.Name.LocalName == "Data"))
                {
                    var attr = el.Attribute("Name");
                    if (attr != null && !string.IsNullOrWhiteSpace(attr.Value))
                        map[attr.Value] = el.Value.Trim();
                }
            }
            catch { }
            return map;
        }

        private static string ResolveLevel(EventRecord r)
        {
            if (r.Keywords.HasValue)
            {
                if ((r.Keywords.Value & AuditFailureKeyword) != 0) return "AuditFailure";
                if ((r.Keywords.Value & AuditSuccessKeyword) != 0) return "AuditSuccess";
            }
            if (r.Level == 1) return "Critical";
            if (r.Level == 2) return "Error";
            if (r.Level == 3) return "Warning";
            if (r.Level == 5) return "Verbose";
            return "Information";
        }

        private static string ClassifySeverity(int id, string level)
        {
            if (id == 1102 || id == 4740 || id == 4720 || id == 4732 || id == 4728 || id == 4756 || id == 4765) return "Critical";
            if (id == 4625 || id == 4771 || id == 4776 || id == 4648 || id == 5157 || id == 5152) return "High";
            if (id == 4672 || id == 4663 || id == 7045 || id == 4697 || id == 4726) return "Medium";
            if (level == "Critical") return "Critical";
            if (level == "Error" || level == "AuditFailure") return "High";
            if (level == "Warning") return "Medium";
            return "Low";
        }

        private static string BuildSummary(EventRecord r, string ch, string user, string ip, int? tPort, int? lType, string fail, string obj)
        {
            if (r.Id == 4625)
                return string.Format("Hatalı oturum açma | Kullanıcı: {0} | IP: {1} | Tip: {2} | Sebep: {3}", user ?? "Bilinmiyor", ip ?? "Yerel", DescribeLogon(lType), fail ?? "Geçersiz kimlik");
            if (r.Id == 4624)
                return string.Format("Başarılı oturum açma | Kullanıcı: {0} | IP: {1} | Tip: {2}", user ?? "Bilinmiyor", ip ?? "Yerel", DescribeLogon(lType));
            if (r.Id == 4663)
                return string.Format("Kritik dosya erişimi | Kullanıcı: {0} | Dosya: {1}", user ?? "Bilinmiyor", obj ?? "Bilinmiyor");
            if (r.Id == 5157 || r.Id == 5152)
                return string.Format("Firewall bağlantı engeli | IP: {0} | Hedef Port: {1}", ip ?? "Bilinmiyor", tPort.HasValue ? tPort.Value.ToString() : "-");
            if (r.Id == 4740)
                return "Kullanıcı hesabı kilitlendi | Hesap: " + (user ?? "Bilinmiyor");
            if (r.Id == 1102)
                return "KRİTİK: Windows Güvenlik Denetim Günlüğü (Audit Log) temizlendi!";
            try
            {
                string desc = r.FormatDescription();
                if (!string.IsNullOrWhiteSpace(desc))
                {
                    desc = desc.Replace("\r", " ").Replace("\n", " ").Trim();
                    while (desc.Contains("  ")) desc = desc.Replace("  ", " ");
                    return desc;
                }
            }
            catch { }
            return ch + " Kanalı - Event ID " + r.Id + " (" + r.ProviderName + ")";
        }

        private static string DescribeLogon(int? t)
        {
            if (!t.HasValue) return "-";
            switch (t.Value)
            {
                case 2: return "Interactive (2)";
                case 3: return "Network (3)";
                case 4: return "Batch (4)";
                case 5: return "Service (5)";
                case 7: return "Unlock (7)";
                case 10: return "RDP (10)";
                default: return t.Value.ToString();
            }
        }

        private static string MapFailureReason(string code)
        {
            if (string.IsNullOrWhiteSpace(code)) return null;
            switch (code.ToLowerInvariant())
            {
                case "0xc000006a": return "Yanlış parola (0xC000006A)";
                case "0xc0000064": return "Kullanıcı adı mevcut değil (0xC0000064)";
                case "0xc0000234": return "Hesap kilitli (0xC0000234)";
                case "0xc0000072": return "Hesap devre dışı (0xC0000072)";
                case "0xc000006d": return "Geçersiz kullanıcı/parola (0xC000006D)";
                default: return code;
            }
        }

        private static string NormalizeIp(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw) || raw == "-") return null;
            if (raw == "::1" || raw == "127.0.0.1") return "127.0.0.1";
            if (raw.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) return raw.Substring(7);
            return raw.Trim();
        }

        private static string GetFirst(Dictionary<string, string> map, params string[] keys)
        {
            foreach (var k in keys)
            {
                string val;
                if (map.TryGetValue(k, out val) && !string.IsNullOrWhiteSpace(val) && val != "-")
                    return val;
            }
            return null;
        }

        private static int? TryParseInt(string s)
        {
            int v;
            return int.TryParse(s, out v) ? (int?)v : null;
        }

        private static string Truncate(string s, int max)
        {
            if (string.IsNullOrEmpty(s)) return s;
            return s.Length <= max ? s : s.Substring(0, max);
        }
    }
}
