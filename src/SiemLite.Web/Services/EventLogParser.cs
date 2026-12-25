using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using System.Xml.Linq;
using SiemLite.Web.Models;

namespace SiemLite.Web.Services;

/// <summary>
/// Windows EventRecord nesnelerini XML yapısından bağımsız (dil bağımsız) şekilde ayrıştırır.
/// Özellikle Security Event ID 4625 (Hatalı Giriş), 4624 (Başarılı Giriş), 4672, 4720, 4740, 1102 olaylarını zenginleştirir.
/// </summary>
[SupportedOSPlatform("windows")]
public static class EventLogParser
{
    private const long AuditFailureKeyword = 0x10000000000000;
    private const long AuditSuccessKeyword = 0x20000000000000;

    public static SecurityLog Parse(EventRecord record, string channelName)
    {
        string rawXml = string.Empty;
        try
        {
            rawXml = record.ToXml();
        }
        catch
        {
            // XML okunamazsa temel alanlarla devam et
        }

        var dataFields = ParseEventData(rawXml);

        string? targetUser = GetFirstNonEmpty(dataFields, "TargetUserName", "SubjectUserName", "AccountName", "User");
        if (targetUser == "-") targetUser = null;

        string? targetDomain = GetFirstNonEmpty(dataFields, "TargetDomainName", "SubjectDomainName");
        if (targetDomain == "-") targetDomain = null;

        string? sourceIp = GetFirstNonEmpty(dataFields, "IpAddress", "SourceAddress", "ClientAddress", "WorkstationName");
        sourceIp = NormalizeIp(sourceIp);

        int? sourcePort = TryParseInt(GetFirstNonEmpty(dataFields, "IpPort", "SourcePort"));
        int? targetPort = TryParseInt(GetFirstNonEmpty(dataFields, "DestPort", "TargetPort", "DestinationPort"));
        int? logonType = TryParseInt(GetFirstNonEmpty(dataFields, "LogonType"));
        string? objectName = GetFirstNonEmpty(dataFields, "ObjectName", "FileName");
        string? failureReason = MapFailureReason(
            GetFirstNonEmpty(dataFields, "SubStatus", "Status", "FailureReason"));

        string levelName = ResolveLevelName(record);
        string severity = ClassifySeverity(channelName, record.Id, levelName);

        string messageSummary = BuildSummary(record, channelName, targetUser, sourceIp, targetPort, logonType, failureReason, objectName);

        return new SecurityLog
        {
            EventRecordId = record.RecordId ?? 0,
            LogChannel = channelName,
            EventId = record.Id,
            LevelName = levelName,
            Severity = severity,
            ProviderName = Truncate(record.ProviderName, 200),
            MachineName = Truncate(record.MachineName ?? Environment.MachineName, 150) ?? Environment.MachineName,
            TargetUser = Truncate(targetUser, 150),
            TargetDomain = Truncate(targetDomain, 150),
            SourceIp = Truncate(sourceIp, 64),
            SourcePort = sourcePort,
            TargetPort = targetPort,
            LogonType = logonType,
            FailureReason = Truncate(failureReason, 250),
            MessageSummary = Truncate(messageSummary, 1000),
            RawXml = rawXml.Length > 16000 ? rawXml[..16000] : rawXml,
            EventTimeUtc = record.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow,
            IsSimulated = false
        };
    }

    private static Dictionary<string, string> ParseEventData(string rawXml)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(rawXml))
        {
            return result;
        }

        try
        {
            var doc = XDocument.Parse(rawXml);
            foreach (var dataElem in doc.Descendants().Where(e => e.Name.LocalName == "Data"))
            {
                var nameAttr = dataElem.Attribute("Name")?.Value;
                if (!string.IsNullOrWhiteSpace(nameAttr))
                {
                    result[nameAttr] = dataElem.Value.Trim();
                }
            }
        }
        catch
        {
            // Hatalı XML formatı olursa sessizce geç
        }

        return result;
    }

    private static string ResolveLevelName(EventRecord record)
    {
        if (record.Keywords.HasValue)
        {
            if ((record.Keywords.Value & AuditFailureKeyword) != 0)
                return "AuditFailure";
            if ((record.Keywords.Value & AuditSuccessKeyword) != 0)
                return "AuditSuccess";
        }

        return record.Level switch
        {
            1 => "Critical",
            2 => "Error",
            3 => "Warning",
            4 => "Information",
            5 => "Verbose",
            _ => "Information"
        };
    }

    private static string ClassifySeverity(string channel, int eventId, string levelName)
    {
        // Kritik Windows Güvenlik Olayları
        if (eventId is 1102 or 4740 or 4720 or 4732 or 4728 or 4756 or 4765)
            return "Critical";

        // Hatalı giriş ve şüpheli kimlik doğrulama / firewall olayları
        if (eventId is 4625 or 4771 or 4776 or 4648 or 5157 or 5152)
            return "High";

        // Yetki atama / kritik dosya erişimi / servis kurulumu
        if (eventId is 4672 or 4663 or 7045 or 4697 or 4726)
            return "Medium";

        if (levelName is "Critical")
            return "Critical";

        if (levelName is "Error" or "AuditFailure")
            return "High";

        if (levelName is "Warning")
            return "Medium";

        return channel.Equals("Security", StringComparison.OrdinalIgnoreCase) && eventId == 4624
            ? "Low"
            : "Low";
    }

    private static string BuildSummary(
        EventRecord record,
        string channel,
        string? targetUser,
        string? sourceIp,
        int? targetPort,
        int? logonType,
        string? failureReason,
        string? objectName)
    {
        if (record.Id == 4625)
        {
            return $"Hatalı oturum açma denemesi | Kullanıcı: {targetUser ?? "Bilinmiyor"} | IP: {sourceIp ?? "Yerel"} | Tip: {DescribeLogonType(logonType)} | Sebep: {failureReason ?? "Geçersiz kimlik bilgisi"}";
        }

        if (record.Id == 4624)
        {
            return $"Başarılı oturum açma | Kullanıcı: {targetUser ?? "Bilinmiyor"} | IP: {sourceIp ?? "Yerel"} | Tip: {DescribeLogonType(logonType)}";
        }

        if (record.Id == 4663)
        {
            return $"Kritik dosya/nesne erişimi | Kullanıcı: {targetUser ?? "Bilinmiyor"} | Dosya: {objectName ?? "Bilinmiyor"}";
        }

        if (record.Id is 5157 or 5152)
        {
            return $"Firewall bağlantı/paket engellendi | Kaynak IP: {sourceIp ?? "Bilinmiyor"} | Hedef Port: {targetPort?.ToString() ?? "-"}";
        }

        if (record.Id == 4740)
        {
            return $"Kullanıcı hesabı kilitlendi | Hedef Hesap: {targetUser ?? "Bilinmiyor"} | Kaynak: {sourceIp ?? "Yerel"}";
        }

        if (record.Id == 4720)
        {
            return $"Yeni kullanıcı hesabı oluşturuldu | Hesap: {targetUser ?? "Bilinmiyor"}";
        }

        if (record.Id == 1102)
        {
            return "KRİTİK: Windows Güvenlik Denetim Günlüğü (Audit Log) temizlendi!";
        }

        try
        {
            var desc = record.FormatDescription();
            if (!string.IsNullOrWhiteSpace(desc))
            {
                var firstLine = desc.Replace("\r", " ").Replace("\n", " ").Trim();
                while (firstLine.Contains("  "))
                {
                    firstLine = firstLine.Replace("  ", " ");
                }
                return firstLine;
            }
        }
        catch
        {
            // Bazı provider'ların mesaj DLL'i kurulu olmayabilir
        }

        return $"{channel} Kanalı - Event ID {record.Id} ({record.ProviderName})";
    }

    private static string DescribeLogonType(int? logonType) => logonType switch
    {
        2 => "Interactive (2)",
        3 => "Network (3)",
        4 => "Batch (4)",
        5 => "Service (5)",
        7 => "Unlock (7)",
        8 => "NetworkCleartext (8)",
        10 => "RemoteInteractive / RDP (10)",
        11 => "CachedInteractive (11)",
        _ => logonType?.ToString() ?? "-"
    };

    private static string? MapFailureReason(string? code)
    {
        if (string.IsNullOrWhiteSpace(code)) return null;

        return code.ToLowerInvariant() switch
        {
            "0xc000006a" => "Yanlış parola (0xC000006A)",
            "0xc0000064" => "Kullanıcı adı mevcut değil (0xC0000064)",
            "0xc0000234" => "Hesap kilitli (0xC0000234)",
            "0xc0000072" => "Hesap devre dışı (0xC0000072)",
            "0xc000006d" => "Geçersiz kullanıcı adı veya parola (0xC000006D)",
            "0xc000006f" => "İzin verilen saat dışı giriş (0xC000006F)",
            "0xc0000071" => "Parola süresi dolmuş (0xC0000071)",
            _ => code
        };
    }

    private static string? NormalizeIp(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw == "-" || raw == "::1" || raw == "127.0.0.1")
        {
            return raw is "::1" or "127.0.0.1" ? "127.0.0.1" : null;
        }

        if (raw.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase))
        {
            return raw[7..];
        }

        return raw.Trim();
    }

    private static string? GetFirstNonEmpty(Dictionary<string, string> map, params string[] keys)
    {
        foreach (var key in keys)
        {
            if (map.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val) && val != "-")
            {
                return val;
            }
        }
        return null;
    }

    private static int? TryParseInt(string? val) => int.TryParse(val, out var n) ? n : null;

    private static string? Truncate(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value)) return value;
        return value.Length <= maxLength ? value : value[..maxLength];
    }
}
