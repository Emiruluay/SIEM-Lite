using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using SiemLite.Web.Data;
using SiemLite.Web.Models;

namespace SiemLite.Web.Services;

/// <summary>
/// Şüpheli dış IP adreslerini GeoIP (ip-api.com), AbuseIPDB v2 ve VirusTotal v3
/// kaynaklarıyla zenginleştirir ve SQL önbelleğinde saklar.
/// </summary>
public sealed class ThreatIntelService
{
    private readonly ISiemRepository _repository;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<ThreatIntelService> _logger;

    public ThreatIntelService(
        ISiemRepository repository,
        IHttpClientFactory httpClientFactory,
        ILogger<ThreatIntelService> logger)
    {
        _repository = repository;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    public async Task<ThreatIntelResult> LookupIpAsync(string rawIp, bool forceRefresh = false, CancellationToken ct = default)
    {
        if (!IPAddress.TryParse(rawIp?.Trim(), out var parsedIp))
        {
            return new ThreatIntelResult
            {
                IpAddress = rawIp ?? string.Empty,
                RiskVerdict = "Geçersiz IP",
                Summary = "Sorgulanan değer geçerli bir IP adresi değil."
            };
        }

        string ip = parsedIp.ToString();

        if (!forceRefresh)
        {
            var cached = await _repository.GetCachedThreatIntelAsync(ip, TimeSpan.FromHours(6), ct);
            if (cached is not null) return cached;
        }

        if (IsPrivateOrLoopback(parsedIp))
        {
            var priv = new ThreatIntelResult
            {
                IpAddress = ip,
                IsPrivateNetwork = true,
                Country = "Yerel Ağ (LAN)",
                CountryCode = "LAN",
                City = "İç Ağ",
                Isp = "Özel Ağ Aralığı (RFC 1918 / Loopback)",
                RiskVerdict = "Yerel Ağ",
                Summary = $"{ip} yerel/özel ağ adresidir; harici tehdit istihbaratı veritabanlarında listelenmez.",
                CheckedAtUtc = DateTime.UtcNow
            };
            await _repository.SaveThreatIntelCacheAsync(priv, ct);
            return priv;
        }

        var settings = await _repository.GetSoarSettingsAsync(ct);
        var result = new ThreatIntelResult
        {
            IpAddress = ip,
            IsPrivateNetwork = false,
            CheckedAtUtc = DateTime.UtcNow
        };

        var client = _httpClientFactory.CreateClient("SoarHttp");

        // 1. Ücretsiz GeoIP (ip-api.com — API anahtarı gerektirmez)
        try
        {
            string geoUrl = $"http://ip-api.com/json/{Uri.EscapeDataString(ip)}?fields=status,country,countryCode,city,isp,proxy,hosting";
            using var geoResp = await client.GetAsync(geoUrl, ct);
            if (geoResp.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(await geoResp.Content.ReadAsStringAsync(ct));
                var root = doc.RootElement;
                if (root.TryGetProperty("status", out var st) && st.GetString() == "success")
                {
                    result.Country = root.TryGetProperty("country", out var c) ? c.GetString() : null;
                    result.CountryCode = root.TryGetProperty("countryCode", out var cc) ? cc.GetString() : null;
                    result.City = root.TryGetProperty("city", out var ctProp) ? ctProp.GetString() : null;
                    result.Isp = root.TryGetProperty("isp", out var isp) ? isp.GetString() : null;
                    result.IsProxyOrVpn = root.TryGetProperty("proxy", out var pr) && pr.GetBoolean();
                    result.IsHosting = root.TryGetProperty("hosting", out var hs) && hs.GetBoolean();
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "GeoIP sorgusu başarısız: {Ip}", ip);
        }

        // 2. AbuseIPDB API v2 (API anahtarı girildiyse)
        if (!string.IsNullOrWhiteSpace(settings.AbuseIpDbApiKey))
        {
            try
            {
                using var req = new HttpRequestMessage(
                    HttpMethod.Get,
                    $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays=90");
                req.Headers.Add("Key", settings.AbuseIpDbApiKey.Trim());
                req.Headers.Add("Accept", "application/json");

                using var resp = await client.SendAsync(req, ct);
                if (resp.IsSuccessStatusCode)
                {
                    using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
                    if (doc.RootElement.TryGetProperty("data", out var data))
                    {
                        if (data.TryGetProperty("abuseConfidenceScore", out var sc)) result.AbuseConfidenceScore = sc.GetInt32();
                        if (data.TryGetProperty("totalReports", out var tr)) result.AbuseTotalReports = tr.GetInt32();
                        if (string.IsNullOrEmpty(result.CountryCode) && data.TryGetProperty("countryCode", out var cc))
                            result.CountryCode = cc.GetString();
                        if (string.IsNullOrEmpty(result.Isp) && data.TryGetProperty("isp", out var isp))
                            result.Isp = isp.GetString();
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "AbuseIPDB sorgusu başarısız: {Ip}", ip);
            }
        }

        // 3. VirusTotal API v3 (API anahtarı girildiyse)
        if (!string.IsNullOrWhiteSpace(settings.VirusTotalApiKey))
        {
            try
            {
                using var req = new HttpRequestMessage(
                    HttpMethod.Get,
                    $"https://www.virustotal.com/api/v3/ip_addresses/{Uri.EscapeDataString(ip)}");
                req.Headers.Add("x-apikey", settings.VirusTotalApiKey.Trim());

                using var resp = await client.SendAsync(req, ct);
                if (resp.IsSuccessStatusCode)
                {
                    using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
                    if (doc.RootElement.TryGetProperty("data", out var data) &&
                        data.TryGetProperty("attributes", out var attrs) &&
                        attrs.TryGetProperty("last_analysis_stats", out var stats))
                    {
                        if (stats.TryGetProperty("malicious", out var mal)) result.VirusTotalMalicious = mal.GetInt32();
                        if (stats.TryGetProperty("suspicious", out var susp)) result.VirusTotalSuspicious = susp.GetInt32();
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "VirusTotal sorgusu başarısız: {Ip}", ip);
            }
        }

        // Risk kararı ve özet üret
        result.RiskVerdict = ComputeVerdict(result);
        result.Summary = BuildSummary(result, settings);

        await _repository.SaveThreatIntelCacheAsync(result, ct);
        await _repository.AddSoarActionLogAsync(
            "ThreatIntel",
            ip,
            "Success",
            $"{result.RiskVerdict} | Konum: {result.Country ?? "Bilinmiyor"} ({result.Isp ?? "-"})",
            ct);

        return result;
    }

    private static string ComputeVerdict(ThreatIntelResult r)
    {
        if ((r.AbuseConfidenceScore ?? 0) >= 75 || (r.VirusTotalMalicious ?? 0) >= 3)
            return "Kritik / Zararlı";
        if ((r.AbuseConfidenceScore ?? 0) >= 30 || (r.VirusTotalMalicious ?? 0) >= 1 || (r.VirusTotalSuspicious ?? 0) >= 2)
            return "Yüksek Risk";
        if (r.IsProxyOrVpn || r.IsHosting)
            return "Şüpheli (VPN / Veri Merkezi)";
        if (!string.IsNullOrEmpty(r.Country))
            return "Düşük / Orta Risk";
        return "Çevrimdışı / Bilgi Alınamadı";
    }

    private static string BuildSummary(ThreatIntelResult r, SoarSettings settings)
    {
        var parts = new List<string>();
        if (!string.IsNullOrEmpty(r.Country))
            parts.Add($"Konum: {r.Country}{(string.IsNullOrEmpty(r.City) ? "" : ", " + r.City)} ({r.CountryCode})");
        if (!string.IsNullOrEmpty(r.Isp))
            parts.Add($"ISP: {r.Isp}");
        if (r.IsProxyOrVpn) parts.Add("Tor/VPN/Proxy tespit edildi");
        if (r.IsHosting) parts.Add("Hosting/Sunucu IP'si (Bot/Tarayıcı riski)");
        if (r.AbuseConfidenceScore.HasValue)
            parts.Add($"AbuseIPDB Skoru: %{r.AbuseConfidenceScore} ({r.AbuseTotalReports ?? 0} rapor)");
        else if (string.IsNullOrWhiteSpace(settings.AbuseIpDbApiKey))
            parts.Add("AbuseIPDB: API anahtarı tanımlanmadı (SOAR sekmesinden ücretsiz ekleyebilirsiniz)");
        if (r.VirusTotalMalicious.HasValue)
            parts.Add($"VirusTotal: {r.VirusTotalMalicious} zararlı / {r.VirusTotalSuspicious ?? 0} şüpheli");

        return parts.Count > 0 ? string.Join(" • ", parts) : "Harici tehdit servisine ulaşılamadı (internet bağlantısını kontrol edin).";
    }

    private static bool IsPrivateOrLoopback(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254);
        }
        return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal;
    }
}
