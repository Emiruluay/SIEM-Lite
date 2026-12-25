using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json.Linq;
using SiemLite.VS2017.Data;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Services
{
    public sealed class ThreatIntelService
    {
        private readonly ISiemRepository _repository;
        private readonly HttpClient _http;

        public ThreatIntelService(ISiemRepository repository, HttpClient http)
        {
            _repository = repository;
            _http = http;
        }

        public async Task<ThreatIntelResult> LookupIpAsync(string rawIp, bool forceRefresh = false, CancellationToken ct = default(CancellationToken))
        {
            IPAddress parsedIp;
            if (string.IsNullOrWhiteSpace(rawIp) || !IPAddress.TryParse(rawIp.Trim(), out parsedIp))
                return new ThreatIntelResult { IpAddress = rawIp ?? string.Empty, RiskVerdict = "Geçersiz IP", Summary = "Geçerli bir IP adresi değil." };

            string ip = parsedIp.ToString();
            if (!forceRefresh)
            {
                var cached = await _repository.GetCachedThreatIntelAsync(ip, TimeSpan.FromHours(6), ct);
                if (cached != null) return cached;
            }

            if (IsPrivate(parsedIp))
            {
                var priv = new ThreatIntelResult
                {
                    IpAddress = ip, IsPrivateNetwork = true, Country = "Yerel Ağ (LAN)", CountryCode = "LAN",
                    City = "İç Ağ", Isp = "Özel Ağ Aralığı (RFC 1918 / Loopback)", RiskVerdict = "Yerel Ağ",
                    Summary = ip + " yerel/özel ağ adresidir; harici tehdit veritabanlarında listelenmez.", CheckedAtUtc = DateTime.UtcNow
                };
                await _repository.SaveThreatIntelCacheAsync(priv, ct);
                return priv;
            }

            var settings = await _repository.GetSoarSettingsAsync(ct);
            var result = new ThreatIntelResult { IpAddress = ip, CheckedAtUtc = DateTime.UtcNow };

            try
            {
                string geoUrl = "http://ip-api.com/json/" + Uri.EscapeDataString(ip) + "?fields=status,country,countryCode,city,isp,proxy,hosting";
                using (var resp = await _http.GetAsync(geoUrl, ct))
                {
                    if (resp.IsSuccessStatusCode)
                    {
                        var jo = JObject.Parse(await resp.Content.ReadAsStringAsync());
                        if ((string)jo["status"] == "success")
                        {
                            result.Country = (string)jo["country"];
                            result.CountryCode = (string)jo["countryCode"];
                            result.City = (string)jo["city"];
                            result.Isp = (string)jo["isp"];
                            result.IsProxyOrVpn = jo["proxy"] != null && (bool)jo["proxy"];
                            result.IsHosting = jo["hosting"] != null && (bool)jo["hosting"];
                        }
                    }
                }
            }
            catch { }

            if (!string.IsNullOrWhiteSpace(settings.AbuseIpDbApiKey))
            {
                try
                {
                    using (var req = new HttpRequestMessage(HttpMethod.Get, "https://api.abuseipdb.com/api/v2/check?ipAddress=" + Uri.EscapeDataString(ip) + "&maxAgeInDays=90"))
                    {
                        req.Headers.Add("Key", settings.AbuseIpDbApiKey.Trim());
                        req.Headers.Add("Accept", "application/json");
                        using (var resp = await _http.SendAsync(req, ct))
                        {
                            if (resp.IsSuccessStatusCode)
                            {
                                var data = JObject.Parse(await resp.Content.ReadAsStringAsync())["data"];
                                if (data != null)
                                {
                                    result.AbuseConfidenceScore = (int?)data["abuseConfidenceScore"];
                                    result.AbuseTotalReports = (int?)data["totalReports"];
                                    if (string.IsNullOrEmpty(result.Isp)) result.Isp = (string)data["isp"];
                                }
                            }
                        }
                    }
                }
                catch { }
            }

            if (!string.IsNullOrWhiteSpace(settings.VirusTotalApiKey))
            {
                try
                {
                    using (var req = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/ip_addresses/" + Uri.EscapeDataString(ip)))
                    {
                        req.Headers.Add("x-apikey", settings.VirusTotalApiKey.Trim());
                        using (var resp = await _http.SendAsync(req, ct))
                        {
                            if (resp.IsSuccessStatusCode)
                            {
                                var stats = JObject.Parse(await resp.Content.ReadAsStringAsync())["data"]?["attributes"]?["last_analysis_stats"];
                                if (stats != null)
                                {
                                    result.VirusTotalMalicious = (int?)stats["malicious"];
                                    result.VirusTotalSuspicious = (int?)stats["suspicious"];
                                }
                            }
                        }
                    }
                }
                catch { }
            }

            result.RiskVerdict = ComputeVerdict(result);
            result.Summary = BuildSummary(result, settings);
            await _repository.SaveThreatIntelCacheAsync(result, ct);
            await _repository.AddSoarActionLogAsync("ThreatIntel", ip, "Success", result.RiskVerdict + " | Konum: " + (result.Country ?? "Bilinmiyor"), ct);
            return result;
        }

        private static string ComputeVerdict(ThreatIntelResult r)
        {
            if ((r.AbuseConfidenceScore ?? 0) >= 75 || (r.VirusTotalMalicious ?? 0) >= 3) return "Kritik / Zararlı";
            if ((r.AbuseConfidenceScore ?? 0) >= 30 || (r.VirusTotalMalicious ?? 0) >= 1) return "Yüksek Risk";
            if (r.IsProxyOrVpn || r.IsHosting) return "Şüpheli (VPN / Veri Merkezi)";
            if (!string.IsNullOrEmpty(r.Country)) return "Düşük / Orta Risk";
            return "Çevrimdışı / Bilgi Alınamadı";
        }

        private static string BuildSummary(ThreatIntelResult r, SoarSettings s)
        {
            var parts = new List<string>();
            if (!string.IsNullOrEmpty(r.Country)) parts.Add("Konum: " + r.Country + (string.IsNullOrEmpty(r.City) ? "" : ", " + r.City));
            if (!string.IsNullOrEmpty(r.Isp)) parts.Add("ISP: " + r.Isp);
            if (r.IsProxyOrVpn) parts.Add("VPN/Proxy tespit edildi");
            if (r.IsHosting) parts.Add("Hosting/Sunucu IP");
            if (r.AbuseConfidenceScore.HasValue) parts.Add("AbuseIPDB: %" + r.AbuseConfidenceScore + " (" + (r.AbuseTotalReports ?? 0) + " rapor)");
            else if (string.IsNullOrWhiteSpace(s.AbuseIpDbApiKey)) parts.Add("AbuseIPDB API anahtarı tanımlanmadı");
            if (r.VirusTotalMalicious.HasValue) parts.Add("VirusTotal: " + r.VirusTotalMalicious + " zararlı");
            return parts.Count > 0 ? string.Join(" • ", parts) : "Harici tehdit servisine ulaşılamadı.";
        }

        private static bool IsPrivate(IPAddress ip)
        {
            if (IPAddress.IsLoopback(ip)) return true;
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
            }
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal;
        }
    }
}
