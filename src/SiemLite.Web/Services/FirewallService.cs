using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using SiemLite.Web.Data;
using SiemLite.Web.Models;

namespace SiemLite.Web.Services;

/// <summary>
/// Fail2Ban mantığıyla çalışan SOAR Windows Güvenlik Duvarı servisi:
/// - Beyaz Liste (Whitelist: tek IP veya IPv4 CIDR alt ağı örn. 192.168.1.0/24) koruması
/// - Süreli Ban (15/30/60 dk vb.) veya Kalıcı Ban
/// - Süresi dolan banların arka planda otomatik kaldırılması (Auto-Unban)
/// </summary>
public sealed class FirewallService
{
    private readonly ISiemRepository _repository;
    private readonly ILogger<FirewallService> _logger;

    public FirewallService(ISiemRepository repository, ILogger<FirewallService> logger)
    {
        _repository = repository;
        _logger = logger;
    }

    public async Task<(bool Success, string Message, BlockedIpRecord? Record)> BlockIpAsync(
        string rawIp,
        string? reason,
        bool? forceRealFirewall = null,
        int? durationMinutes = null,
        CancellationToken ct = default)
    {
        if (!IPAddress.TryParse(rawIp?.Trim(), out var parsedIp))
        {
            return (false, "Geçerli bir IPv4 veya IPv6 adresi girin.", null);
        }

        string ip = parsedIp.ToString();
        if (IPAddress.IsLoopback(parsedIp) || ip == "0.0.0.0" || ip == "::")
        {
            return (false, "Sistem koruması: Yerel loopback (127.0.0.1 / ::1) adresi engellenemez.", null);
        }

        // 1. Beyaz Liste (Whitelist) kontrolü
        var whitelistMatch = await FindWhitelistMatchAsync(parsedIp, ct);
        if (whitelistMatch is not null)
        {
            string skipMsg = $"Beyaz Liste koruması: {ip} adresi \"{whitelistMatch.Label}\" ({whitelistMatch.IpOrCidr}) kuralıyla korunduğu için engellenmedi.";
            await _repository.AddSoarActionLogAsync("WhitelistSkip", ip, "Simulated", skipMsg, ct);
            return (false, skipMsg, null);
        }

        if (await _repository.IsIpBlockedAsync(ip, ct))
        {
            return (true, $"{ip} adresi zaten engellenmiş durumda.", null);
        }

        var settings = await _repository.GetSoarSettingsAsync(ct);
        bool useRealFirewall = forceRealFirewall ?? !settings.FirewallSimulationMode;
        int effectiveDuration = durationMinutes.HasValue
            ? Math.Clamp(durationMinutes.Value, 0, 43200)
            : Math.Clamp(settings.DefaultBanDurationMinutes, 0, 43200);

        DateTime? expiresAtUtc = effectiveDuration > 0
            ? DateTime.UtcNow.AddMinutes(effectiveDuration)
            : null;

        string durationText = effectiveDuration > 0 ? $"{effectiveDuration} dakika (Otomatik açılır)" : "Kalıcı";
        string ruleName = $"SIEMLite_Block_{ip.Replace(':', '_')}";
        string blockReason = string.IsNullOrWhiteSpace(reason) ? "SIEM Lite güvenlik engeli" : reason.Trim();

        string mode;
        string details;

        if (useRealFirewall)
        {
            var (exitCode, output) = await RunNetshAsync(
                $"advfirewall firewall add rule name=\"{ruleName}\" dir=in action=block remoteip={ip}",
                ct);

            if (exitCode == 0)
            {
                mode = "RealFirewall";
                details = $"Windows Firewall engeli eklendi: {ip} | Süre: {durationText} | Kural: {ruleName}";
            }
            else
            {
                _logger.LogWarning("netsh kuralı eklenemedi (Exit {Code}): {Out}", exitCode, output);
                return (false, $"Windows Güvenlik Duvarı kuralı eklenemedi (Yönetici yetkisi gerekir): {output}", null);
            }
        }
        else
        {
            mode = "Simulation";
            details = $"[SİMÜLASYON] Firewall engeli kaydedildi: {ip} | Süre: {durationText}";
        }

        var record = await _repository.AddBlockedIpAsync(ip, blockReason, mode, ruleName, expiresAtUtc, ct);
        await _repository.AddSoarActionLogAsync(
            "FirewallBlock",
            ip,
            useRealFirewall ? "Success" : "Simulated",
            details,
            ct);

        return (true, details, record);
    }

    public async Task<(bool Success, string Message)> UnblockIpAsync(
        string rawIp,
        bool isAutoExpired = false,
        CancellationToken ct = default)
    {
        if (!IPAddress.TryParse(rawIp?.Trim(), out var parsedIp))
        {
            return (false, "Geçerli bir IP adresi değil.");
        }

        string ip = parsedIp.ToString();
        string ruleName = $"SIEMLite_Block_{ip.Replace(':', '_')}";

        await RunNetshAsync($"advfirewall firewall delete rule name=\"{ruleName}\"", ct);

        bool updated = await _repository.MarkIpUnblockedAsync(ip, ct);
        string actionType = isAutoExpired ? "AutoUnban" : "FirewallUnblock";
        string details = isAutoExpired
            ? $"Ban süresi dolduğu için {ip} engeli otomatik kaldırıldı (Fail2Ban)."
            : $"IP engeli manuel kaldırıldı: {ip} (Kural: {ruleName})";

        await _repository.AddSoarActionLogAsync(actionType, ip, updated ? "Success" : "Simulated", details, ct);
        return (updated, updated ? details : $"{ip} için aktif engel bulunamadı.");
    }

    public async Task<int> ProcessExpiredBansAsync(CancellationToken ct = default)
    {
        var expired = await _repository.GetExpiredBlockedIpsAsync(ct);
        int count = 0;
        foreach (var item in expired)
        {
            var (ok, _) = await UnblockIpAsync(item.IpAddress, isAutoExpired: true, ct);
            if (ok) count++;
        }
        return count;
    }

    /// <summary>
    /// Açık alarmlardaki ve son 24 saatteki şüpheli tüm saldırgan IP'leri tek tıkla topluca engeller.
    /// Beyaz listedeki güvenli IP/CIDR'lar ve zaten engelli IP'ler otomatik atlanır.
    /// </summary>
    public async Task<(int TotalFound, int BlockedCount, int SkippedWhitelist, int AlreadyBlocked, int FailedCount, string Message)>
        BlockAllAttackingIpsAsync(int? durationMinutes = null, CancellationToken ct = default)
    {
        var alerts = await _repository.GetAlertsAsync(null, 200, ct);
        var suspIps = await _repository.GetTopSuspiciousIpsAsync(50, ct);

        var candidateIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in alerts)
        {
            if ((a.Status == "Open" || a.Status == "Investigating") &&
                !string.IsNullOrWhiteSpace(a.SourceIp) &&
                IPAddress.TryParse(a.SourceIp.Trim(), out var ip) &&
                !IPAddress.IsLoopback(ip))
            {
                candidateIps.Add(ip.ToString());
            }
        }
        foreach (var s in suspIps)
        {
            if (!string.IsNullOrWhiteSpace(s.SourceIp) &&
                IPAddress.TryParse(s.SourceIp.Trim(), out var ip) &&
                !IPAddress.IsLoopback(ip))
            {
                candidateIps.Add(ip.ToString());
            }
        }

        int blocked = 0, skippedWhitelist = 0, alreadyBlocked = 0, failed = 0;
        foreach (var ipStr in candidateIps)
        {
            if (await _repository.IsIpBlockedAsync(ipStr, ct))
            {
                alreadyBlocked++;
                continue;
            }

            if (IPAddress.TryParse(ipStr, out var parsed) && await FindWhitelistMatchAsync(parsed, ct) is not null)
            {
                skippedWhitelist++;
                continue;
            }

            var (ok, _, rec) = await BlockIpAsync(ipStr, "Tek tıkla toplu saldırgan engeli (Mass Block)", null, durationMinutes, ct);
            if (ok && rec is not null) blocked++;
            else if (ok) alreadyBlocked++;
            else failed++;
        }

        string msg = candidateIps.Count == 0
            ? "Engellenecek aktif saldırgan IP bulunamadı."
            : $"Toplu müdahale tamamlandı: {blocked} saldırgan IP engellendi" +
              (alreadyBlocked > 0 ? $", {alreadyBlocked} zaten engelli" : "") +
              (skippedWhitelist > 0 ? $", {skippedWhitelist} beyaz liste korundu" : "") +
              (failed > 0 ? $", {failed} başarısız" : "") + ".";

        if (candidateIps.Count > 0)
        {
            await _repository.AddSoarActionLogAsync("MassBlock", $"{candidateIps.Count} IP", blocked > 0 ? "Success" : "Simulated", msg, ct);
        }

        return (candidateIps.Count, blocked, skippedWhitelist, alreadyBlocked, failed, msg);
    }

    public async Task<(int UnblockedCount, string Message)> UnblockAllActiveIpsAsync(CancellationToken ct = default)
    {
        var active = await _repository.GetBlockedIpsAsync(activeOnly: true, ct);
        int count = 0;
        foreach (var b in active)
        {
            var (ok, _) = await UnblockIpAsync(b.IpAddress, isAutoExpired: false, ct);
            if (ok) count++;
        }

        string msg = count > 0
            ? $"Toplu kaldırma tamamlandı: {count} IP engeli kaldırıldı."
            : "Kaldırılacak aktif IP engeli bulunamadı.";

        if (count > 0)
        {
            await _repository.AddSoarActionLogAsync("MassUnblock", $"{count} IP", "Success", msg, ct);
        }

        return (count, msg);
    }

    public async Task<(bool Success, string Message, WhitelistIpRecord? Record)> AddToWhitelistAsync(
        string rawIpOrCidr,
        string? label,
        CancellationToken ct = default)
    {
        string normalized = (rawIpOrCidr ?? string.Empty).Trim();
        if (!TryValidateIpOrCidr(normalized, out string canonical))
        {
            return (false, "Geçerli bir IP (örn. 192.168.1.50) veya IPv4 CIDR alt ağı (örn. 192.168.1.0/24) girin.", null);
        }

        string cleanLabel = string.IsNullOrWhiteSpace(label) ? "Güvenli IP / Ağ" : label.Trim();
        var record = await _repository.AddWhitelistAsync(canonical, cleanLabel, ct);

        // Eğer tek bir IP eklendiyse ve şu an engelliyse engelini de otomatik kaldır
        if (!canonical.Contains('/') && await _repository.IsIpBlockedAsync(canonical, ct))
        {
            await UnblockIpAsync(canonical, isAutoExpired: false, ct);
        }

        await _repository.AddSoarActionLogAsync("WhitelistAdd", canonical, "Success", $"Beyaz listeye eklendi: {canonical} ({cleanLabel})", ct);
        return (true, $"{canonical} güvenli beyaz listeye eklendi.", record);
    }

    public async Task<WhitelistIpRecord?> FindWhitelistMatchAsync(IPAddress targetIp, CancellationToken ct = default)
    {
        var list = await _repository.GetWhitelistAsync(ct);
        foreach (var entry in list)
        {
            if (MatchesIpOrCidr(targetIp, entry.IpOrCidr))
                return entry;
        }
        return null;
    }

    public static bool TryValidateIpOrCidr(string input, out string canonical)
    {
        canonical = string.Empty;
        if (string.IsNullOrWhiteSpace(input)) return false;

        if (input.Contains('/'))
        {
            var parts = input.Split('/');
            if (parts.Length != 2) return false;
            if (!IPAddress.TryParse(parts[0].Trim(), out var netIp) || netIp.AddressFamily != AddressFamily.InterNetwork)
                return false;
            if (!int.TryParse(parts[1].Trim(), out int prefix) || prefix < 0 || prefix > 32)
                return false;
            canonical = $"{netIp}/{prefix}";
            return true;
        }

        if (IPAddress.TryParse(input, out var ip))
        {
            canonical = ip.ToString();
            return true;
        }

        return false;
    }

    public static bool MatchesIpOrCidr(IPAddress target, string entry)
    {
        if (string.IsNullOrWhiteSpace(entry)) return false;

        if (entry.Contains('/'))
        {
            var parts = entry.Split('/');
            if (parts.Length != 2) return false;
            if (target.AddressFamily != AddressFamily.InterNetwork) return false;
            if (!IPAddress.TryParse(parts[0], out var netIp) || netIp.AddressFamily != AddressFamily.InterNetwork) return false;
            if (!int.TryParse(parts[1], out int prefix) || prefix < 0 || prefix > 32) return false;

            uint targetVal = ToUInt32(target);
            uint netVal = ToUInt32(netIp);
            uint mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
            return (targetVal & mask) == (netVal & mask);
        }

        return IPAddress.TryParse(entry, out var exactIp) && exactIp.Equals(target);
    }

    private static uint ToUInt32(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    private static async Task<(int ExitCode, string Output)> RunNetshAsync(string arguments, CancellationToken ct)
    {
        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "netsh.exe",
                    Arguments = arguments,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            proc.Start();
            string stdout = await proc.StandardOutput.ReadToEndAsync(ct);
            string stderr = await proc.StandardError.ReadToEndAsync(ct);
            await proc.WaitForExitAsync(ct);
            string combined = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : $"{stdout.Trim()} {stderr.Trim()}".Trim();
            return (proc.ExitCode, combined);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }
}
