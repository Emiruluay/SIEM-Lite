using System;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using SiemLite.VS2017.Data;
using SiemLite.VS2017.Models;

namespace SiemLite.VS2017.Services
{
    public sealed class FirewallService
    {
        private readonly ISiemRepository _repository;

        public FirewallService(ISiemRepository repository)
        {
            _repository = repository;
        }

        public async Task<Tuple<bool, string, BlockedIpRecord>> BlockIpAsync(string rawIp, string reason, bool? forceReal = null, int? durationMinutes = null, CancellationToken ct = default(CancellationToken))
        {
            IPAddress parsedIp;
            if (string.IsNullOrWhiteSpace(rawIp) || !IPAddress.TryParse(rawIp.Trim(), out parsedIp))
                return Tuple.Create(false, "Geçerli bir IP adresi girin.", (BlockedIpRecord)null);

            string ip = parsedIp.ToString();
            if (IPAddress.IsLoopback(parsedIp) || ip == "0.0.0.0" || ip == "::")
                return Tuple.Create(false, "Sistem koruması: Yerel loopback (127.0.0.1) engellenemez.", (BlockedIpRecord)null);

            var wl = await FindWhitelistMatchAsync(parsedIp, ct);
            if (wl != null)
            {
                string skipMsg = "Beyaz Liste koruması: " + ip + " adresi \"" + wl.Label + "\" (" + wl.IpOrCidr + ") kuralıyla korunduğu için engellenmedi.";
                await _repository.AddSoarActionLogAsync("WhitelistSkip", ip, "Simulated", skipMsg, ct);
                return Tuple.Create(false, skipMsg, (BlockedIpRecord)null);
            }

            if (await _repository.IsIpBlockedAsync(ip, ct))
                return Tuple.Create(true, ip + " adresi zaten engellenmiş durumda.", (BlockedIpRecord)null);

            var settings = await _repository.GetSoarSettingsAsync(ct);
            bool useReal = forceReal.HasValue ? forceReal.Value : !settings.FirewallSimulationMode;
            int effDur = durationMinutes.HasValue ? Clamp(durationMinutes.Value, 0, 43200) : Clamp(settings.DefaultBanDurationMinutes, 0, 43200);
            DateTime? expiresAtUtc = effDur > 0 ? (DateTime?)DateTime.UtcNow.AddMinutes(effDur) : null;
            string durText = effDur > 0 ? (effDur + " dakika (Otomatik açılır)") : "Kalıcı";

            string ruleName = "SIEMLite_Block_" + ip.Replace(':', '_');
            string blockReason = string.IsNullOrWhiteSpace(reason) ? "SIEM Lite güvenlik engeli" : reason.Trim();

            string mode;
            string details;
            if (useReal)
            {
                var res = await RunNetshAsync("advfirewall firewall add rule name=\"" + ruleName + "\" dir=in action=block remoteip=" + ip);
                if (res.Item1 == 0)
                {
                    mode = "RealFirewall";
                    details = "Windows Firewall engeli eklendi: " + ip + " | Süre: " + durText;
                }
                else
                {
                    return Tuple.Create(false, "Windows Güvenlik Duvarı kuralı eklenemedi (Yönetici yetkisi gerekir): " + res.Item2, (BlockedIpRecord)null);
                }
            }
            else
            {
                mode = "Simulation";
                details = "[SİMÜLASYON] Firewall engeli kaydedildi: " + ip + " | Süre: " + durText;
            }

            var rec = await _repository.AddBlockedIpAsync(ip, blockReason, mode, ruleName, expiresAtUtc, ct);
            await _repository.AddSoarActionLogAsync("FirewallBlock", ip, useReal ? "Success" : "Simulated", details, ct);
            return Tuple.Create(true, details, rec);
        }

        public async Task<Tuple<bool, string>> UnblockIpAsync(string rawIp, bool isAutoExpired = false, CancellationToken ct = default(CancellationToken))
        {
            IPAddress parsedIp;
            if (string.IsNullOrWhiteSpace(rawIp) || !IPAddress.TryParse(rawIp.Trim(), out parsedIp))
                return Tuple.Create(false, "Geçerli bir IP adresi değil.");

            string ip = parsedIp.ToString();
            string ruleName = "SIEMLite_Block_" + ip.Replace(':', '_');
            await RunNetshAsync("advfirewall firewall delete rule name=\"" + ruleName + "\"");

            bool updated = await _repository.MarkIpUnblockedAsync(ip, ct);
            string act = isAutoExpired ? "AutoUnban" : "FirewallUnblock";
            string msg = isAutoExpired
                ? "Ban süresi dolduğu için " + ip + " engeli otomatik kaldırıldı (Fail2Ban)."
                : "IP engeli manuel kaldırıldı: " + ip;
            await _repository.AddSoarActionLogAsync(act, ip, updated ? "Success" : "Simulated", msg, ct);
            return Tuple.Create(updated, updated ? msg : ip + " için aktif engel bulunamadı.");
        }

        public async Task<int> ProcessExpiredBansAsync(CancellationToken ct = default(CancellationToken))
        {
            var expired = await _repository.GetExpiredBlockedIpsAsync(ct);
            int count = 0;
            foreach (var item in expired)
            {
                var r = await UnblockIpAsync(item.IpAddress, true, ct);
                if (r.Item1) count++;
            }
            return count;
        }

        public async Task<Tuple<int, int, int, int, int, string>> BlockAllAttackingIpsAsync(int? durationMinutes = null, CancellationToken ct = default(CancellationToken))
        {
            var alerts = await _repository.GetAlertsAsync(null, 200, ct);
            var suspIps = await _repository.GetTopSuspiciousIpsAsync(50, ct);

            var candidates = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var a in alerts)
            {
                IPAddress ip;
                if ((a.Status == "Open" || a.Status == "Investigating") && !string.IsNullOrWhiteSpace(a.SourceIp) && IPAddress.TryParse(a.SourceIp.Trim(), out ip) && !IPAddress.IsLoopback(ip))
                    candidates.Add(ip.ToString());
            }
            foreach (var s in suspIps)
            {
                IPAddress ip;
                if (!string.IsNullOrWhiteSpace(s.SourceIp) && IPAddress.TryParse(s.SourceIp.Trim(), out ip) && !IPAddress.IsLoopback(ip))
                    candidates.Add(ip.ToString());
            }

            int blocked = 0, skippedWl = 0, already = 0, failed = 0;
            foreach (var ipStr in candidates)
            {
                if (await _repository.IsIpBlockedAsync(ipStr, ct)) { already++; continue; }
                IPAddress parsed;
                if (IPAddress.TryParse(ipStr, out parsed) && await FindWhitelistMatchAsync(parsed, ct) != null) { skippedWl++; continue; }

                var r = await BlockIpAsync(ipStr, "Tek tıkla toplu saldırgan engeli (Mass Block)", null, durationMinutes, ct);
                if (r.Item1 && r.Item3 != null) blocked++;
                else if (r.Item1) already++;
                else failed++;
            }

            string msg = candidates.Count == 0
                ? "Engellenecek aktif saldırgan IP bulunamadı."
                : "Toplu müdahale tamamlandı: " + blocked + " saldırgan IP engellendi" +
                  (already > 0 ? ", " + already + " zaten engelli" : "") +
                  (skippedWl > 0 ? ", " + skippedWl + " beyaz liste korundu" : "") +
                  (failed > 0 ? ", " + failed + " başarısız" : "") + ".";

            if (candidates.Count > 0)
                await _repository.AddSoarActionLogAsync("MassBlock", candidates.Count + " IP", blocked > 0 ? "Success" : "Simulated", msg, ct);

            return Tuple.Create(candidates.Count, blocked, skippedWl, already, failed, msg);
        }

        public async Task<Tuple<int, string>> UnblockAllActiveIpsAsync(CancellationToken ct = default(CancellationToken))
        {
            var active = await _repository.GetBlockedIpsAsync(true, ct);
            int count = 0;
            foreach (var b in active)
            {
                var r = await UnblockIpAsync(b.IpAddress, false, ct);
                if (r.Item1) count++;
            }
            string msg = count > 0 ? "Toplu kaldırma tamamlandı: " + count + " IP engeli kaldırıldı." : "Kaldırılacak aktif IP engeli bulunamadı.";
            if (count > 0) await _repository.AddSoarActionLogAsync("MassUnblock", count + " IP", "Success", msg, ct);
            return Tuple.Create(count, msg);
        }

        public async Task<Tuple<bool, string, WhitelistIpRecord>> AddToWhitelistAsync(string rawIpOrCidr, string label, CancellationToken ct = default(CancellationToken))
        {
            string canonical;
            if (!TryValidateIpOrCidr((rawIpOrCidr ?? string.Empty).Trim(), out canonical))
                return Tuple.Create(false, "Geçerli bir IP (örn. 192.168.1.50) veya IPv4 CIDR alt ağı (örn. 192.168.1.0/24) girin.", (WhitelistIpRecord)null);

            string cleanLabel = string.IsNullOrWhiteSpace(label) ? "Güvenli IP / Ağ" : label.Trim();
            var rec = await _repository.AddWhitelistAsync(canonical, cleanLabel, ct);
            if (!canonical.Contains("/") && await _repository.IsIpBlockedAsync(canonical, ct))
                await UnblockIpAsync(canonical, false, ct);

            await _repository.AddSoarActionLogAsync("WhitelistAdd", canonical, "Success", "Beyaz listeye eklendi: " + canonical + " (" + cleanLabel + ")", ct);
            return Tuple.Create(true, canonical + " güvenli beyaz listeye eklendi.", rec);
        }

        public async Task<WhitelistIpRecord> FindWhitelistMatchAsync(IPAddress targetIp, CancellationToken ct = default(CancellationToken))
        {
            var list = await _repository.GetWhitelistAsync(ct);
            foreach (var e in list)
            {
                if (MatchesIpOrCidr(targetIp, e.IpOrCidr)) return e;
            }
            return null;
        }

        public static bool TryValidateIpOrCidr(string input, out string canonical)
        {
            canonical = string.Empty;
            if (string.IsNullOrWhiteSpace(input)) return false;
            if (input.Contains("/"))
            {
                var parts = input.Split('/');
                IPAddress netIp; int prefix;
                if (parts.Length != 2) return false;
                if (!IPAddress.TryParse(parts[0].Trim(), out netIp) || netIp.AddressFamily != AddressFamily.InterNetwork) return false;
                if (!int.TryParse(parts[1].Trim(), out prefix) || prefix < 0 || prefix > 32) return false;
                canonical = netIp + "/" + prefix;
                return true;
            }
            IPAddress ip;
            if (IPAddress.TryParse(input, out ip)) { canonical = ip.ToString(); return true; }
            return false;
        }

        public static bool MatchesIpOrCidr(IPAddress target, string entry)
        {
            if (string.IsNullOrWhiteSpace(entry)) return false;
            if (entry.Contains("/"))
            {
                var parts = entry.Split('/');
                IPAddress netIp; int prefix;
                if (parts.Length != 2 || target.AddressFamily != AddressFamily.InterNetwork) return false;
                if (!IPAddress.TryParse(parts[0], out netIp) || netIp.AddressFamily != AddressFamily.InterNetwork) return false;
                if (!int.TryParse(parts[1], out prefix) || prefix < 0 || prefix > 32) return false;
                uint mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
                return (ToUInt32(target) & mask) == (ToUInt32(netIp) & mask);
            }
            IPAddress exact;
            return IPAddress.TryParse(entry, out exact) && exact.Equals(target);
        }

        private static uint ToUInt32(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        private static int Clamp(int v, int min, int max) { return v < min ? min : (v > max ? max : v); }

        private static Task<Tuple<int, string>> RunNetshAsync(string arguments)
        {
            return Task.Run(() =>
            {
                try
                {
                    using (var proc = new Process())
                    {
                        proc.StartInfo = new ProcessStartInfo
                        {
                            FileName = "netsh.exe", Arguments = arguments,
                            RedirectStandardOutput = true, RedirectStandardError = true,
                            UseShellExecute = false, CreateNoWindow = true
                        };
                        proc.Start();
                        string stdout = proc.StandardOutput.ReadToEnd();
                        string stderr = proc.StandardError.ReadToEnd();
                        proc.WaitForExit(10000);
                        string msg = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : (stdout.Trim() + " " + stderr.Trim()).Trim();
                        return Tuple.Create(proc.ExitCode, msg);
                    }
                }
                catch (Exception ex) { return Tuple.Create(-1, ex.Message); }
            });
        }
    }
}
