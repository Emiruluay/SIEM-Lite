using System.Diagnostics;
using System.Drawing;
using System.Runtime.Versioning;
using System.Windows.Forms;
using SiemLite.Web.Data;

namespace SiemLite.Web.Services;

/// <summary>
/// Siyah konsol penceresi olmadan Windows Sistem Tepsisinde (Notification Area) çalışan
/// ve kullanıcıya tarayıcıda paneli açma / log toplama / çıkış seçenekleri sunan masaüstü host.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class TrayApplicationContext : ApplicationContext
{
    private readonly NotifyIcon _notifyIcon;
    private readonly string _url;
    private readonly WindowsEventLogCollector _collector;
    private readonly IDatabaseInitializer _dbInitializer;
    private readonly Func<Task> _onExitAsync;
    private bool _exiting;

    public TrayApplicationContext(
        string url,
        WindowsEventLogCollector collector,
        IDatabaseInitializer dbInitializer,
        Func<Task> onExitAsync)
    {
        _url = url;
        _collector = collector;
        _dbInitializer = dbInitializer;
        _onExitAsync = onExitAsync;

        var menu = new ContextMenuStrip();

        var openItem = new ToolStripMenuItem("Paneli Tarayıcıda Aç")
        {
            Font = new Font(menu.Font, FontStyle.Bold)
        };
        openItem.Click += (_, _) => OpenUrl(_url);

        var collectItem = new ToolStripMenuItem("Logları Şimdi Topla");
        collectItem.Click += async (_, _) => await CollectNowAsync();

        var dbFolderItem = new ToolStripMenuItem($"Veritabanı ({_dbInitializer.ProviderName}) Klasörünü Aç");
        dbFolderItem.Click += (_, _) => OpenDatabaseFolder();

        var aboutItem = new ToolStripMenuItem("Hakkında (Emir Uluay)");
        aboutItem.Click += (_, _) => ShowAboutDialog();

        var exitItem = new ToolStripMenuItem("Çıkış (SIEM Lite'ı Kapat)");
        exitItem.Click += async (_, _) => await ExitApplicationAsync();

        menu.Items.Add(openItem);
        menu.Items.Add(collectItem);
        if (_dbInitializer.ProviderName.Equals("SQLite", StringComparison.OrdinalIgnoreCase))
        {
            menu.Items.Add(dbFolderItem);
        }
        menu.Items.Add(aboutItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(exitItem);

        _notifyIcon = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Text = $"SIEM Lite ({_dbInitializer.ProviderName}) — {_url}",
            ContextMenuStrip = menu,
            Visible = true
        };

        _notifyIcon.DoubleClick += (_, _) => OpenUrl(_url);
        _notifyIcon.BalloonTipClicked += (_, _) => OpenUrl(_url);

        _notifyIcon.ShowBalloonTip(
            4000,
            "SIEM Lite Başlatıldı",
            $"Güvenlik paneli tarayıcıda açıldı ({_dbInitializer.ProviderName}). Kapatmak için bu ikona sağ tıklayın.",
            ToolTipIcon.Info);
    }

    public static void OpenUrl(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = url,
                UseShellExecute = true
            });
        }
        catch
        {
            // Varsayılan tarayıcı açılamazsa sessizce geç
        }
    }

    private static void ShowAboutDialog()
    {
        MessageBox.Show(
            "SIEM Lite — Güvenlik Logları Analiz Sistemi (v1.0.0)\n" +
            "Geliştirici: Emir Uluay\n\n" +
            "Ne İşe Yarar?\n" +
            "• Windows Security, System ve Application olay günlüklerini gerçek zamanlı toplar.\n" +
            "• SQL analiz motoru ile Brute-Force (Event 4625), Password Spraying, Brute-Force sonrası başarılı giriş (4624), hesap kilitleme (4740) ve denetim günlüğü temizleme (1102) tehditlerini otomatik tespit eder.\n" +
            "• Canlı SOC web paneli üzerinden alarmları, şüpheli IP'leri ve kural eşiklerini yönetmenizi sağlar.",
            "SIEM Lite Hakkında — Emir Uluay",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
    }

    private async Task CollectNowAsync()
    {
        try
        {
            var result = await _collector.CollectOnceAsync();
            _notifyIcon.ShowBalloonTip(
                3500,
                "SIEM Lite — Log Toplama Tamamlandı",
                $"{result.TotalCollected} yeni kayıt veritabanına eklendi.",
                ToolTipIcon.Info);
        }
        catch (Exception ex)
        {
            _notifyIcon.ShowBalloonTip(
                4000,
                "SIEM Lite — Hata",
                $"Log toplama sırasında hata: {ex.Message}",
                ToolTipIcon.Error);
        }
    }

    private void OpenDatabaseFolder()
    {
        try
        {
            string? dir = Path.GetDirectoryName(_dbInitializer.DatabaseLocationDescription);
            if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = $"\"{dir}\"",
                    UseShellExecute = true
                });
            }
        }
        catch
        {
            // Explorer açılamazsa yoksay
        }
    }

    private async Task ExitApplicationAsync()
    {
        if (_exiting) return;
        _exiting = true;

        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();

        try
        {
            await _onExitAsync();
        }
        catch
        {
            // Kapanış hatalarını yut
        }
        finally
        {
            ExitThread();
        }
    }
}
