using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;
using SiemLite.VS2017.Data;

namespace SiemLite.VS2017.Services
{
    public sealed class TrayApplicationContext : ApplicationContext
    {
        private readonly NotifyIcon _notifyIcon;
        private readonly string _url;
        private readonly WindowsEventLogCollector _collector;
        private readonly IDatabaseInitializer _dbInit;
        private readonly Action _onExit;
        private bool _exiting;

        public TrayApplicationContext(string url, WindowsEventLogCollector collector, IDatabaseInitializer dbInit, Action onExit)
        {
            _url = url;
            _collector = collector;
            _dbInit = dbInit;
            _onExit = onExit;

            var menu = new ContextMenuStrip();

            var openItem = new ToolStripMenuItem("Paneli Tarayıcıda Aç");
            openItem.Font = new Font(menu.Font, FontStyle.Bold);
            openItem.Click += (s, e) => OpenUrl(_url);

            var collectItem = new ToolStripMenuItem("Logları Şimdi Topla");
            collectItem.Click += async (s, e) =>
            {
                try
                {
                    var res = await _collector.CollectOnceAsync();
                    _notifyIcon.ShowBalloonTip(3000, "SIEM Lite", res.TotalCollected + " yeni kayıt veritabanına eklendi.", ToolTipIcon.Info);
                }
                catch (Exception ex)
                {
                    _notifyIcon.ShowBalloonTip(4000, "SIEM Lite — Hata", ex.Message, ToolTipIcon.Error);
                }
            };

            var aboutItem = new ToolStripMenuItem("Hakkında (Emir Uluay)");
            aboutItem.Click += (s, e) => MessageBox.Show(
                "SIEM Lite — Güvenlik Logları Analiz & SOAR Sistemi (v1.0.0)\n" +
                "Geliştirici: Emir Uluay\n\n" +
                "• Windows Security, System, Application olay günlüklerini ve WatchLogs klasörünü canlı dinler.\n" +
                "• SQL kurallarıyla Brute-Force, Password Spraying, Mesai Dışı Erişim ve Port Taramasını yakalar.\n" +
                "• Discord/Telegram bildirimi, Windows Firewall IP engelleme, Threat Intel ve PDF/Excel raporlama sunar.",
                "SIEM Lite Hakkında — Emir Uluay",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);

            var exitItem = new ToolStripMenuItem("Çıkış (SIEM Lite'ı Kapat)");
            exitItem.Click += (s, e) => ExitApp();

            menu.Items.Add(openItem);
            menu.Items.Add(collectItem);
            if (_dbInit.ProviderName.Equals("SQLite", StringComparison.OrdinalIgnoreCase))
            {
                var folderItem = new ToolStripMenuItem("Veritabanı (SQLite) Klasörünü Aç");
                folderItem.Click += (s, e) =>
                {
                    try
                    {
                        string dir = Path.GetDirectoryName(_dbInit.DatabaseLocationDescription);
                        if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
                            Process.Start("explorer.exe", "\"" + dir + "\"");
                    }
                    catch { }
                };
                menu.Items.Add(folderItem);
            }
            menu.Items.Add(aboutItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(exitItem);

            _notifyIcon = new NotifyIcon
            {
                Icon = SystemIcons.Shield,
                Text = "SIEM Lite (" + _dbInit.ProviderName + ") — " + _url,
                ContextMenuStrip = menu,
                Visible = true
            };
            _notifyIcon.DoubleClick += (s, e) => OpenUrl(_url);
            _notifyIcon.BalloonTipClicked += (s, e) => OpenUrl(_url);
            _notifyIcon.ShowBalloonTip(3500, "SIEM Lite Başlatıldı", "Güvenlik paneli tarayıcıda açıldı. Kapatmak için bu ikona sağ tıklayın.", ToolTipIcon.Info);
        }

        public static void OpenUrl(string url)
        {
            try
            {
                Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
            }
            catch { }
        }

        private void ExitApp()
        {
            if (_exiting) return;
            _exiting = true;
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
            try { _onExit(); } catch { }
            ExitThread();
        }
    }
}
