# 🛡️ SIEM Lite — Yeni Nesil Güvenlik Logları Analiz & SOAR Platformu

![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-0d0f13?style=flat-square&logo=windows&logoColor=b4ff39)
![.NET](https://img.shields.io/badge/.NET-8.0%20%2B%20VS%202017%20(.NET%204.7.2)-0d0f13?style=flat-square&logo=dotnet&logoColor=b4ff39)
![Database](https://img.shields.io/badge/Database-SQLite%20(Zero%20Setup)%20%7C%20MS%20SQL%20Server-0d0f13?style=flat-square&logo=sqlite&logoColor=b4ff39)
![License](https://img.shields.io/badge/License-MIT-b4ff39?style=flat-square)
![Author](https://img.shields.io/badge/Developer-Emir%20Uluay-ff3355?style=flat-square)

**SIEM Lite**, Windows sistemlerinden **gerçek zamanlı** güvenlik olay günlüklerini (`Security`, `System`, `Application`) ve harici klasörlere düşen log dosyalarını toplayıp **SQL tabanlı korelasyon kurallarıyla** siber saldırıları tespit eden, tehdit yakalandığında **SOAR otomasyonu** (Discord/Telegram bildirimi + **Fail2Ban tarzı süreli Windows Firewall IP engelleme & Whitelist**) ile anında müdahale eden bağımsız bir güvenlik komuta merkezidir.

> **Geliştirici / Yapan Kişi:** **Emir Uluay**

---

## ⚡ Hızlı Kurulum (Son Kullanıcı — Sıfır Gereksinim)

Bilgisayarınızda **Visual Studio, .NET veya SQL Server kurulu olmasına gerek yoktur!**

[![SIEM Lite v1.0.0 İndir](https://img.shields.io/badge/İNDİR-SIEMLite--Setup--1.0.0--win--x64.exe-b4ff39?style=for-the-badge&logo=windows&logoColor=07080a)](https://github.com/Emiruluay/SIEM-Lite/releases/latest/download/SIEMLite-Setup-1.0.0-win-x64.exe)

1. Yukarıdaki butona tıklayarak veya [Releases](https://github.com/Emiruluay/SIEM-Lite/releases/latest) bölümünden **`SIEMLite-Setup-1.0.0-win-x64.exe`** kurulum dosyasını indirin.
2. Çift tıklayıp klasik **"İleri > İleri > Kur"** adımlarını tamamlayın *(Windows SmartScreen uyarısı çıkarsa **"Ek bilgi" → "Yine de çalıştır"** deyin)*.
3. Masaüstündeki **SIEM Lite** simgesine tıklayın:
   - Yönetici izni (UAC) onayının ardından siyah konsol penceresi açılmadan **doğrudan tarayıcınızda Komuta Merkezi açılır** (`http://127.0.0.1:5180`).
   - Uygulama Windows sağ alt **Sistem Tepsisi (Tray)** kalkan ikonuyla sessizce çalışmaya devam eder.
   - İlk açılışta `%LOCALAPPDATA%\SIEMLite\siemlite.db` SQLite veritabanı tüm tablo, indeks, kural ve View'larıyla otomatik oluşturulur.

---

## 🎯 Neler Yapar? (Temel Özellikler)

### 1. Gerçek Zamanlı Log Toplama (Canlı İzleme)
- **`EventLogWatcher` (Anlık Dinleyici):** Windows `Security`, `System` ve `Application` olaylarını ~1,5 saniye gecikmeyle canlı yakalar; XML yapısından dil bağımsız olarak `IpAddress`, `TargetUserName`, `DestPort`, `LogonType` ve `SubStatus` alanlarını ayrıştırır.
- **`FileSystemWatcher`:** `%LOCALAPPDATA%\SIEMLite\WatchLogs` klasörüne düşen `.log`, `.txt`, `.csv` dosyalarını (Firewall, Auth, SSH vb.) anlık takip edip bayt takibiyle mükerrersiz SQL'e aktarır.

### 2. Akıllı SQL Korelasyon Motoru (6 Kural — SQLite & MS SQL Server)
| Kural Kodu | Ne Tespit Eder? | Varsayılan Eşik | Seviye |
| :--- | :--- | :--- | :--- |
| `BRUTE_FORCE_IP` | Aynı IP'den kısa sürede çoklu hatalı giriş (`Event 4625`) | **1 dk'da 5+ deneme** | `High` / `Critical` |
| `BRUTE_FORCE_SUCCESS` | Çoklu `4625` sonrası aynı IP'den başarılı giriş (`4624`) | **10 dk'da 5+ hata + 1 başarı** | `Critical` |
| `PASSWORD_SPRAY` | Tek IP'den birden fazla farklı kullanıcı hesabına deneme | **10 dk'da 3+ farklı hesap** | `High` |
| `AFTER_HOURS_ACCESS` | Gece **02:00 – 06:00** arası admin oturumu (`4672`/`4624`) veya kritik dosya erişimi (`4663`) | **Gece 1+ olay** | `High` |
| `PORT_SCAN` | Kısa sürede çok fazla farklı hedef porta tarama/bağlantı (`5157` / `FileWatcher`) | **2 dk'da 8+ farklı port** | `High` / `Critical` |
| `ACCOUNT_LOCKOUT` | Hesap kilitlenmesi (`4740`) veya Denetim Günlüğü silinmesi (`1102`) | **Anında (1 olay)** | `Critical` |

### 3. SOAR Otomatik Müdahale & Fail2Ban Koruması
- **Tek Tıkla Toplu Engelleme & Otopilot Kalkanı:** Binlerce saldırgan IP olsa bile tek tek uğraşmanıza gerek yoktur; **"Tek Tıkla Tüm Tehditleri Engelle"** butonuyla açık alarmlardaki tüm tehdit IP'lerini anında banlayabilir veya **Otopilot Kalkanı**nı açarak yeni tespit edilen her saldırganın 0 müdahaleyle otomatik engellenmesini sağlayabilirsiniz.
- **Süreli Otomatik IP Engelleme (Fail2Ban):** Saldırgan IP'yi tek tıkla veya otomatik olarak Windows Güvenlik Duvarı'nda (`netsh advfirewall`) seçilen süre boyunca (`15 dk`, `30 dk`, `1 saat`, `24 saat` veya `Kalıcı`) engeller; süre dolduğunda arka plan servisi Firewall kuralını **otomatik kaldırır**.
- **Güvenli IP Beyaz Listesi (Whitelist — IP & CIDR):** Kendi bilgisayarınızı veya ofis alt ağınızı (`192.168.1.0/24`) koruma altına alır; beyaz listedeki IP'ler toplu engellemede veya otopilotta asla engellenmez.
- **Güvenli Simülasyon Modu:** Test ve sunumlarda gerçek Firewall kurallarına dokunmadan tüm akışı güvenle gösterebilirsiniz.
- **Discord Webhook & Telegram Bot:** Kritik/Yüksek alarmlarda telefona veya Discord kanalına anlık bildirim gönderir.

### 4. Tehdit İstihbaratı (Threat Intelligence)
- Şüpheli dış IP'lerin **ücretsiz GeoIP** (Ülke, Şehir, ISP, VPN/Proxy, Hosting) bilgilerini anahtarsız gösterir.
- İsteğe bağlı **AbuseIPDB API v2** ve **VirusTotal API v3** anahtarlarıyla suistimal güven skorunu ve zararlı motor tespitlerini 6 saatlik SQL önbelleğiyle sunar.

### 5. Yönetici Özeti (YBS) & Tek Tıkla Raporlama
- **Dairesel SVG Güvenlik Risk Radarı (`0–100`)**, **Canlı Görev Anlatıcısı**, **En Çok Saldırı Alan Saatler**, **En Sık Olay Türleri** ve **Şiddet Dağılımı** grafikleri.
- **Tek Tıkla PDF Olay Müdahale Raporu** (`Emir Uluay` imzalı, yazdırılabilir kurumsal format) ve **Türkçe Microsoft Excel uyumlu (UTF-8 BOM) CSV** dışa aktarımı.
- **6 Senaryolu Yerleşik Saldırı Simülatörü:** Sisteme zarar vermeden 1 saniyede tüm korelasyon kurallarını canlı test etmenizi sağlar.

---

## 🏗️ Sistem Mimarisi

```mermaid
flowchart LR
    A["Windows Event Logs<br/>(Security / System / App)"] --> C["C# Canlı Toplayıcı<br/>(EventLogWatcher + FileSystemWatcher)"]
    B["WatchLogs Klasörü<br/>(.log / .txt / .csv)"] --> C
    C --> D["SQL Veritabanı<br/>(SQLite veya MS SQL Server)"]
    D --> E["SQL Korelasyon Motoru<br/>(6 Akıllı Kural + View'lar)"]
    E --> F["SOAR Orkestratörü<br/>(Discord / Telegram / Fail2Ban Firewall)"]
    E --> G["Yeni Nesil Komuta Merkezi<br/>(Risk Radarı + Threat Intel + PDF/Excel)"]
```

---

## 🔄 Kurumsal MS SQL Server Moduna Geçiş (İsteğe Bağlı)

Uygulama varsayılan olarak sıfır kurulumlu **SQLite** ile başlar. Microsoft SQL Server (`.\SQLEXPRESS`, LocalDB vb.) kullanmak için `appsettings.json` (veya VS 2017 sürümünde `App.config`) içinde sağlayıcıyı değiştirmeniz yeterlidir:

```json
{
  "DatabaseProvider": "SqlServer",
  "ConnectionStrings": {
    "SiemDb": "Server=.\\SQLEXPRESS;Database=SiemLiteDb;Trusted_Connection=True;TrustServerCertificate=True;MultipleActiveResultSets=True;"
  }
}
```
`sql/01_schema.sql`, `02_views.sql` ve `03_stored_procedures.sql` betikleri açılışta SQL Server üzerinde otomatik uygulanır.

---

## 🛠️ Geliştiriciler İçin Derleme

Projede iki tam uyumlu sürüm birlikte yer alır:
- **`.NET 8` Tek Dosya Standalone + Inno Setup:** `SiemLite.sln` (`src/SiemLite.Web`)
  ```powershell
  powershell -ExecutionPolicy Bypass -File "installer\build-release.ps1"
  ```
- **Visual Studio 2017 (`.NET Framework 4.7.2` / C# 7.3):** `SiemLite.VS2017.sln` (`src/SiemLite.VS2017`) — Doğrudan Visual Studio 2017'de açıp `F5` ile çalıştırabilirsiniz.

---

## 📄 Lisans

Bu proje **MIT Lisansı** ile lisanslanmıştır. Detaylar için [LICENSE](LICENSE) dosyasına bakabilirsiniz.  
**Geliştirici:** Emir Uluay
