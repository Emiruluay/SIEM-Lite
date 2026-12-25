using Microsoft.AspNetCore.Mvc;
using SiemLite.Web.Data;
using SiemLite.Web.Models;
using SiemLite.Web.Services;

namespace SiemLite.Web.Controllers;

[ApiController]
[Route("api")]
public sealed class SiemApiController : ControllerBase
{
    private readonly ISiemRepository _repository;
    private readonly IDatabaseInitializer _dbInitializer;
    private readonly WindowsEventLogCollector _collector;
    private readonly LogFolderWatcherService _fileWatcher;
    private readonly AttackSimulatorService _simulator;
    private readonly SoarOrchestratorService _soar;
    private readonly NotificationService _notifications;
    private readonly FirewallService _firewall;
    private readonly ThreatIntelService _threatIntel;
    private readonly ReportService _reports;

    public SiemApiController(
        ISiemRepository repository,
        IDatabaseInitializer dbInitializer,
        WindowsEventLogCollector collector,
        LogFolderWatcherService fileWatcher,
        AttackSimulatorService simulator,
        SoarOrchestratorService soar,
        NotificationService notifications,
        FirewallService firewall,
        ThreatIntelService threatIntel,
        ReportService reports)
    {
        _repository = repository;
        _dbInitializer = dbInitializer;
        _collector = collector;
        _fileWatcher = fileWatcher;
        _simulator = simulator;
        _soar = soar;
        _notifications = notifications;
        _firewall = firewall;
        _threatIntel = threatIntel;
        _reports = reports;
    }

    [HttpGet("dashboard")]
    public async Task<IActionResult> GetDashboard(CancellationToken ct)
    {
        var summaryTask = _repository.GetDashboardSummaryAsync(ct);
        var trendTask = _repository.GetHourlyTrendAsync(ct);
        var suspiciousIpsTask = _repository.GetTopSuspiciousIpsAsync(10, ct);
        var topEventTypesTask = _repository.GetTopEventTypesAsync(8, ct);
        var channelDistTask = _repository.GetChannelDistributionAsync(ct);
        var severityDistTask = _repository.GetSeverityDistributionAsync(ct);
        var collectorStatesTask = _repository.GetAllCollectorStatesAsync(ct);
        var recentAlertsTask = _repository.GetAlertsAsync(null, 15, ct);

        await Task.WhenAll(
            summaryTask, trendTask, suspiciousIpsTask, topEventTypesTask,
            channelDistTask, severityDistTask, collectorStatesTask, recentAlertsTask);

        return Ok(new
        {
            summary = summaryTask.Result,
            hourlyTrend = trendTask.Result,
            topSuspiciousIps = suspiciousIpsTask.Result,
            topEventTypes = topEventTypesTask.Result,
            channelDistribution = channelDistTask.Result,
            severityDistribution = severityDistTask.Result,
            collectorStates = collectorStatesTask.Result,
            recentAlerts = recentAlertsTask.Result,
            machineName = Environment.MachineName,
            databaseProvider = _dbInitializer.ProviderName,
            databaseLocation = _dbInitializer.DatabaseLocationDescription,
            realtimeWatcherActive = _collector.IsRealtimeActive,
            watchFolderPath = _fileWatcher.WatchFolderPath,
            fileWatcherActive = _fileWatcher.IsWatching,
            serverTimeUtc = DateTime.UtcNow
        });
    }

    [HttpGet("logs")]
    public async Task<IActionResult> GetLogs(
        [FromQuery] string? channel,
        [FromQuery] string? severity,
        [FromQuery] int? eventId,
        [FromQuery] string? search,
        [FromQuery] int top = 120,
        CancellationToken ct = default)
    {
        var logs = await _repository.SearchLogsAsync(channel, severity, eventId, search, top, ct);
        return Ok(logs);
    }

    [HttpGet("alerts")]
    public async Task<IActionResult> GetAlerts(
        [FromQuery] string? status,
        [FromQuery] int top = 100,
        CancellationToken ct = default)
    {
        var alerts = await _repository.GetAlertsAsync(status, top, ct);
        return Ok(alerts);
    }

    [HttpPatch("alerts/{alertId:long}/status")]
    public async Task<IActionResult> UpdateAlertStatus(
        long alertId,
        [FromBody] UpdateAlertStatusRequest request,
        CancellationToken ct = default)
    {
        try
        {
            bool updated = await _repository.UpdateAlertStatusAsync(alertId, request.Status, request.AnalystNote, ct);
            if (!updated) return NotFound(new { message = "Alarm bulunamadı." });
            return Ok(new { alertId, status = request.Status });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new { message = ex.Message });
        }
    }

    [HttpGet("rules")]
    public async Task<IActionResult> GetRules(CancellationToken ct = default)
    {
        var rules = await _repository.GetRulesAsync(ct);
        return Ok(rules);
    }

    [HttpPut("rules/{ruleId:int}")]
    public async Task<IActionResult> UpdateRule(
        int ruleId,
        [FromBody] UpdateRuleRequest request,
        CancellationToken ct = default)
    {
        bool updated = await _repository.UpdateRuleAsync(ruleId, request, ct);
        if (!updated) return NotFound(new { message = "Kural bulunamadı." });
        return Ok(new { ruleId, message = "Kural güncellendi." });
    }

    [HttpPost("collect")]
    public async Task<IActionResult> TriggerCollect(CancellationToken ct = default)
    {
        var result = await _collector.CollectOnceAsync(ct);
        int fileCount = await _fileWatcher.ScanFolderOnceAsync(ct);
        result.TotalCollected += fileCount;
        result.ChannelStatuses["FileWatcher"] = $"OK ({fileCount} yeni satır)";
        return Ok(result);
    }

    [HttpPost("analyze")]
    public async Task<IActionResult> TriggerAnalysis(CancellationToken ct = default)
    {
        var result = await _soar.RunDetectionAndRespondAsync("ManualAnalysis", ct);
        return Ok(result);
    }

    [HttpPost("simulate/bruteforce")]
    public async Task<IActionResult> SimulateAttack(
        [FromBody] BruteForceSimulationRequest? request,
        CancellationToken ct = default)
    {
        var req = request ?? new BruteForceSimulationRequest();
        var (inserted, detection, ip, user) = await _simulator.SimulateAsync(req, ct);
        return Ok(new
        {
            insertedEvents = inserted,
            sourceIp = ip,
            targetUser = user,
            detectionResult = detection
        });
    }

    [HttpPost("filewatcher/demo")]
    public async Task<IActionResult> DropDemoLogFile(CancellationToken ct = default)
    {
        var (filePath, ingested) = await _fileWatcher.DropDemoLogFileAsync(ct);
        return Ok(new
        {
            filePath,
            fileName = Path.GetFileName(filePath),
            ingestedLines = ingested,
            watchFolder = _fileWatcher.WatchFolderPath
        });
    }

    // ==================== SOAR & FIREWALL ====================

    [HttpGet("soar/settings")]
    public async Task<IActionResult> GetSoarSettings(CancellationToken ct = default)
    {
        var settings = await _repository.GetSoarSettingsAsync(ct);
        return Ok(settings);
    }

    [HttpPut("soar/settings")]
    public async Task<IActionResult> SaveSoarSettings([FromBody] SoarSettings settings, CancellationToken ct = default)
    {
        await _repository.SaveSoarSettingsAsync(settings, ct);
        if (!string.IsNullOrWhiteSpace(settings.WatchFolderPath))
        {
            _fileWatcher.RestartWatcher(settings.WatchFolderPath);
        }
        return Ok(new { message = "SOAR ve entegrasyon ayarları kaydedildi." });
    }

    [HttpPost("soar/test-notify")]
    public async Task<IActionResult> TestNotifications(CancellationToken ct = default)
    {
        var (discordOk, telegramOk, msg) = await _notifications.SendTestAsync(ct);
        return Ok(new { discordSent = discordOk, telegramSent = telegramOk, message = msg });
    }

    [HttpGet("soar/actions")]
    public async Task<IActionResult> GetSoarActions([FromQuery] int top = 50, CancellationToken ct = default)
    {
        var logs = await _repository.GetSoarActionLogsAsync(top, ct);
        return Ok(logs);
    }

    [HttpGet("firewall/blocked")]
    public async Task<IActionResult> GetBlockedIps([FromQuery] bool activeOnly = false, CancellationToken ct = default)
    {
        var list = await _repository.GetBlockedIpsAsync(activeOnly, ct);
        return Ok(list);
    }

    [HttpPost("firewall/block")]
    public async Task<IActionResult> BlockIp([FromBody] BlockIpRequest req, CancellationToken ct = default)
    {
        var (ok, msg, record) = await _firewall.BlockIpAsync(req.IpAddress, req.Reason, req.ForceRealFirewall, req.DurationMinutes, ct);
        if (!ok) return BadRequest(new { message = msg });
        return Ok(new { message = msg, record });
    }

    [HttpPost("firewall/unblock")]
    public async Task<IActionResult> UnblockIp([FromBody] BlockIpRequest req, CancellationToken ct = default)
    {
        var (ok, msg) = await _firewall.UnblockIpAsync(req.IpAddress, isAutoExpired: false, ct);
        return Ok(new { success = ok, message = msg });
    }

    [HttpPost("firewall/block-all-threats")]
    public async Task<IActionResult> BlockAllThreats([FromBody] BlockIpRequest? req = null, CancellationToken ct = default)
    {
        var r = await _firewall.BlockAllAttackingIpsAsync(req?.DurationMinutes, ct);
        return Ok(new
        {
            totalFound = r.TotalFound,
            blockedCount = r.BlockedCount,
            skippedWhitelist = r.SkippedWhitelist,
            alreadyBlocked = r.AlreadyBlocked,
            failedCount = r.FailedCount,
            message = r.Message
        });
    }

    [HttpPost("firewall/unblock-all")]
    public async Task<IActionResult> UnblockAll(CancellationToken ct = default)
    {
        var (count, msg) = await _firewall.UnblockAllActiveIpsAsync(ct);
        return Ok(new { unblockedCount = count, message = msg });
    }

    [HttpGet("firewall/whitelist")]
    public async Task<IActionResult> GetWhitelist(CancellationToken ct = default)
    {
        var list = await _repository.GetWhitelistAsync(ct);
        return Ok(list);
    }

    [HttpPost("firewall/whitelist")]
    public async Task<IActionResult> AddWhitelist([FromBody] AddWhitelistRequest req, CancellationToken ct = default)
    {
        var (ok, msg, record) = await _firewall.AddToWhitelistAsync(req.IpOrCidr, req.Label, ct);
        if (!ok) return BadRequest(new { message = msg });
        return Ok(new { message = msg, record });
    }

    [HttpDelete("firewall/whitelist/{whitelistId:long}")]
    public async Task<IActionResult> RemoveWhitelist(long whitelistId, CancellationToken ct = default)
    {
        bool removed = await _repository.RemoveWhitelistAsync(whitelistId, ct);
        if (!removed) return BadRequest(new { message = "Kayıt silinemedi (127.0.0.1 sistem koruması silinemez)." });
        return Ok(new { message = "Beyaz liste kaydı silindi." });
    }

    // ==================== THREAT INTELLIGENCE ====================

    [HttpGet("threat-intel/{ip}")]
    public async Task<IActionResult> LookupThreatIntel(
        string ip,
        [FromQuery] bool refresh = false,
        CancellationToken ct = default)
    {
        var result = await _threatIntel.LookupIpAsync(ip, refresh, ct);
        return Ok(result);
    }

    // ==================== YBS & OLAY MÜDAHALE RAPORLARI ====================

    [HttpGet("reports/incident")]
    public async Task<IActionResult> GetIncidentReportHtml(CancellationToken ct = default)
    {
        string html = await _reports.BuildIncidentReportHtmlAsync(ct);
        return Content(html, "text/html; charset=utf-8");
    }

    [HttpGet("reports/alerts.csv")]
    public async Task<IActionResult> DownloadAlertsCsv(CancellationToken ct = default)
    {
        byte[] bytes = await _reports.BuildAlertsCsvAsync(ct);
        return File(bytes, "text/csv; charset=utf-8", $"SIEMLite-Alarmlar-{DateTime.Now:yyyyMMdd-HHmm}.csv");
    }

    [HttpGet("reports/logs.csv")]
    public async Task<IActionResult> DownloadLogsCsv(
        [FromQuery] string? channel,
        [FromQuery] string? severity,
        [FromQuery] int? eventId,
        [FromQuery] string? search,
        CancellationToken ct = default)
    {
        byte[] bytes = await _reports.BuildLogsCsvAsync(channel, severity, eventId, search, ct);
        return File(bytes, "text/csv; charset=utf-8", $"SIEMLite-Loglar-{DateTime.Now:yyyyMMdd-HHmm}.csv");
    }
}
