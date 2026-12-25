using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

namespace SiemLite.Web.Data;

/// <summary>
/// SQL Server kullanıldığında sql/01_schema.sql, 02_views.sql ve 03_stored_procedures.sql
/// betiklerini diskten veya tek dosya .exe gömülü kaynaklarından okuyup idempotent uygular.
/// </summary>
public sealed class DatabaseInitializer : IDatabaseInitializer
{
    private static readonly Regex GoBatchRegex = new(@"^\s*GO\s*$", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly string _connectionString;
    private readonly IHostEnvironment _env;
    private readonly ILogger<DatabaseInitializer> _logger;

    public string ProviderName => "SQL Server";
    public string DatabaseLocationDescription
    {
        get
        {
            var csb = new SqlConnectionStringBuilder(_connectionString);
            return $"{csb.DataSource} / {csb.InitialCatalog}";
        }
    }

    public DatabaseInitializer(
        IConfiguration configuration,
        IHostEnvironment env,
        ILogger<DatabaseInitializer> logger)
    {
        _connectionString = configuration.GetConnectionString("SiemDb")
            ?? throw new InvalidOperationException("ConnectionStrings:SiemDb tanımlanmamış.");
        _env = env;
        _logger = logger;
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        var csb = new SqlConnectionStringBuilder(_connectionString);
        string targetDatabase = string.IsNullOrWhiteSpace(csb.InitialCatalog) ? "SiemLiteDb" : csb.InitialCatalog;

        // 1. Önce master'a bağlanıp hedef veritabanı yoksa oluştur
        var masterCsb = new SqlConnectionStringBuilder(_connectionString)
        {
            InitialCatalog = "master"
        };

        await using (var masterConn = new SqlConnection(masterCsb.ConnectionString))
        {
            await masterConn.OpenAsync(ct);
            await using var createCmd = masterConn.CreateCommand();
            createCmd.CommandText = $"IF DB_ID(N'{targetDatabase.Replace("'", "''")}') IS NULL CREATE DATABASE [{targetDatabase.Replace("]", "]]")}];";
            await createCmd.ExecuteNonQueryAsync(ct);
        }

        // 2. SQL script dosyalarını diskten veya gömülü kaynaklardan okuyup sırayla uygula
        string? sqlDir = TryResolveSqlDirectory();
        string[] scripts = ["01_schema.sql", "02_views.sql", "03_stored_procedures.sql"];

        await using var conn = new SqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        foreach (var fileName in scripts)
        {
            string? sql = await ReadSqlScriptAsync(sqlDir, fileName, ct);
            if (string.IsNullOrWhiteSpace(sql))
            {
                _logger.LogWarning("SQL betiği bulunamadı: {FileName}", fileName);
                continue;
            }

            var batches = GoBatchRegex.Split(sql);

            foreach (var rawBatch in batches)
            {
                string batch = rawBatch.Trim();
                if (string.IsNullOrWhiteSpace(batch)) continue;

                string stripped = StripLeadingComments(batch);
                if (string.IsNullOrWhiteSpace(stripped)) continue;
                if (stripped.Contains("CREATE DATABASE", StringComparison.OrdinalIgnoreCase)) continue;
                if (stripped.StartsWith("USE ", StringComparison.OrdinalIgnoreCase) && !stripped.Contains('\n')) continue;

                await using var cmd = conn.CreateCommand();
                cmd.CommandText = batch;
                cmd.CommandTimeout = 60;
                await cmd.ExecuteNonQueryAsync(ct);
            }

            _logger.LogInformation("SQL betiği başarıyla uygulandı: {FileName}", fileName);
        }
    }

    private static string StripLeadingComments(string sql)
    {
        var lines = sql.Split('\n');
        int idx = 0;
        while (idx < lines.Length)
        {
            var trimmed = lines[idx].Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith("--"))
                idx++;
            else
                break;
        }
        return string.Join('\n', lines.Skip(idx)).Trim();
    }

    private static async Task<string?> ReadSqlScriptAsync(string? sqlDir, string fileName, CancellationToken ct)
    {
        if (sqlDir is not null)
        {
            string path = Path.Combine(sqlDir, fileName);
            if (File.Exists(path))
            {
                return await File.ReadAllTextAsync(path, ct);
            }
        }

        // Tek dosya .exe içindeki EmbeddedResource'tan oku
        var assembly = Assembly.GetExecutingAssembly();
        string resourceName = $"sql/{fileName}";
        await using var stream = assembly.GetManifestResourceStream(resourceName);
        if (stream is null) return null;

        using var reader = new StreamReader(stream);
        return await reader.ReadToEndAsync(ct);
    }

    private string? TryResolveSqlDirectory()
    {
        string[] candidates =
        [
            Path.Combine(AppContext.BaseDirectory, "sql"),
            Path.Combine(_env.ContentRootPath, "sql"),
            Path.GetFullPath(Path.Combine(_env.ContentRootPath, "..", "..", "sql"))
        ];

        foreach (var candidate in candidates)
        {
            if (Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }
}
