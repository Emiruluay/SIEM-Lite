using System;
using System.Data.SqlClient;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace SiemLite.VS2017.Data
{
    public sealed class SqlServerDatabaseInitializer : IDatabaseInitializer
    {
        private static readonly Regex GoBatchRegex = new Regex(@"^\s*GO\s*$", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private readonly string _connectionString;

        public string ProviderName { get { return "SQL Server"; } }
        public string DatabaseLocationDescription
        {
            get
            {
                var csb = new SqlConnectionStringBuilder(_connectionString);
                return csb.DataSource + " / " + csb.InitialCatalog;
            }
        }

        public SqlServerDatabaseInitializer()
        {
            _connectionString = AppConfigHelper.GetConnectionString()
                ?? "Server=.\\SQLEXPRESS;Database=SiemLiteDb;Trusted_Connection=True;TrustServerCertificate=True;";
        }

        public async Task InitializeAsync(CancellationToken ct = default(CancellationToken))
        {
            var csb = new SqlConnectionStringBuilder(_connectionString);
            string targetDb = string.IsNullOrWhiteSpace(csb.InitialCatalog) ? "SiemLiteDb" : csb.InitialCatalog;

            var masterCsb = new SqlConnectionStringBuilder(_connectionString) { InitialCatalog = "master" };
            using (var masterConn = new SqlConnection(masterCsb.ConnectionString))
            {
                await masterConn.OpenAsync(ct);
                using (var cmd = masterConn.CreateCommand())
                {
                    cmd.CommandText = "IF DB_ID(N'" + targetDb.Replace("'", "''") + "') IS NULL CREATE DATABASE [" + targetDb.Replace("]", "]]") + "];";
                    await cmd.ExecuteNonQueryAsync(ct);
                }
            }

            string sqlDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "sql");
            if (!Directory.Exists(sqlDir))
                sqlDir = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "..", "..", "..", "sql"));

            var scripts = new[] { "01_schema.sql", "02_views.sql", "03_stored_procedures.sql" };
            using (var conn = new SqlConnection(_connectionString))
            {
                await conn.OpenAsync(ct);
                foreach (var name in scripts)
                {
                    string path = Path.Combine(sqlDir, name);
                    if (!File.Exists(path)) continue;
                    string sql = File.ReadAllText(path);
                    foreach (var raw in GoBatchRegex.Split(sql))
                    {
                        string batch = raw.Trim();
                        if (string.IsNullOrWhiteSpace(batch)) continue;
                        string stripped = StripLeadingComments(batch);
                        if (string.IsNullOrWhiteSpace(stripped)) continue;
                        if (stripped.IndexOf("CREATE DATABASE", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                        if (stripped.StartsWith("USE ", StringComparison.OrdinalIgnoreCase) && !stripped.Contains("\n")) continue;

                        using (var cmd = conn.CreateCommand())
                        {
                            cmd.CommandText = batch;
                            cmd.CommandTimeout = 60;
                            await cmd.ExecuteNonQueryAsync(ct);
                        }
                    }
                }
            }
        }

        private static string StripLeadingComments(string sql)
        {
            var lines = sql.Split('\n');
            int i = 0;
            while (i < lines.Length)
            {
                string t = lines[i].Trim();
                if (string.IsNullOrEmpty(t) || t.StartsWith("--")) i++;
                else break;
            }
            return string.Join("\n", lines.Skip(i)).Trim();
        }
    }
}
