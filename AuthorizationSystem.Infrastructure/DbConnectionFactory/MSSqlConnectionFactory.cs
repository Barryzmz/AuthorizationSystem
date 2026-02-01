using System.Data;
using Microsoft.Data.SqlClient;

namespace AuthorizationSystem.Infrastructure.DbConnectionFactory;

public sealed class MSSqlConnectionFactory(string connectionString) : IDbConnectionFactory
{
    public async Task<IDbConnection> CreateOpenConnectionAsync(CancellationToken ct)
    {
        var conn = new SqlConnection(connectionString);
        await conn.OpenAsync(ct);
        return conn;
    }
}
