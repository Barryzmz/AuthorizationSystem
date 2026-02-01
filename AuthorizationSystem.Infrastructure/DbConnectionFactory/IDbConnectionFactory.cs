using System.Data;

namespace AuthorizationSystem.Infrastructure.DbConnectionFactory;

public interface IDbConnectionFactory
{
    Task<IDbConnection> CreateOpenConnectionAsync(CancellationToken ct);
}
