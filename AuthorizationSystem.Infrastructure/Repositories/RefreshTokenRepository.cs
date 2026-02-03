using AuthorizationSystem.Application.Interfaces.Repositories;
using AuthorizationSystem.Infrastructure.DbConnectionFactory;
using Dapper;

namespace AuthorizationSystem.Infrastructure.Repositories;

public sealed class RefreshTokenRepository(IDbConnectionFactory db) : IRefreshTokenRepository
{

    public async Task<long> InsertAsync(RefreshToken token, DateTimeOffset now, CancellationToken ct)
    {
        const string sql = @"
            INSERT INTO [dbo].[RefreshTokens]
            (
                UserId, TokenHash, CreatedAt, ExpiresAt,
                RevokedAt, ReplacedByTokenHash, LastUsedAt,
                CreatedByIp, UserAgent
            )
            VALUES
            (
                @UserId, @TokenHash, @CreatedAt, @ExpiresAt,
                NULL, NULL, NULL,
                @CreatedByIp, @UserAgent
            );

            SELECT CAST(SCOPE_IDENTITY() as bigint);";

        using var conn = await db.CreateOpenConnectionAsync(ct);
        return await conn.ExecuteScalarAsync<long>(new CommandDefinition(sql, new
        {
            token.UserId,
            token.TokenHash,
            CreatedAt = token.CreatedAt,   // 由 service 決定
            token.ExpiresAt,
            token.CreatedByIp,
            token.UserAgent,
            UpdatedAt = now
        }, cancellationToken: ct));
    }
}
