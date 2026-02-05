using AuthorizationSystem.Application.Interfaces.Repositories;
using AuthorizationSystem.Infrastructure.DbConnectionFactory;
using Dapper;

namespace AuthorizationSystem.Infrastructure.Repositories;

public sealed class RefreshTokenRepository(IDbConnectionFactory db) : IRefreshTokenRepository
{
    public async Task<RefreshToken?> GetByTokenHashAsync(string tokenHash, CancellationToken ct)
    {
        const string sql = @"
            SELECT TOP(1)
                Id, UserId, TokenHash, CreatedAt, ExpiresAt,
                RevokedAt, ReplacedByTokenHash, LastUsedAt,
                CreatedByIp, UserAgent
            FROM [dbo].[RefreshTokens]
            WHERE TokenHash = @TokenHash;";

        using var conn = await db.CreateOpenConnectionAsync(ct);
        return await conn.QuerySingleOrDefaultAsync<RefreshToken>(
            new CommandDefinition(sql, new { TokenHash = tokenHash }, cancellationToken: ct));
    }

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

    public async Task RevokeAndReplaceAsync(long tokenId, DateTimeOffset revokedAt, string replacedByTokenHash, DateTimeOffset? lastUsedAt, string? lastUsedBy,  DateTimeOffset now, CancellationToken ct)
    {
        const string sql = @"
            UPDATE [dbo].[RefreshTokens]
            SET
                RevokedAt = @RevokedAt,
                ReplacedByTokenHash = @ReplacedBy,
                LastUsedAt = @LastUsedAt,
                LastUsedBy = @LastUsedBy
            WHERE Id = @Id;";

        using var conn = await db.CreateOpenConnectionAsync(ct);
        await conn.ExecuteAsync(new CommandDefinition(sql, new
        {
            Id = tokenId,
            RevokedAt = revokedAt,
            ReplacedBy = replacedByTokenHash,
            LastUsedAt = lastUsedAt,
            LastUsedBy = lastUsedBy,
            Now = now,
        }, cancellationToken: ct));
    }

    public async Task RevokeAsync(long tokenId, DateTimeOffset revokedAt, DateTimeOffset? lastUsedAt, string? lastUsedBy, DateTimeOffset now, CancellationToken ct)
    {
        const string sql = @"
            UPDATE [dbo].[RefreshTokens]
            SET
                RevokedAt = @RevokedAt,
                LastUsedAt = @LastUsedAt,
                LastUsedBy = @LastUsedBy
            WHERE Id = @Id;";

        using var conn = await db.CreateOpenConnectionAsync(ct);
        await conn.ExecuteAsync(new CommandDefinition(sql, new
        {
            Id = tokenId,
            RevokedAt = revokedAt,
            LastUsedAt = lastUsedAt,
            LastUsedBy = lastUsedBy,
            Now = now,
        }, cancellationToken: ct));
    }

    public async Task RevokeAllActiveByUserAsync(Guid userId, DateTimeOffset revokedAt, DateTimeOffset now, string? lastUsedBy, CancellationToken ct)
    {
        const string sql = @"
            UPDATE [dbo].[RefreshTokens]
            SET
                RevokedAt = @RevokedAt,
                LastUsedAt = @Now,
                LastUsedBy = @LastUsedBy
            WHERE
                UserId = @UserId
                AND RevokedAt IS NULL
                AND ExpiresAt > @Now;";

        using var conn = await db.CreateOpenConnectionAsync(ct);
        await conn.ExecuteAsync(new CommandDefinition(sql, new
        {
            UserId = userId,
            RevokedAt = revokedAt,
            Now = now,
            LastUsedBy = lastUsedBy
        }, cancellationToken: ct));
    }
}
