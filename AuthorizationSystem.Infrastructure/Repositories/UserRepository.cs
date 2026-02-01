using AuthorizationSystem.Application.Interfaces.Repositories;
using AuthorizationSystem.Infrastructure.DbConnectionFactory;
using Dapper;

namespace AuthorizationSystem.Infrastructure.Repositories;

public sealed class UserRepository(IDbConnectionFactory db) : IUserRepository
{

    public async Task<User?> GetByEmailAsync(string email, CancellationToken ct)
    {
        const string sql = @"
            SELECT TOP(1)
                Id, Email, PasswordHash, UserName,
                Status, FailedLoginCount, LockedUntil, LastLoginAt,
                CreatedAt, UpdatedAt
            FROM [dbo].[Users]
            WHERE Email = @Email;";

        using var conn = await db.CreateOpenConnectionAsync(ct);
        return await conn.QuerySingleOrDefaultAsync<User>(
            new CommandDefinition(sql, new { Email = email.Trim() }, cancellationToken: ct));
    }
    public async Task InsertAsync(User user, DateTimeOffset now, CancellationToken ct)
    {
        const string sql = @"
            INSERT INTO [dbo].[Users]
            (
                Id, Email, PasswordHash, UserName,
                Status, FailedLoginCount, LockedUntil, LastLoginAt,
                CreatedAt, UpdatedAt
            )
            VALUES
            (
                @Id, @Email, @PasswordHash, @UserName,
                @Status, @FailedLoginCount, @LockedUntil, @LastLoginAt,
                @CreatedAt, @UpdatedAt
            );";

        using var conn = await db.CreateOpenConnectionAsync(ct);
        await conn.ExecuteAsync(new CommandDefinition(sql, new
        {
            user.Id,
            user.Email,
            user.PasswordHash,
            user.UserName,
            user.Status,
            user.FailedLoginCount,
            user.LockedUntil,
            user.LastLoginAt,
            CreatedAt = now,
            UpdatedAt = now
        }, cancellationToken: ct));
    }
}

