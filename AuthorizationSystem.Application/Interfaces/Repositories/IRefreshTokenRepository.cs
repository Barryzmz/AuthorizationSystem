
namespace AuthorizationSystem.Application.Interfaces.Repositories;

public interface IRefreshTokenRepository
{
    Task<RefreshToken?> GetByTokenHashAsync(string tokenHash, CancellationToken ct);
    Task<long> InsertAsync(RefreshToken token, DateTimeOffset now, CancellationToken ct);
    Task RevokeAndReplaceAsync(long tokenId, DateTimeOffset revokedAt, string replacedByTokenHash, DateTimeOffset? lastUsedAt, string lastUsedBy, DateTimeOffset now, CancellationToken ct);
    Task RevokeAsync(long tokenId, DateTimeOffset revokedAt, DateTimeOffset? lastUsedAt, string? lastUsedBy, DateTimeOffset now, CancellationToken ct);
    Task RevokeAllActiveByUserAsync(Guid userId, DateTimeOffset revokedAt, DateTimeOffset now, string? lastUsedBy, CancellationToken ct);
}
