
namespace AuthorizationSystem.Application.Interfaces.Repositories;

public interface IRefreshTokenRepository
{
    Task<long> InsertAsync(RefreshToken token, DateTimeOffset now, CancellationToken ct);
}
