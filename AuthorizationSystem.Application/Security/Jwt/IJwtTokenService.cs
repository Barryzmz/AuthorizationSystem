// Ignore Spelling: Jwt


namespace AuthorizationSystem.Application.Security.Jwt;

public interface IJwtTokenService
{
    (string Token, int ExpiresInSeconds) CreateAccessToken(User user, DateTimeOffset now);
}
