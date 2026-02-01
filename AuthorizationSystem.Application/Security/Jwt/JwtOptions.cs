// Ignore Spelling: Jwt

namespace AuthorizationSystem.Application.Security.Jwt;

public sealed class JwtOptions
{
    public string Issuer { get; init; } = default!;
    public string Audience { get; init; } = default!;
    public string SigningKey { get; init; } = default!; // 建議至少 32+ bytes
    public int AccessTokenMinutes { get; init; } = 15;
}
