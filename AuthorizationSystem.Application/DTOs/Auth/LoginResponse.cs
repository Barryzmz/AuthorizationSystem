
namespace AuthorizationSystem.Application.DTOs.Auth
{
    public sealed record LoginResponse(
        string AccessToken,
        int ExpiresInSeconds,
        string RefreshToken
    );
}
