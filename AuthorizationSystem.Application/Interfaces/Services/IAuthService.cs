using AuthorizationSystem.Application.DTOs.Auth;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace AuthorizationSystem.Application.Interfaces.Services
{
    public interface IAuthService
    {
        Task<RegisterResponse> RegisterAsync(RegisterRequest request, CancellationToken ct);
        Task<LoginResponse> LoginAsync(LoginRequest request, string? ip, string? userAgent, CancellationToken ct);
        Task<LoginResponse> RefreshAsync(RefreshRequest request, string? ip, string? userAgent, CancellationToken ct);
        Task RevokeAsync(RevokeRequest request, string? ip, CancellationToken ct);
    }
}
