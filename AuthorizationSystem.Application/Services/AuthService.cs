// Ignore Spelling: Hasher

using AuthorizationSystem.Application.DTOs.Auth;
using AuthorizationSystem.Application.Interfaces.Repositories;
using AuthorizationSystem.Application.Interfaces.Services;
using AuthorizationSystem.Application.Security.PasswordHasher;

namespace AuthorizationSystem.Application.Services;

public sealed class AuthService(
    IUserRepository users,
    IPasswordHasher passwordHasher)
    : IAuthService
{

    public async Task<RegisterResponse> RegisterAsync(RegisterRequest request, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;

        var email = request.Email.Trim().ToLowerInvariant();

        // 1) 基本檢查（你也可以改成 FluentValidation）
        if (string.IsNullOrWhiteSpace(email))
            throw new ArgumentException("Email cannot be empty."); //Email 不可為空
        if (string.IsNullOrWhiteSpace(request.Password) || request.Password.Length < 8)
            throw new ArgumentException("Password must be at least 8 characters long."); //密碼至少 8 碼

        // 2) 檢查 Email 是否已存在
        var existing = await users.GetByEmailAsync(email, ct);
        if (existing is not null)
            throw new InvalidOperationException("This email address has been registered."); //此 Email 已被註冊

        // 3) 建立新使用者
        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = email,
            PasswordHash = passwordHasher.Hash(request.Password),
            UserName = string.IsNullOrWhiteSpace(request.UserName) ? null : request.UserName.Trim(),

            Status = 0,
            FailedLoginCount = 0,
            LockedUntil = null,
            LastLoginAt = null,

            CreatedAt = now,
            UpdatedAt = now
        };

        // 4) 寫入 DB
        await users.InsertAsync(user, now, ct);

        // 5) 回傳結果
        return new RegisterResponse(user.Id, user.Email, user.UserName);
    }
}





