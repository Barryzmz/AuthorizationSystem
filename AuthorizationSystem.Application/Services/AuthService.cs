// Ignore Spelling: Hasher

using AuthorizationSystem.Application.DTOs.Auth;
using AuthorizationSystem.Application.Interfaces.Repositories;
using AuthorizationSystem.Application.Interfaces.Services;
using AuthorizationSystem.Application.Security.Jwt;
using AuthorizationSystem.Application.Security.PasswordHasher;
using AuthorizationSystem.Application.Security.Token;

namespace AuthorizationSystem.Application.Services;

public sealed class AuthService(
    IUserRepository users,
    IPasswordHasher passwordHasher,
    IRefreshTokenRepository refreshTokens,
    IJwtTokenService jwt)
    : IAuthService
{
    private static readonly TimeSpan RefreshTokenLifetime = TimeSpan.FromDays(14);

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

    public async Task<LoginResponse> LoginAsync(
        LoginRequest request,
        string? ip,
        string? userAgent,
        CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        //var actor = DefaultActor;

        var email = request.Email.Trim();

        var user = await users.GetByEmailAsync(email, ct);
        if (user is null)
            throw new UnauthorizedAccessException("Incorrect account or password"); //帳號或密碼錯誤

        // 可選：帳號狀態檢查
        if (user.Status == 1)
            throw new UnauthorizedAccessException("The account has been deactivated."); //帳號已停用
        if (user.Status == 2 && user.LockedUntil is not null && user.LockedUntil > now)
            throw new UnauthorizedAccessException("Your account is temporarily locked. Please try again later."); //帳號暫時被鎖定，請稍後再試

        if (!passwordHasher.Verify(request.Password, user.PasswordHash))
        {
            // failed count + (示範) 5 次鎖 5 分鐘
            var nextFailed = user.FailedLoginCount + 1;
            DateTimeOffset? lockedUntil = null;

            if (nextFailed >= 5)
                lockedUntil = now.AddMinutes(5);

            await users.IncreaseFailedLoginAsync(
                userId: user.Id,
                newFailedCount: nextFailed,
                lockedUntil: lockedUntil,
                now: now,
                ct: ct);

            throw new UnauthorizedAccessException("Incorrect account or password");
        }

        await users.UpdateLoginSuccessAsync(
            userId: user.Id,
            now: now,
            ct: ct);

        var (accessToken, expiresIn) = jwt.CreateAccessToken(user, now);

        // refresh token：回傳明文、DB 存 hash
        var refreshPlain = TokenUtilities.GenerateSecureRandomToken(64);
        var refreshHash = TokenUtilities.Sha256Base64(refreshPlain);

        var rt = new RefreshToken
        {
            UserId = user.Id,
            TokenHash = refreshHash,
            CreatedAt = now,
            ExpiresAt = now.Add(RefreshTokenLifetime),
            CreatedByIp = ip,
            UserAgent = userAgent
        };

        await refreshTokens.InsertAsync(rt, now, ct);
        return new LoginResponse(accessToken, expiresIn, refreshPlain);
    }
}





