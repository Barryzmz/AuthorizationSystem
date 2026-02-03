public sealed record RefreshToken
{
    public long Id { get; init; }
    public Guid UserId { get; init; }

    public string TokenHash { get; init; } = default!;
    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset ExpiresAt { get; init; }

    public DateTimeOffset? RevokedAt { get; init; }
    public string? ReplacedByTokenHash { get; init; }

    public DateTimeOffset? LastUsedAt { get; init; }
    public string? CreatedByIp { get; init; }
    public string? UserAgent { get; init; }

    public DateTimeOffset UpdatedAt { get; init; }
    public string CreatedBy { get; init; } = default!;
    public string UpdatedBy { get; init; } = default!;

    public bool IsExpired(DateTimeOffset now) => ExpiresAt <= now;
    public bool IsRevoked => RevokedAt != null;
}
