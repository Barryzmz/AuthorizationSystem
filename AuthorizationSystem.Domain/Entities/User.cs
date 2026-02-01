public sealed record User
{
    /// <summary>
    /// 使用者唯一識別碼（系統內部主鍵）
    /// </summary>
    public Guid Id { get; init; }

    /// <summary>
    /// 使用者登入用 Email（唯一值）
    /// </summary>
    public string Email { get; init; } = default!;

    /// <summary>
    /// 密碼雜湊值（不可存放明文密碼）
    /// </summary>
    public string PasswordHash { get; init; } = default!;

    /// <summary>
    /// 使用者顯示名稱（可用於 UI 顯示，優先於 Email）
    /// </summary>
    public string? UserName { get; init; } = string.Empty;

    /// <summary>
    /// 使用者狀態
    /// 0 = Active（啟用）
    /// 1 = Disabled（停用）
    /// 2 = Locked（鎖定）
    /// </summary>
    public byte Status { get; init; }

    /// <summary>
    /// 登入失敗次數（用於判斷是否需要鎖定帳號）
    /// </summary>
    public int FailedLoginCount { get; init; }

    /// <summary>
    /// 帳號鎖定到期時間（若為 null 代表未鎖定）
    /// </summary>
    public DateTimeOffset? LockedUntil { get; init; }

    /// <summary>
    /// 最近一次成功登入時間
    /// </summary>
    public DateTimeOffset? LastLoginAt { get; init; }

    /// <summary>
    /// 使用者建立時間
    /// </summary>
    public DateTimeOffset CreatedAt { get; init; }

    /// <summary>
    /// 使用者最後更新時間
    /// </summary>
    public DateTimeOffset UpdatedAt { get; init; }
}