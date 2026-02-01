using System.Security.Cryptography;

namespace AuthorizationSystem.Application.Security.PasswordHasher;

/// <summary>
/// format：PBKDF2$<iterations>$<saltBase64>$<hashBase64>
/// </summary>
public sealed class Pbkdf2PasswordHasher : IPasswordHasher
{
    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int Iterations = 100_000;

    public string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, KeySize);

        return $"PBKDF2${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(key)}";
    }

    public bool Verify(string password, string passwordHash)
    {
        // 基本防禦（避免 null / 空字串造成例外）
        if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(passwordHash))
            return false;

        // 格式： PBKDF2$iterations$salt$hash
        var parts = passwordHash.Split('$', 4, StringSplitOptions.None);
        if (parts.Length != 4)
            return false;

        // 演算法識別
        if (!string.Equals(parts[0], "PBKDF2", StringComparison.Ordinal))
            return false;

        // 迭代次數
        if (!int.TryParse(parts[1], out var iterations) || iterations <= 0)
            return false;

        byte[] salt;
        byte[] expected;

        // Base64 解析（防資料被污染）
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException)
        {
            return false;
        }

        // 基本長度檢查
        if (salt.Length == 0 || expected.Length == 0)
            return false;

        // 重新計算 hash
        var actual = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            expected.Length);

        // 固定時間比較（防 timing attack）
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
