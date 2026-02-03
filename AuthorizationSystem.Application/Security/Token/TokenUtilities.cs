using System.Security.Cryptography;
using System.Text;

namespace AuthorizationSystem.Application.Security.Token;

public static class TokenUtilities
{
    public static string GenerateSecureRandomToken(int bytes = 64)
    {
        var data = RandomNumberGenerator.GetBytes(bytes);
        return Convert.ToBase64String(data);
    }

    public static string Sha256Base64(string input)
    {
        using var sha = SHA256.Create();
        var hash = sha.ComputeHash(Encoding.UTF8.GetBytes(input));
        var result =  Convert.ToBase64String(hash);
        return result;
    }
}
