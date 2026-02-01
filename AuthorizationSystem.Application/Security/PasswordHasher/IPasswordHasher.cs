// Ignore Spelling: Hasher

namespace AuthorizationSystem.Application.Security.PasswordHasher;

public interface IPasswordHasher
{
    string Hash(string password);
    bool Verify(string password, string passwordHash);
}
