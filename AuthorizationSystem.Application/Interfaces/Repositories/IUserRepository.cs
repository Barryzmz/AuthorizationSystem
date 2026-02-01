using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace AuthorizationSystem.Application.Interfaces.Repositories
{
    public interface IUserRepository 
    {
        Task<User?> GetByEmailAsync(string email, CancellationToken ct);

        Task InsertAsync(User user, DateTimeOffset now, CancellationToken ct);
    }
}
