using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace AuthorizationSystem.Application.DTOs.Auth
{
    public sealed record RevokeRequest(string RefreshToken);
}
