using AuthorizationSystem.Application.DTOs.Auth;
using AuthorizationSystem.Application.Interfaces.Services;
using Microsoft.AspNetCore.Mvc;

namespace AuthorizationSystem.Api.Controllers;

[Route("api/auth")]
[ApiController]
public class AuthController(IAuthService auth) : ControllerBase
{
    [HttpPost("register")]
    public async Task<ActionResult<RegisterResponse>> Register([FromBody] RegisterRequest request, CancellationToken ct)
    {
        var result = await auth.RegisterAsync(request, ct);
        return CreatedAtAction(nameof(Register), new { id = result.UserId }, result);
    }
}
