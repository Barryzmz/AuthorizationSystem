using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AuthorizationSystem.Api.Controllers;

[Route("api/test")]
[ApiController]
public class TestController : ControllerBase
{
    // 受保護的測試 API：必須帶有效的 Bearer access token
    [HttpGet("protected")]
    [Authorize]
    public IActionResult Protected()
    {
        // 優先讀取 Jwt 的 sub claim（AuthService 建立時使用 JwtRegisteredClaimNames.Sub）
        var userId = User.FindFirstValue(JwtRegisteredClaimNames.Sub)
                     ?? User.FindFirstValue(ClaimTypes.NameIdentifier)
                     ?? string.Empty;

        var email = User.FindFirstValue(JwtRegisteredClaimNames.Email) ?? string.Empty;
        var userName = User.FindFirstValue("user_name") ?? string.Empty;

        return Ok(new
        {
            message = "Access granted",
            userId,
            email,
            userName
        });
    }

    // 公開測試 API：不需 token
    [HttpGet("public")]
    [AllowAnonymous]
    public IActionResult Public() =>
        Ok(new { message = "Public endpoint — no token required" });
}