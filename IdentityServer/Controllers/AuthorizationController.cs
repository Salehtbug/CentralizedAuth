using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using System.Security.Claims;
using static OpenIddict.Abstractions.OpenIddictConstants;

[ApiController]
public class AuthorizationController : Controller
{
    [HttpGet("~/connect/authorize")]
    public async Task<IActionResult> AuthorizeEndpoint()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
                     ?? throw new InvalidOperationException("OIDC request is missing.");

        if (!(User?.Identity?.IsAuthenticated ?? false))
        {
            if (request.HasPromptValue(OpenIddictConstants.PromptValues.None))
            {
                return Forbid(
                    authenticationSchemes: OpenIddict.Server.AspNetCore.OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                    properties: new AuthenticationProperties(new Dictionary<string, string?>
                    {
                        [OpenIddict.Server.AspNetCore.OpenIddictServerAspNetCoreConstants.Properties.Error]
                            = OpenIddictConstants.Errors.LoginRequired,
                        [OpenIddict.Server.AspNetCore.OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription]
                            = "The user is not logged in at the identity provider."
                    }));
            }

            return Challenge(CookieAuthenticationDefaults.AuthenticationScheme);
        }

        if (request.HasPromptValue(OpenIddictConstants.PromptValues.Login))
        {
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return Challenge(CookieAuthenticationDefaults.AuthenticationScheme);
        }

        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "test-id";
        var name = User.Identity!.Name ?? "test";
        var email = User.FindFirstValue(ClaimTypes.Email) ?? "test@example.com";

        var identity = new ClaimsIdentity(
            OpenIddict.Server.AspNetCore.OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            OpenIddictConstants.Claims.Name, OpenIddictConstants.Claims.Role);

        identity.AddClaim(new(OpenIddictConstants.Claims.Subject, userId));
        identity.AddClaim(new(OpenIddictConstants.Claims.Name, name));
        identity.AddClaim(new(OpenIddictConstants.Claims.Email, email));

        var principal = new ClaimsPrincipal(identity);
        principal.SetScopes(request.GetScopes());
        principal.SetDestinations(c => c.Type switch
        {
            OpenIddictConstants.Claims.Subject or
            OpenIddictConstants.Claims.Name or
            OpenIddictConstants.Claims.Email => new[] { OpenIddictConstants.Destinations.IdentityToken },
            _ => Array.Empty<string>()
        });

        return SignIn(principal, OpenIddict.Server.AspNetCore.OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

}



