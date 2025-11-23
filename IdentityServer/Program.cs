using IdentityServer;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.LoginPath = "/account/login";
        o.LogoutPath = "/account/logout";
        o.Cookie.Name = "__idsrv_auth";
        o.Cookie.SameSite = SameSiteMode.None;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    });

builder.Services.AddAuthorization();
builder.Services.AddRazorPages();
builder.Services.AddControllers();

builder.Services.AddDbContext<AuthDbContext>(opts =>
{
    opts.UseSqlServer(builder.Configuration.GetConnectionString("AuthDb"));
});

builder.Services.AddOpenIddict()
    .AddCore(opt =>
    {
        opt.UseEntityFrameworkCore()
           .UseDbContext<AuthDbContext>();
    })
    .AddServer(opt =>
    {
        opt.AllowAuthorizationCodeFlow().RequireProofKeyForCodeExchange();

        opt.SetAuthorizationEndpointUris("/connect/authorize")
           .SetTokenEndpointUris("/connect/token")
           .SetEndSessionEndpointUris("/connect/logout");

        opt.AddDevelopmentEncryptionCertificate()
           .AddDevelopmentSigningCertificate();

        opt.RegisterScopes(Scopes.OpenId, Scopes.Profile, Scopes.Email);

        opt.UseAspNetCore()
           .EnableAuthorizationEndpointPassthrough()
           //.EnableTokenEndpointPassthrough();
           .EnableEndSessionEndpointPassthrough();
    });

builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.All;
});

var app = builder.Build();

app.UseHttpsRedirection();
app.UseForwardedHeaders();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapRazorPages();
app.MapControllers();

app.MapPost("/account/login", async ctx =>
{
    var claims = new List<System.Security.Claims.Claim>
    {
        new(System.Security.Claims.ClaimTypes.NameIdentifier, "test-id"),
        new(System.Security.Claims.ClaimTypes.Name, "test"),
        new(System.Security.Claims.ClaimTypes.Email, "test@example.com")
    };

    var identity = new System.Security.Claims.ClaimsIdentity(
        claims, CookieAuthenticationDefaults.AuthenticationScheme);

    await ctx.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        new System.Security.Claims.ClaimsPrincipal(identity));

    var returnUrl =
        ctx.Request.Form["ReturnUrl"].FirstOrDefault() ??
        ctx.Request.Query["ReturnUrl"].FirstOrDefault() ??
        "/";

    ctx.Response.Redirect(returnUrl);
});

app.MapPost("/account/logout", async ctx =>
{
    await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    ctx.Response.Redirect("/");
});

app.MapGet("/account/login", async ctx =>
{
    var returnUrl =
        ctx.Request.Query["ReturnUrl"].FirstOrDefault() ??
        ctx.Request.Query["returnUrl"].FirstOrDefault() ??
        "/";

    if (ctx.User?.Identity?.IsAuthenticated ?? false)
    {
        ctx.Response.Redirect(returnUrl);
        return;
    }

    await ctx.Response.WriteAsync($@"
<html>
  <head>
    <meta charset=""utf-8"" />
    <title>Signing you in…</title>
  </head>
  <body style='font-family: system-ui'>
    <form id='f' method='post' action='/account/login'>
      <input type='hidden' name='ReturnUrl' value='{System.Net.WebUtility.HtmlEncode(returnUrl)}' />
    </form>
    <script>document.getElementById('f').submit();</script>
    <noscript>
      <p>Click to continue:</p>
      <button form='f' type='submit'>Continue</button>
    </noscript>
  </body>
</html>");
});

app.MapGet("/connect/logout", async ctx =>
{
    await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

    var req = ctx.GetOpenIddictServerRequest();
    var redirect = req?.PostLogoutRedirectUri ?? "/";

    if (!string.IsNullOrEmpty(req?.State))
        redirect = QueryHelpers.AddQueryString(redirect, Parameters.State, req.State);

    ctx.Response.Redirect(redirect);
});

app.MapPost("/connect/logout", async ctx =>
{
    var req = ctx.GetOpenIddictServerRequest();
    await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

    var redirect = req?.PostLogoutRedirectUri ?? "/";
    if (!string.IsNullOrEmpty(req?.State))
        redirect = QueryHelpers.AddQueryString(redirect, Parameters.State, req.State);

    ctx.Response.Redirect(redirect);
});

await SeedOpenIddictAsync(app);

app.Run();

static async Task SeedOpenIddictAsync(WebApplication app)
{
    using var scope = app.Services.CreateScope();
    var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

    var cfg = app.Configuration;
    var portalABase = cfg["Clients:PortalA:BaseUrl"] ?? "https://localhost:7133";
    var portalBBase = cfg["Clients:PortalB:BaseUrl"] ?? "https://localhost:7222";

    async Task EnsureClientAsync(string clientId, string clientSecret, string baseUrl)
    {
        if (await manager.FindByClientIdAsync(clientId) is not null)
            return;

        var desc = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientSecret = clientSecret,
            DisplayName = clientId,
            ClientType = ClientTypes.Confidential,
            Requirements = { Requirements.Features.ProofKeyForCodeExchange }
        };

        desc.Permissions.UnionWith(new[]
        {
          Permissions.Endpoints.Authorization,
          Permissions.Endpoints.Token,
          Permissions.Endpoints.EndSession,
          Permissions.GrantTypes.AuthorizationCode,
          Permissions.ResponseTypes.Code,
          Permissions.Scopes.Profile,
          Permissions.Scopes.Email
        });

      
        desc.RedirectUris.Add(new Uri($"{baseUrl}/signin-oidc"));
        desc.PostLogoutRedirectUris.Add(new Uri($"{baseUrl}/signout-callback-oidc"));

        await manager.CreateAsync(desc);
    }

    await EnsureClientAsync("app-a", "app-a-secret", portalABase);
    await EnsureClientAsync("app-b", "app-b-secret", portalBBase);
}
