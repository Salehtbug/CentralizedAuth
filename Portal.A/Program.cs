using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages();

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.Name = "__appa_auth";
        o.Cookie.SameSite = SameSiteMode.None;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    })
    .AddOpenIdConnect(o =>
    {
        o.Authority = "https://localhost:7156";
        o.ClientId = "app-a";
        o.ClientSecret = "app-a-secret";
        o.ResponseType = "code";
        o.UsePkce = true;
        o.SaveTokens = true;
        o.RequireHttpsMetadata = true;

        o.Scope.Clear();
        o.Scope.Add("openid");
        o.Scope.Add("profile");
        o.Scope.Add("email");

        o.Events = new OpenIdConnectEvents
        {
            OnRedirectToIdentityProviderForSignOut = async ctx =>
            {
                var baseUrl = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
                ctx.ProtocolMessage.PostLogoutRedirectUri = $"{baseUrl}/signout-callback-oidc";

                var idToken = await ctx.HttpContext.GetTokenAsync("id_token");
                if (!string.IsNullOrEmpty(idToken))
                    ctx.ProtocolMessage.IdTokenHint = idToken;
            },
            OnRedirectToIdentityProvider = ctx =>
            {
                if (ctx.Properties?.Items.TryGetValue("prompt", out var prompt) == true)
                    ctx.ProtocolMessage.Prompt = prompt;
                return Task.CompletedTask;
            },
            OnRemoteFailure = ctx =>
            {
                if (ctx.Failure?.Message?.Contains("login_required", StringComparison.OrdinalIgnoreCase) == true)
                {
                    ctx.Response.Redirect(ctx.Properties?.RedirectUri ?? "/");
                    ctx.HandleResponse();
                }
                return Task.CompletedTask;
            }
        };
    });

var app = builder.Build();

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapRazorPages();


app.MapGet("/account/silent-login", (HttpContext ctx) =>
{
    var returnUrl = ctx.Request.Query["returnUrl"].FirstOrDefault() ?? "/";

    var props = new AuthenticationProperties
    {
        RedirectUri = returnUrl
    };
    props.Items["prompt"] = "none";

    return Results.Challenge(
        props,
        new[] { OpenIdConnectDefaults.AuthenticationScheme });
}).AllowAnonymous();

app.MapGet("/account/login", (HttpContext ctx) =>
{
    if (ctx.User.Identity?.IsAuthenticated == true)
        return Results.Redirect("/");

    var props = new AuthenticationProperties { RedirectUri = "/" };
    return Results.Challenge(props, new[] { OpenIdConnectDefaults.AuthenticationScheme });
}).AllowAnonymous();


app.MapGet("/account/logout", async (HttpContext ctx) =>
{
    await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

    var props = new AuthenticationProperties { RedirectUri = "/" };
    await ctx.SignOutAsync(OpenIdConnectDefaults.AuthenticationScheme, props);
}).AllowAnonymous();

app.Run();
