using Microsoft.AspNetCore.Mvc.RazorPages;

public class IndexModel : PageModel
{
    public bool IsAuth => User?.Identity?.IsAuthenticated ?? false;
    public string Name => IsAuth ? (User.Identity?.Name ?? "user") : "anonymous";

    public void OnGet()
    {
     
    }
}
