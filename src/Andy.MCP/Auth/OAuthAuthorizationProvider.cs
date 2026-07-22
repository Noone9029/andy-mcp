namespace Andy.MCP.Auth;

/// <summary>
/// Host boundary for interactive OAuth authorization. Implementations may open a browser or use a
/// UI appropriate to the host; the core library deliberately does neither.
/// </summary>
public interface IOAuthAuthorizationProvider
{
    Task<OAuthTokens?> AuthorizeAsync(
        OAuthAuthorizationRequest request,
        CancellationToken cancellationToken = default);
}

/// <summary>Information a host needs to complete an authorization-code + PKCE interaction.</summary>
public sealed record OAuthAuthorizationRequest
{
    public required AuthorizationServerMetadata AuthorizationServerMetadata { get; init; }
    public required string ClientId { get; init; }
    public required string RedirectUri { get; init; }
    public required string Resource { get; init; }
    public required IReadOnlyList<string> RequestedScopes { get; init; }
    public required string CodeVerifier { get; init; }
    public required string State { get; init; }
    public required string AuthorizationUrl { get; init; }

    internal static void ValidateRedirectUri(string redirectUri, string parameterName)
    {
        if (!Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback))
        {
            throw new ArgumentException("A fragment-free HTTPS or loopback redirect URI is required.", parameterName);
        }
    }
}
