using System.Text.Json.Serialization;

namespace Andy.MCP.Auth;

/// <summary>
/// Metadata published by a client at its HTTPS client identifier URL, as defined by the OAuth
/// Client ID Metadata Document draft adopted by MCP 2025-11-25.
/// </summary>
public sealed record ClientIdMetadataDocument
{
    [JsonPropertyName("client_id")]
    public required string ClientId { get; init; }

    [JsonPropertyName("client_name")]
    public required string ClientName { get; init; }

    [JsonPropertyName("redirect_uris")]
    public required IReadOnlyList<string> RedirectUris { get; init; }

    [JsonPropertyName("grant_types")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? GrantTypes { get; init; }

    [JsonPropertyName("response_types")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? ResponseTypes { get; init; }

    [JsonPropertyName("token_endpoint_auth_method")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TokenEndpointAuthMethod { get; init; }

    [JsonPropertyName("client_uri")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientUri { get; init; }

    [JsonPropertyName("logo_uri")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LogoUri { get; init; }

    /// <summary>
    /// Validate host-provided metadata before using its document URL as an OAuth client ID. The
    /// library deliberately does not fetch or host this document; the host owns both operations.
    /// </summary>
    public void Validate(string documentUri)
    {
        var document = RequireHttpsUri(documentUri, nameof(documentUri), requirePath: true);
        var client = RequireHttpsUri(ClientId, nameof(ClientId), requirePath: true);
        if (!string.Equals(document.AbsoluteUri, client.AbsoluteUri, StringComparison.Ordinal))
            throw new ArgumentException("The client_id must exactly match the metadata document URI.", nameof(documentUri));
        if (string.IsNullOrWhiteSpace(ClientName))
            throw new ArgumentException("The metadata document must include client_name.", nameof(ClientName));
        if (RedirectUris is null || RedirectUris.Count == 0)
            throw new ArgumentException("The metadata document must include at least one redirect_uri.", nameof(RedirectUris));

        foreach (var redirectUri in RedirectUris)
            OAuthAuthorizationRequest.ValidateRedirectUri(redirectUri, nameof(RedirectUris));

        if (TokenEndpointAuthMethod is "client_secret_basic" or "client_secret_post" or "client_secret_jwt")
            throw new ArgumentException("Client ID Metadata Documents must not use a shared-secret token endpoint authentication method.", nameof(TokenEndpointAuthMethod));

        if (ClientUri is not null)
            RequireHttpsUri(ClientUri, nameof(ClientUri), requirePath: false);
        if (LogoUri is not null)
            RequireHttpsUri(LogoUri, nameof(LogoUri), requirePath: false);
    }

    internal static Uri RequireHttpsUri(string value, string parameterName, bool requirePath)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            (requirePath && uri.AbsolutePath == "/"))
        {
            throw new ArgumentException("A fragment-free HTTPS URI is required.", parameterName);
        }

        return uri;
    }
}

/// <summary>Host-provided client registration choices. Client ID Metadata Documents are preferred when supported.</summary>
public sealed record OAuthClientRegistrationOptions
{
    /// <summary>HTTPS URL at which the host serves <see cref="ClientIdMetadataDocument"/>.</summary>
    public string? ClientIdMetadataDocumentUri { get; init; }

    /// <summary>The document the host serves at <see cref="ClientIdMetadataDocumentUri"/>.</summary>
    public ClientIdMetadataDocument? ClientIdMetadataDocument { get; init; }

    /// <summary>Fallback metadata for RFC 7591 registration when the server does not support CIMD.</summary>
    public ClientRegistrationRequest? DynamicClientRegistration { get; init; }

    /// <summary>Optional initial access token for RFC 7591 registration only.</summary>
    public string? InitialAccessToken { get; init; }
}

public enum OAuthClientRegistrationMethod
{
    ClientIdMetadataDocument,
    DynamicClientRegistration
}

/// <summary>The selected client identity and, for DCR, the returned registration credentials.</summary>
public sealed record OAuthClientRegistration
{
    public required string ClientId { get; init; }
    public required OAuthClientRegistrationMethod Method { get; init; }
    public ClientRegistrationResponse? DynamicRegistration { get; init; }
}

/// <summary>
/// Selects a host-provided Client ID Metadata Document when advertised by the authorization server,
/// otherwise performs explicitly configured RFC 7591 registration.
/// </summary>
public sealed class OAuthClientRegistrationResolver
{
    private readonly DynamicClientRegistrationClient _dynamicClientRegistration;

    public OAuthClientRegistrationResolver(DynamicClientRegistrationClient? dynamicClientRegistration = null)
    {
        _dynamicClientRegistration = dynamicClientRegistration ?? new DynamicClientRegistrationClient();
    }

    public async Task<OAuthClientRegistration> ResolveAsync(
        AuthorizationServerMetadata metadata,
        OAuthClientRegistrationOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(options);

        var hasMetadataDocument = options.ClientIdMetadataDocumentUri is not null || options.ClientIdMetadataDocument is not null;
        if (hasMetadataDocument)
        {
            if (options.ClientIdMetadataDocumentUri is null || options.ClientIdMetadataDocument is null)
                throw new ArgumentException("Both the Client ID Metadata Document URI and document are required.", nameof(options));

            // Invalid CIMD configuration is a security error and must never silently fall back to DCR.
            options.ClientIdMetadataDocument.Validate(options.ClientIdMetadataDocumentUri);
            if (metadata.ClientIdMetadataDocumentSupported)
            {
                return new OAuthClientRegistration
                {
                    ClientId = options.ClientIdMetadataDocumentUri,
                    Method = OAuthClientRegistrationMethod.ClientIdMetadataDocument
                };
            }
        }

        if (metadata.RegistrationEndpoint is null || options.DynamicClientRegistration is null)
            throw new InvalidOperationException("The authorization server cannot use the configured Client ID Metadata Document and no Dynamic Client Registration fallback was supplied.");

        var registration = await _dynamicClientRegistration.RegisterAsync(
            metadata.RegistrationEndpoint, options.DynamicClientRegistration, options.InitialAccessToken, cancellationToken);
        return new OAuthClientRegistration
        {
            ClientId = registration.ClientId,
            Method = OAuthClientRegistrationMethod.DynamicClientRegistration,
            DynamicRegistration = registration
        };
    }
}
