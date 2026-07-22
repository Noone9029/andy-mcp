using System.Text.Json;
using System.Text.Json.Serialization;
using System.Net.Http.Headers;

namespace Andy.MCP.Auth;

/// <summary>
/// RFC 7591 Dynamic Client Registration request.
/// </summary>
public sealed record ClientRegistrationRequest
{
    /// <summary>
    /// Required by RFC 7592 configuration updates; omitted from initial RFC 7591 registration.
    /// </summary>
    [JsonPropertyName("client_id")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientId { get; init; }

    [JsonPropertyName("redirect_uris")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? RedirectUris { get; init; }

    [JsonPropertyName("grant_types")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? GrantTypes { get; init; }

    [JsonPropertyName("response_types")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? ResponseTypes { get; init; }

    [JsonPropertyName("application_type")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ApplicationType { get; init; }

    [JsonPropertyName("token_endpoint_auth_method")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TokenEndpointAuthMethod { get; init; }

    [JsonPropertyName("scope")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Scope { get; init; }

    [JsonPropertyName("client_name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientName { get; init; }

    [JsonPropertyName("client_uri")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientUri { get; init; }

    [JsonPropertyName("logo_uri")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LogoUri { get; init; }
}

/// <summary>
/// RFC 7591 Dynamic Client Registration response.
/// </summary>
public sealed record ClientRegistrationResponse
{
    [JsonPropertyName("client_id")]
    public required string ClientId { get; init; }

    [JsonPropertyName("client_secret")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ClientSecret { get; init; }

    [JsonPropertyName("client_id_issued_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ClientIdIssuedAt { get; init; }

    [JsonPropertyName("client_secret_expires_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ClientSecretExpiresAt { get; init; }

    [JsonPropertyName("registration_access_token")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RegistrationAccessToken { get; init; }

    [JsonPropertyName("registration_client_uri")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RegistrationClientUri { get; init; }
}

/// <summary>
/// Client for RFC 7591/7592 Dynamic Client Registration.
/// </summary>
public sealed class DynamicClientRegistrationClient
{
    private readonly HttpClient _httpClient;

    public DynamicClientRegistrationClient(HttpClient? httpClient = null)
    {
        _httpClient = httpClient ?? new HttpClient();
    }

    /// <summary>
    /// Register a new client at the registration endpoint (RFC 7591).
    /// </summary>
    public async Task<ClientRegistrationResponse> RegisterAsync(
        string registrationEndpoint,
        ClientRegistrationRequest request,
        string? initialAccessToken = null,
        CancellationToken ct = default)
    {
        var registrationUri = ValidateRegistrationUri(registrationEndpoint, nameof(registrationEndpoint));
        var json = JsonSerializer.Serialize(request);
        using var httpReq = new HttpRequestMessage(HttpMethod.Post, registrationUri)
        {
            Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json")
        };

        if (initialAccessToken is not null)
            httpReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", initialAccessToken);

        using var httpResp = await _httpClient.SendAsync(httpReq, ct);
        httpResp.EnsureSuccessStatusCode();

        var respJson = await httpResp.Content.ReadAsStringAsync(ct);
        return DeserializeRegistrationResponse(respJson);
    }

    /// <summary>
    /// Read client configuration (RFC 7592).
    /// </summary>
    public async Task<ClientRegistrationResponse> GetConfigurationAsync(
        string registrationClientUri,
        string registrationAccessToken,
        CancellationToken ct = default)
    {
        var uri = ValidateRegistrationUri(registrationClientUri, nameof(registrationClientUri));
        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", registrationAccessToken);

        using var resp = await _httpClient.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();

        var json = await resp.Content.ReadAsStringAsync(ct);
        return DeserializeRegistrationResponse(json);
    }

    /// <summary>
    /// Replace a client configuration with an RFC 7592 PUT request. The supplied metadata is
    /// augmented with the immutable client ID and the response retains prior server credentials
    /// when an otherwise-successful server response omits them.
    /// </summary>
    public async Task<ClientRegistrationResponse> UpdateConfigurationAsync(
        ClientRegistrationResponse registration,
        ClientRegistrationRequest configuration,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(registration);
        ArgumentNullException.ThrowIfNull(configuration);
        if (string.IsNullOrWhiteSpace(registration.RegistrationClientUri) ||
            string.IsNullOrWhiteSpace(registration.RegistrationAccessToken))
        {
            throw new ArgumentException("The registration must contain its registration client URI and access token.", nameof(registration));
        }

        var uri = ValidateRegistrationUri(registration.RegistrationClientUri, nameof(registration));
        var payload = configuration with { ClientId = registration.ClientId };
        using var request = new HttpRequestMessage(HttpMethod.Put, uri)
        {
            Content = new StringContent(JsonSerializer.Serialize(payload), System.Text.Encoding.UTF8, "application/json")
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", registration.RegistrationAccessToken);

        using var response = await _httpClient.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        var updated = DeserializeRegistrationResponse(await response.Content.ReadAsStringAsync(ct));
        if (!string.Equals(updated.ClientId, registration.ClientId, StringComparison.Ordinal))
            throw new InvalidOperationException("The registration update response changed client_id.");

        return updated with
        {
            ClientSecret = updated.ClientSecret ?? registration.ClientSecret,
            RegistrationAccessToken = updated.RegistrationAccessToken ?? registration.RegistrationAccessToken,
            RegistrationClientUri = updated.RegistrationClientUri ?? registration.RegistrationClientUri
        };
    }

    /// <summary>
    /// Delete client registration (RFC 7592).
    /// </summary>
    public async Task DeleteAsync(
        string registrationClientUri,
        string registrationAccessToken,
        CancellationToken ct = default)
    {
        var uri = ValidateRegistrationUri(registrationClientUri, nameof(registrationClientUri));
        using var req = new HttpRequestMessage(HttpMethod.Delete, uri);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", registrationAccessToken);

        using var resp = await _httpClient.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
    }

    private static Uri ValidateRegistrationUri(string value, string parameterName)
    {
        return ClientIdMetadataDocument.RequireHttpsUri(value, parameterName, requirePath: false);
    }

    private static ClientRegistrationResponse DeserializeRegistrationResponse(string json)
    {
        try
        {
            var registration = JsonSerializer.Deserialize<ClientRegistrationResponse>(json);
            if (registration is null || string.IsNullOrWhiteSpace(registration.ClientId))
                throw new InvalidOperationException("The registration response did not contain a client_id.");
            return registration;
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException("Failed to parse registration response.", ex);
        }
    }
}
