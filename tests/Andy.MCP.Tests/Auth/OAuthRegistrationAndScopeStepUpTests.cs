using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Andy.MCP.Auth;

namespace Andy.MCP.Tests.Auth;

public class OAuthRegistrationAndScopeStepUpTests_ClientIdMetadataDocument
{
    private const string DocumentUri = "https://client.example.com/oauth/client.json";

    [Fact]
    public void Validate_AcceptsHttpsDocumentWithMatchingClientId()
    {
        CreateDocument().Validate(DocumentUri);
    }

    [Theory]
    [InlineData("http://client.example.com/oauth/client.json")]
    [InlineData("https://client.example.com/oauth/client.json#fragment")]
    [InlineData("https://client.example.com/")]
    public void Validate_RejectsUnsafeDocumentUri(string documentUri)
    {
        Assert.Throws<ArgumentException>(() => CreateDocument().Validate(documentUri));
    }

    [Fact]
    public void Validate_RejectsMismatchedClientIdAndSecretAuthentication()
    {
        Assert.Throws<ArgumentException>(() => (CreateDocument() with
        {
            ClientId = "https://client.example.com/other.json"
        }).Validate(DocumentUri));

        Assert.Throws<ArgumentException>(() => (CreateDocument() with
        {
            TokenEndpointAuthMethod = "client_secret_basic"
        }).Validate(DocumentUri));
    }

    [Fact]
    public async Task Resolver_PrefersSupportedClientIdMetadataDocumentOverDcr()
    {
        var dcrCalls = 0;
        var resolver = new OAuthClientRegistrationResolver(
            new DynamicClientRegistrationClient(new HttpClient(new TestHttpMessageHandler(_ =>
            {
                dcrCalls++;
                return Json("""{"client_id":"dcr-client"}""");
            }))));

        var registration = await resolver.ResolveAsync(Metadata(clientIdMetadataDocumentSupported: true), new()
        {
            ClientIdMetadataDocumentUri = DocumentUri,
            ClientIdMetadataDocument = CreateDocument(),
            DynamicClientRegistration = new ClientRegistrationRequest { ClientName = "fallback" }
        });

        Assert.Equal(DocumentUri, registration.ClientId);
        Assert.Equal(OAuthClientRegistrationMethod.ClientIdMetadataDocument, registration.Method);
        Assert.Equal(0, dcrCalls);
    }

    [Fact]
    public async Task Resolver_FallsBackToDcrOnlyWhenCimdIsUnavailable()
    {
        var resolver = new OAuthClientRegistrationResolver(
            new DynamicClientRegistrationClient(new HttpClient(new TestHttpMessageHandler(request =>
            {
                Assert.Equal(HttpMethod.Post, request.Method);
                return Json("""{"client_id":"dcr-client"}""");
            }))));

        var registration = await resolver.ResolveAsync(Metadata(clientIdMetadataDocumentSupported: false), new()
        {
            ClientIdMetadataDocumentUri = DocumentUri,
            ClientIdMetadataDocument = CreateDocument(),
            DynamicClientRegistration = new ClientRegistrationRequest { ClientName = "fallback" }
        });

        Assert.Equal("dcr-client", registration.ClientId);
        Assert.Equal(OAuthClientRegistrationMethod.DynamicClientRegistration, registration.Method);
    }

    [Fact]
    public async Task Resolver_DoesNotFallBackWhenCimdConfigurationIsInvalid()
    {
        var resolver = new OAuthClientRegistrationResolver(
            new DynamicClientRegistrationClient(new HttpClient(new TestHttpMessageHandler(
                (Func<HttpRequestMessage, HttpResponseMessage>)(_ => throw new Xunit.Sdk.XunitException("DCR must not run"))))));

        await Assert.ThrowsAsync<ArgumentException>(() => resolver.ResolveAsync(Metadata(clientIdMetadataDocumentSupported: true), new()
        {
            ClientIdMetadataDocumentUri = DocumentUri,
            ClientIdMetadataDocument = CreateDocument() with { ClientId = "https://client.example.com/other.json" },
            DynamicClientRegistration = new ClientRegistrationRequest { ClientName = "fallback" }
        }));
    }

    private static ClientIdMetadataDocument CreateDocument() => new()
    {
        ClientId = DocumentUri,
        ClientName = "Andy MCP",
        RedirectUris = ["https://client.example.com/oauth/callback"],
        GrantTypes = ["authorization_code"],
        ResponseTypes = ["code"],
        TokenEndpointAuthMethod = "none"
    };

    private static AuthorizationServerMetadata Metadata(bool clientIdMetadataDocumentSupported) => new()
    {
        Issuer = "https://auth.example.com",
        AuthorizationEndpoint = "https://auth.example.com/authorize",
        TokenEndpoint = "https://auth.example.com/token",
        RegistrationEndpoint = "https://auth.example.com/register",
        ClientIdMetadataDocumentSupported = clientIdMetadataDocumentSupported
    };

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}

public class OAuthRegistrationAndScopeStepUpTests_DynamicClientRegistrationManagement
{
    [Fact]
    public async Task ManagementOperations_UseRegistrationAccessTokenAndPutFullConfiguration()
    {
        var requests = new List<HttpRequestMessage>();
        var client = new DynamicClientRegistrationClient(new HttpClient(new TestHttpMessageHandler(async request =>
        {
            requests.Add(await CopyAsync(request));
            return request.Method == HttpMethod.Delete
                ? new HttpResponseMessage(HttpStatusCode.NoContent)
                : Json("""{"client_id":"client-1","registration_access_token":"rotated","registration_client_uri":"https://auth.example.com/register/client-1"}""");
        })));

        var registration = new ClientRegistrationResponse
        {
            ClientId = "client-1",
            ClientSecret = "secret",
            RegistrationAccessToken = "registration-token",
            RegistrationClientUri = "https://auth.example.com/register/client-1"
        };
        var configuration = new ClientRegistrationRequest
        {
            ClientName = "Andy MCP",
            RedirectUris = ["https://client.example.com/callback"],
            GrantTypes = ["authorization_code"],
            ResponseTypes = ["code"]
        };

        await client.GetConfigurationAsync(registration.RegistrationClientUri!, registration.RegistrationAccessToken!);
        var updated = await client.UpdateConfigurationAsync(registration, configuration);
        await client.DeleteAsync(registration.RegistrationClientUri!, registration.RegistrationAccessToken!);

        Assert.Equal([HttpMethod.Get, HttpMethod.Put, HttpMethod.Delete], requests.Select(r => r.Method));
        Assert.All(requests, r =>
        {
            Assert.Equal("Bearer", r.Headers.Authorization?.Scheme);
            Assert.Equal("registration-token", r.Headers.Authorization?.Parameter);
            Assert.Equal("https://auth.example.com/register/client-1", r.RequestUri!.AbsoluteUri);
        });
        Assert.Equal("client-1", updated.ClientId);
        Assert.Equal("rotated", updated.RegistrationAccessToken);
        Assert.Equal("secret", updated.ClientSecret); // not silently discarded when the server omits it
        Assert.Contains("\"client_id\":\"client-1\"", await requests[1].Content!.ReadAsStringAsync());
    }

    [Fact]
    public async Task Registration_UsesInitialAccessTokenOnlyForRegistration()
    {
        var client = new DynamicClientRegistrationClient(new HttpClient(new TestHttpMessageHandler(request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("initial-token", request.Headers.Authorization?.Parameter);
            return Json("""{"client_id":"client-1"}""");
        })));

        await client.RegisterAsync("https://auth.example.com/register", new ClientRegistrationRequest(), "initial-token");
    }

    [Fact]
    public async Task ManagementUrisAndMalformedSuccessResponsesAreRejectedWithoutCredentialLeakage()
    {
        var client = new DynamicClientRegistrationClient(new HttpClient(new TestHttpMessageHandler(_ => Json("{}"))));

        var invalidUri = await Assert.ThrowsAsync<ArgumentException>(() =>
            client.GetConfigurationAsync("http://auth.example.com/register/client", "secret-registration-token"));
        Assert.DoesNotContain("secret-registration-token", invalidUri.Message);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.GetConfigurationAsync("https://auth.example.com/register/client", "secret-registration-token"));
    }

    private static async Task<HttpRequestMessage> CopyAsync(HttpRequestMessage request)
    {
        var copy = new HttpRequestMessage(request.Method, request.RequestUri);
        foreach (var header in request.Headers)
            copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
        if (request.Content is not null)
            copy.Content = new StringContent(await request.Content.ReadAsStringAsync());
        return copy;
    }

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}

public class OAuthRegistrationAndScopeStepUpTests_ScopeStepUp
{
    private const string Resource = "https://api.example.com/mcp";

    [Fact]
    public async Task InsufficientScope_RequestsOnlyMissingScopesAndRetriesOnce()
    {
        var store = new InMemoryTokenStore();
        await store.SaveTokensAsync(Resource, new OAuthTokens { AccessToken = "old", Scope = "openid profile" });
        var provider = new RecordingAuthorizationProvider(new OAuthTokens { AccessToken = "new", Scope = "openid profile email" });
        var transport = new StepUpHandler();
        using var client = new HttpClient(CreateHandler(store, provider, transport));

        var response = await client.GetAsync(Resource);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(["email"], provider.Requests.Single().RequestedScopes);
        Assert.Equal(2, transport.ProtectedRequestCount);
        Assert.Equal("new", (await store.LoadTokensAsync(Resource))!.AccessToken);
    }

    [Fact]
    public async Task InsufficientScope_WithoutProviderOrWithSameTokenSurfacesOriginalChallenge()
    {
        var store = new InMemoryTokenStore();
        await store.SaveTokensAsync(Resource, new OAuthTokens { AccessToken = "old", Scope = "profile" });
        var transport = new StepUpHandler();
        using (var client = new HttpClient(CreateHandler(store, null, transport)))
        {
            var response = await client.GetAsync(Resource);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal(1, transport.ProtectedRequestCount);
        }

        transport = new StepUpHandler();
        using var sameTokenClient = new HttpClient(CreateHandler(store,
            new RecordingAuthorizationProvider(new OAuthTokens { AccessToken = "old", Scope = "profile email" }), transport));
        var sameTokenResponse = await sameTokenClient.GetAsync(Resource);
        Assert.Equal(HttpStatusCode.Unauthorized, sameTokenResponse.StatusCode);
        Assert.Equal(1, transport.ProtectedRequestCount);
    }

    [Fact]
    public async Task ConcurrentScopeStepUp_UsesOneAuthorizationAndBothRequestsRetryWithNewToken()
    {
        var store = new InMemoryTokenStore();
        await store.SaveTokensAsync(Resource, new OAuthTokens { AccessToken = "old", Scope = "profile" });
        var provider = new RecordingAuthorizationProvider(new OAuthTokens { AccessToken = "new", Scope = "profile email" });
        var transport = new StepUpHandler(synchronizeUnauthorized: true);
        using var client = new HttpClient(CreateHandler(store, provider, transport));

        var responses = await Task.WhenAll(client.GetAsync(Resource), client.GetAsync(Resource));

        Assert.All(responses, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        Assert.Single(provider.Requests);
        Assert.Equal(4, transport.ProtectedRequestCount);
    }

    [Fact]
    public async Task Retry_ClonesContentHeadersAndOptionsWithoutRejectedAuthorization()
    {
        var store = new InMemoryTokenStore();
        await store.SaveTokensAsync(Resource, new OAuthTokens { AccessToken = "old", Scope = "profile" });
        var provider = new RecordingAuthorizationProvider(new OAuthTokens { AccessToken = "new", Scope = "profile email" });
        var transport = new StepUpHandler();
        using var client = new HttpClient(CreateHandler(store, provider, transport));
        using var request = new HttpRequestMessage(HttpMethod.Post, Resource)
        {
            Content = new StringContent("payload", Encoding.UTF8, "application/custom"),
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        request.Content.Headers.Add("X-Content-Header", "kept");
        request.Options.Set(new HttpRequestOptionsKey<string>("test-option"), "kept");
        request.Headers.Add("X-Request-Header", "kept");
        request.Headers.Add("MCP-Protocol-Version", "2025-11-25");
        request.Headers.Add("Mcp-Session-Id", "session-1");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("new", transport.LastAuthorization);
        Assert.Equal("payload", transport.LastContent);
        Assert.Equal("kept", transport.LastContentHeader);
        Assert.Equal("kept", transport.LastOption);
        Assert.Equal("kept", transport.LastRequestHeader);
        Assert.Equal("2025-11-25", transport.LastProtocolVersion);
        Assert.Equal("session-1", transport.LastSessionId);
        Assert.Equal(HttpVersion.Version20, transport.LastVersion);
        Assert.Equal(HttpVersionPolicy.RequestVersionExact, transport.LastVersionPolicy);
    }

    [Fact]
    public async Task ScopeStepUp_CancellationPropagatesWithoutChangingStoredTokens()
    {
        var store = new InMemoryTokenStore();
        await store.SaveTokensAsync(Resource, new OAuthTokens { AccessToken = "old", Scope = "profile" });
        var transport = new StepUpHandler();
        using var cancellation = new CancellationTokenSource();
        var provider = new BlockingAuthorizationProvider();
        using var client = new HttpClient(CreateHandler(store, provider, transport));
        var request = client.GetAsync(Resource, cancellation.Token);
        await provider.Started.Task;
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);

        Assert.Equal("old", (await store.LoadTokensAsync(Resource))!.AccessToken);
        Assert.Equal(1, transport.ProtectedRequestCount);
    }

    private static OAuthDelegatingHandler CreateHandler(
        ITokenStore store, IOAuthAuthorizationProvider? provider, HttpMessageHandler transport) =>
        new(new OAuthClient(new HttpClient(new TestHttpMessageHandler(
                (Func<HttpRequestMessage, HttpResponseMessage>)(_ => throw new Xunit.Sdk.XunitException("No refresh expected")))), store),
            Resource,
            Metadata(),
            "client-id",
            transport,
            authorizationProvider: provider,
            authorizationRedirectUri: "https://client.example.com/callback");

    private static AuthorizationServerMetadata Metadata() => new()
    {
        Issuer = "https://auth.example.com",
        AuthorizationEndpoint = "https://auth.example.com/authorize",
        TokenEndpoint = "https://auth.example.com/token"
    };

    private sealed class RecordingAuthorizationProvider(OAuthTokens? result) : IOAuthAuthorizationProvider
    {
        public List<OAuthAuthorizationRequest> Requests { get; } = [];

        public Task<OAuthTokens?> AuthorizeAsync(OAuthAuthorizationRequest request, CancellationToken cancellationToken = default)
        {
            Requests.Add(request);
            return Task.FromResult(result);
        }
    }

    private sealed class BlockingAuthorizationProvider : IOAuthAuthorizationProvider
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<OAuthTokens?> AuthorizeAsync(OAuthAuthorizationRequest request, CancellationToken cancellationToken = default)
        {
            Started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return null;
        }
    }

    private sealed class StepUpHandler(bool synchronizeUnauthorized = false) : HttpMessageHandler
    {
        private readonly TaskCompletionSource _bothUnauthorized = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _protectedRequestCount;
        private int _unauthorizedRequestCount;

        public int ProtectedRequestCount => _protectedRequestCount;
        public string? LastAuthorization { get; private set; }
        public string? LastContent { get; private set; }
        public string? LastContentHeader { get; private set; }
        public string? LastOption { get; private set; }
        public string? LastRequestHeader { get; private set; }
        public string? LastProtocolVersion { get; private set; }
        public string? LastSessionId { get; private set; }
        public Version? LastVersion { get; private set; }
        public HttpVersionPolicy? LastVersionPolicy { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _protectedRequestCount);
            if (request.Headers.Authorization?.Parameter == "new")
            {
                LastAuthorization = request.Headers.Authorization.Parameter;
                LastContent = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
                LastContentHeader = HeaderValue(request.Content?.Headers, "X-Content-Header");
                request.Options.TryGetValue(new HttpRequestOptionsKey<string>("test-option"), out var option);
                LastOption = option;
                LastRequestHeader = HeaderValue(request.Headers, "X-Request-Header");
                LastProtocolVersion = HeaderValue(request.Headers, "MCP-Protocol-Version");
                LastSessionId = HeaderValue(request.Headers, "Mcp-Session-Id");
                LastVersion = request.Version;
                LastVersionPolicy = request.VersionPolicy;
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            if (synchronizeUnauthorized && Interlocked.Increment(ref _unauthorizedRequestCount) <= 2)
            {
                if (_unauthorizedRequestCount == 2)
                    _bothUnauthorized.TrySetResult();
                await _bothUnauthorized.Task.WaitAsync(cancellationToken);
            }

            var response = new HttpResponseMessage(HttpStatusCode.Unauthorized);
            response.Headers.TryAddWithoutValidation("WWW-Authenticate", "Bearer error=\"insufficient_scope\", scope=\"profile email\"");
            return response;
        }

        private static string? HeaderValue(HttpHeaders? headers, string name) =>
            headers is not null && headers.TryGetValues(name, out var values) ? values.SingleOrDefault() : null;
    }

}

internal sealed class TestHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _respond;

    public TestHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) =>
        _respond = (request, _) => Task.FromResult(respond(request));

    public TestHttpMessageHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond) =>
        _respond = (request, _) => respond(request);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        _respond(request, cancellationToken);
}
