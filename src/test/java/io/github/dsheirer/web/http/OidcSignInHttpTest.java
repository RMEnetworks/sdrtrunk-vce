/*
 * *****************************************************************************
 * Copyright (C) 2026 Dennis Sheirer
 * *****************************************************************************
 */
package io.github.dsheirer.web.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.dsheirer.database.SdrTrunkDatabaseSchema;
import io.github.dsheirer.web.auth.OidcSettings;
import io.github.dsheirer.web.auth.OidcSignInService;
import io.github.dsheirer.web.auth.WebAccessService;
import io.github.dsheirer.web.auth.WebAuthenticationService;
import io.github.dsheirer.web.auth.WebCapability;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Complete sign-in flows over HTTP against a local provider that issues real signed tokens. */
class OidcSignInHttpTest
{
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String CLIENT_ID = "vce client";
    private static final String CLIENT_SECRET = "s3cret:/+ value";
    private static final String PASSWORD = "synthetic-password-2026";

    @TempDir
    Path mDirectory;
    private final HttpClient mClient = HttpClient.newHttpClient();
    private final ExecutorService mExecutor = Executors.newCachedThreadPool();
    private Provider mProvider;
    private HttpServer mServer;
    private WebAccessService mAccess;
    private WebAuthenticationService mAuthentication;
    private OidcSignInService mService;
    private String mOrigin;

    @BeforeEach
    void start() throws Exception
    {
        Path database = mDirectory.resolve("sdrtrunk.sqlite");
        try(Connection connection = DriverManager.getConnection("jdbc:sqlite:" + database))
        {
            SdrTrunkDatabaseSchema.create(connection);
        }
        mAccess = new WebAccessService(database);
        mAccess.provisionOrResetPrimaryAdmin(PASSWORD.toCharArray());
        mAuthentication = new WebAuthenticationService(mAccess);
        mService = new OidcSignInService(mDirectory, mAccess, mAuthentication);
        mProvider = new Provider(mExecutor);
        WebRequestSecurity security = new WebRequestSecurity(mAccess, mAuthentication);
        mServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mServer.setExecutor(mExecutor);
        mOrigin = "http://127.0.0.1:" + mServer.getAddress().getPort();
        WebSessionHttpController sessions =
            new WebSessionHttpController(mAccess, mAuthentication, security, mService);
        sessions.register(mServer);
        new OidcHttpController(mService, sessions, security).register(mServer);
        mServer.createContext(OidcAdminHttpController.PATH, security.protectApi(WebCapability.ADMIN_USERS,
            new OidcAdminHttpController(mService, mAccess, mAuthentication)::handle));
        mServer.start();
    }

    @AfterEach
    void stop()
    {
        mServer.stop(0);
        mProvider.server.stop(0);
        mAuthentication.close();
        mExecutor.shutdownNow();
    }

    @Test
    void administratorLinksAnIdentityAndSignsInWithIt() throws Exception
    {
        configure(false, "");
        assertOutcome("not_linked", complete(begin("sign_in", null)));

        Login admin = passwordLogin("admin");
        assertFalse(session(admin.cookie()).at("/single_sign_on/linked").booleanValue());
        HttpResponse<String> linked = complete(begin("link", admin));
        assertEquals("/?view=settings&section=sign-in&sso=success", location(linked));
        assertTrue(session(admin.cookie()).at("/single_sign_on/linked").booleanValue());

        HttpResponse<String> signedIn = complete(begin("sign_in", null));
        assertEquals(303, signedIn.statusCode());
        assertEquals("/", location(signedIn));
        String setCookie = signedIn.headers().allValues("Set-Cookie").stream()
            .filter(value -> value.startsWith(WebRequestSecurity.SESSION_COOKIE_NAME)).findFirst().orElseThrow();
        assertTrue(setCookie.contains("HttpOnly") && setCookie.contains("SameSite=Strict"));
        JsonNode session = session(setCookie.split(";")[0]);
        assertEquals("admin", session.get("username").textValue());
        assertTrue(session.get("primary").booleanValue());

        assertEquals(200, send("DELETE", OidcHttpController.LINK_PATH, admin, null).statusCode());
        assertOutcome("not_linked", complete(begin("sign_in", null)));
    }

    @Test
    void matchingNamesNeverReachAnExistingAccount() throws Exception
    {
        mAccess.createUser("listener", PASSWORD.toCharArray());
        configure(true, "");
        mProvider.claims.put("preferred_username", "Listener");
        assertOutcome("username_unavailable", complete(begin("sign_in", null)));
        mProvider.claims.put("preferred_username", "admin@example.com");
        assertOutcome("username_unavailable", complete(begin("sign_in", null)));
        assertEquals(0, mAuthentication.getActiveSessionCount());
    }

    @Test
    void createsOrdinaryAccountsOnlyForTheRequiredGroup() throws Exception
    {
        configure(true, "radio");
        mProvider.claims.put("groups", List.of("staff"));
        mProvider.claims.put("preferred_username", "New Person@example.com");
        assertOutcome("not_allowed", complete(begin("sign_in", null)));
        assertEquals(1, mAccess.accounts().size());

        //Providers such as Authelia return these only from the user-information endpoint.
        mProvider.claims.clear();
        mProvider.userInfo.put("groups", List.of("staff", "radio"));
        mProvider.userInfo.put("preferred_username", "New Person@example.com");
        HttpResponse<String> response = complete(begin("sign_in", null));
        assertEquals("/", location(response));
        JsonNode session = session(sessionCookie(response));
        assertEquals("new-person", session.get("username").textValue());
        assertEquals("user", session.get("tier").textValue());

        //A later sign-in uses the subject, even after the provider renames the person.
        mProvider.userInfo.put("preferred_username", "renamed");
        assertEquals("new-person", session(sessionCookie(complete(begin("sign_in", null)))).get("username").textValue());
        assertEquals(2, mAccess.accounts().size());

        //Leaving the group stops an already linked identity.
        mProvider.userInfo.put("groups", List.of("staff"));
        assertOutcome("not_allowed", complete(begin("sign_in", null)));
        mProvider.userInfo.put("sub", "someone-else");
        assertOutcome("provider_error", complete(begin("sign_in", null)));
    }

    @Test
    void rejectsTokensThatFailAnyCheck() throws Exception
    {
        configure(false, "");
        assertEquals("/?view=settings&section=sign-in&sso=success",
            location(complete(begin("link", passwordLogin("admin")))));
        Map<String,Consumer<Provider>> attacks = new HashMap<>();
        attacks.put("nonce", provider -> provider.claims.put("nonce", "other"));
        attacks.put("audience", provider -> provider.claims.put("aud", "other-client"));
        attacks.put("issuer", provider -> provider.claims.put("iss", "https://attacker.example"));
        attacks.put("authorized party", provider -> provider.claims.put("azp", "other-client"));
        attacks.put("extra audience", provider -> provider.claims.put("aud", List.of(CLIENT_ID, "other-client")));
        attacks.put("expired", provider -> provider.claims.put("exp", new Date(System.currentTimeMillis() - 300_000)));
        attacks.put("untrusted key", provider -> provider.signature = Signature.UNTRUSTED);
        attacks.put("unsigned", provider -> provider.signature = Signature.NONE);
        attacks.put("shared secret", provider -> provider.signature = Signature.HMAC);

        for(Map.Entry<String,Consumer<Provider>> attack: attacks.entrySet())
        {
            mProvider.claims.clear();
            mProvider.signature = Signature.TRUSTED;
            attack.getValue().accept(mProvider);
            HttpResponse<String> response = complete(begin("sign_in", null));
            assertEquals("/?sso=provider_error", location(response), attack.getKey());
            assertTrue(response.headers().allValues("Set-Cookie").stream()
                .noneMatch(value -> value.startsWith(WebRequestSecurity.SESSION_COOKIE_NAME)), attack.getKey());
        }
        mProvider.claims.clear();
        mProvider.signature = Signature.TRUSTED;
        assertEquals("/", location(complete(begin("sign_in", null))));
    }

    @Test
    void bindsEachResponseToOneBrowserAndOneUse() throws Exception
    {
        configure(false, "");
        assertEquals("/?view=settings&section=sign-in&sso=success",
            location(complete(begin("link", passwordLogin("admin")))));
        Attempt attempt = begin("sign_in", null);
        assertTrue(attempt.setCookie().contains("SameSite=Lax") && attempt.setCookie().contains("HttpOnly"));
        assertOutcome("expired", complete(new Attempt(attempt.url(), begin("sign_in", null).setCookie())));
        assertOutcome("expired", complete(new Attempt(attempt.url(), "none=1")));
        assertEquals("/", location(complete(attempt)));
        assertOutcome("expired", complete(attempt));

        Attempt stale = begin("sign_in", null);
        configure(false, "radio");
        assertOutcome("expired", complete(stale));

        Attempt cancelled = begin("sign_in", null);
        assertOutcome("cancelled", callback("error=access_denied&state=" + query(cancelled.url()).get("state"),
            cancelled.setCookie()));
    }

    @Test
    void rejectsCrossSiteStartsAndUnprotectedLinks() throws Exception
    {
        configure(false, "");
        assertEquals(403, post(OidcHttpController.START_PATH, "https://attacker.example", null, null).statusCode());
        assertEquals(403, post(OidcHttpController.START_PATH, mOrigin, null, "link").statusCode());
        Login admin = passwordLogin("admin");
        assertEquals(403, post(OidcHttpController.START_PATH, mOrigin, new Login(admin.cookie(), "x".repeat(43)),
            "link").statusCode());

        OidcSettings current = mService.settings();
        mService.replaceSettings(new OidcSettings(true, "", "https://vce.example.com", current.issuer(), CLIENT_ID, "",
            "openid", false, "", ""));
        HttpResponse<String> wrongAddress = post(OidcHttpController.START_PATH, mOrigin, null, "sign_in");
        assertEquals(409, wrongAddress.statusCode());
        assertTrue(wrongAddress.body().contains("https://vce.example.com"));
    }

    @Test
    void anIdentityBelongsToOneAccountAndDeletedAccountsLoseIt() throws Exception
    {
        configure(false, "");
        mAccess.createUser("first", PASSWORD.toCharArray());
        mAccess.createUser("second", PASSWORD.toCharArray());
        complete(begin("link", passwordLogin("first")));
        Login second = passwordLogin("second");
        assertTrue(location(complete(begin("link", second))).endsWith("sso=identity_in_use"));
        mAccess.deleteUser("first");
        mAccess.createUser("first", PASSWORD.toCharArray());
        assertOutcome("not_linked", complete(begin("sign_in", null)));
        assertTrue(location(complete(begin("link", second))).endsWith("sso=success"));

        //A signed-out browser cannot finish linking.
        Attempt attempt = begin("link", second);
        mAuthentication.invalidateAccountSessions("second");
        assertTrue(location(complete(attempt)).endsWith("sso=expired"));
    }

    @Test
    void administrationKeepsTheSecretPrivateAndSettingsPersist() throws Exception
    {
        Login admin = passwordLogin("admin");
        String settings = settingsJson(mProvider.issuer, CLIENT_SECRET);
        assertEquals(401, send("GET", OidcAdminHttpController.PATH, null, null).statusCode());
        HttpResponse<String> saved = send("PUT", OidcAdminHttpController.PATH, admin, settings);
        assertEquals(200, saved.statusCode(), saved.body());
        assertFalse(saved.body().contains(CLIENT_SECRET));
        assertTrue(JSON.readTree(saved.body()).at("/data/client_secret_saved").booleanValue());
        assertEquals(200, send("POST", OidcAdminHttpController.PATH + "/test", admin, "{}").statusCode());

        assertEquals(200, send("PUT", OidcAdminHttpController.PATH, admin,
            settingsJson(mProvider.issuer, null)).statusCode());
        assertEquals(CLIENT_SECRET, mService.settings().clientSecret());
        assertEquals(422, send("PUT", OidcAdminHttpController.PATH, admin,
            settingsJson("https://other.example", null)).statusCode());
        assertEquals(422, send("PUT", OidcAdminHttpController.PATH, admin,
            settingsJson("http://other.example", "x")).statusCode());

        complete(begin("link", admin));
        assertEquals("admin", JSON.readTree(send("GET", OidcAdminHttpController.PATH, admin, null).body())
            .at("/data/linked_usernames/0").textValue());
        OidcSignInService reopened = new OidcSignInService(mDirectory, mAccess, mAuthentication);
        assertEquals(mService.settings(), reopened.settings());
        assertEquals(List.of("admin"), reopened.linkedUsernames());
        Path file = mDirectory.resolve("security/oidc/oidc.json");
        if(Files.getFileStore(file).supportsFileAttributeView("posix"))
        {
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        }
        assertEquals(200, send("DELETE", OidcAdminHttpController.PATH + "/links/admin", admin, null).statusCode());
        assertEquals(List.of(), mService.linkedUsernames());

        Files.writeString(file, "{}");
        assertThrows(IOException.class, () -> new OidcSignInService(mDirectory, mAccess, mAuthentication));
    }

    @Test
    void disabledSignOnIsNotAdvertised() throws Exception
    {
        assertTrue(session("none=1").path("single_sign_on").isMissingNode());
        assertEquals(404, post(OidcHttpController.START_PATH, mOrigin, null, "sign_in").statusCode());
        configure(false, "");
        assertEquals("Test ID", session("none=1").at("/single_sign_on/label").textValue());
    }

    private void configure(boolean createAccounts, String requiredGroup) throws IOException
    {
        mService.replaceSettings(new OidcSettings(true, "Test ID", mOrigin, mProvider.issuer, CLIENT_ID,
            CLIENT_SECRET, "", createAccounts, "", requiredGroup));
    }

    private String settingsJson(String issuer, String secret) throws IOException
    {
        Map<String,Object> values = new HashMap<>(Map.of("enabled", true, "display_name", "Test ID", "public_url",
            mOrigin, "issuer", issuer, "client_id", CLIENT_ID, "scopes", "", "create_accounts", false,
            "groups_claim", "", "required_group", ""));
        if(secret != null)
        {
            values.put("client_secret", secret);
        }
        return JSON.writeValueAsString(values);
    }

    private Attempt begin(String purpose, Login login) throws Exception
    {
        HttpResponse<String> response = post(OidcHttpController.START_PATH, mOrigin, login, purpose);
        assertEquals(200, response.statusCode(), response.body());
        return new Attempt(JSON.readTree(response.body()).at("/data/authorization_url").textValue(),
            response.headers().firstValue("Set-Cookie").orElseThrow());
    }

    /** Plays the provider's consent page, then follows its redirect without any Strict session cookie. */
    private HttpResponse<String> complete(Attempt attempt) throws Exception
    {
        Map<String,String> request = query(attempt.url());
        assertEquals("S256", request.get("code_challenge_method"));
        assertEquals(mOrigin + OidcHttpController.CALLBACK_PATH, request.get("redirect_uri"));
        mProvider.nonce = request.get("nonce");
        mProvider.challenge = request.get("code_challenge");
        return callback("code=one-time&state=" + request.get("state"), attempt.setCookie());
    }

    private HttpResponse<String> callback(String query, String setCookie) throws Exception
    {
        return mClient.send(HttpRequest.newBuilder(URI.create(mOrigin + OidcHttpController.CALLBACK_PATH + "?" + query))
            .header("Cookie", setCookie.split(";")[0]).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, String origin, Login login, String purpose) throws Exception
    {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(mOrigin + path)).header("Origin", origin)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString("{\"purpose\":\"" + purpose + "\"}"));
        return mClient.send(authenticate(request, login).build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> send(String method, String path, Login login, String body) throws Exception
    {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(mOrigin + path)).header("Origin", mOrigin)
            .method(method, body == null ? HttpRequest.BodyPublishers.noBody() :
                HttpRequest.BodyPublishers.ofString(body));
        if(body != null)
        {
            request.header("Content-Type", "application/json");
        }
        return mClient.send(authenticate(request, login).build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpRequest.Builder authenticate(HttpRequest.Builder request, Login login)
    {
        return login == null ? request : request.header("Cookie", login.cookie())
            .header(WebRequestSecurity.CSRF_HEADER_NAME, login.csrf());
    }

    private Login passwordLogin(String username) throws Exception
    {
        HttpResponse<String> response = send("POST", WebSessionHttpController.LOGIN_PATH, null,
            JSON.writeValueAsString(Map.of("username", username, "password", PASSWORD)));
        assertEquals(200, response.statusCode(), response.body());
        return new Login(sessionCookie(response), JSON.readTree(response.body()).at("/data/csrf_token").textValue());
    }

    private JsonNode session(String cookie) throws Exception
    {
        return JSON.readTree(mClient.send(HttpRequest.newBuilder(URI.create(mOrigin +
            WebSessionHttpController.SESSION_PATH)).header("Cookie", cookie).GET().build(),
            HttpResponse.BodyHandlers.ofString()).body()).get("data");
    }

    private static String sessionCookie(HttpResponse<String> response)
    {
        return response.headers().allValues("Set-Cookie").stream()
            .filter(value -> value.startsWith(WebRequestSecurity.SESSION_COOKIE_NAME)).findFirst().orElseThrow()
            .split(";")[0];
    }

    private static String location(HttpResponse<String> response)
    {
        return response.headers().firstValue("Location").orElseThrow();
    }

    private static void assertOutcome(String expected, HttpResponse<String> response)
    {
        assertEquals("/?sso=" + expected, location(response));
    }

    private static Map<String,String> query(String url)
    {
        return form(URI.create(url).getRawQuery());
    }

    private static Map<String,String> form(String value)
    {
        Map<String,String> values = new HashMap<>();
        for(String pair: value.split("&"))
        {
            String[] parts = pair.split("=", 2);
            values.put(parts[0], URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
        }
        return values;
    }

    private record Attempt(String url, String setCookie) {}

    private record Login(String cookie, String csrf) {}

    private enum Signature { TRUSTED, UNTRUSTED, NONE, HMAC }

    private static final class Provider
    {
        private final HttpServer server;
        private final String issuer;
        private final RSAKey key = new RSAKeyGenerator(2048).keyID("current").generate();
        private final RSAKey untrusted = new RSAKeyGenerator(2048).keyID("current").generate();
        private final Map<String,Object> claims = new HashMap<>();
        private final Map<String,Object> userInfo = new HashMap<>();
        private volatile Signature signature = Signature.TRUSTED;
        private volatile String nonce;
        private volatile String challenge;

        private Provider(ExecutorService executor) throws Exception
        {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.setExecutor(executor);
            issuer = "http://127.0.0.1:" + server.getAddress().getPort() + "/realm/";
            server.createContext("/realm/.well-known/openid-configuration", exchange -> respond(exchange, 200, Map.of(
                "issuer", issuer, "authorization_endpoint", issuer + "authorize?tenant=1", "token_endpoint",
                issuer + "token", "jwks_uri", issuer + "keys", "userinfo_endpoint", issuer + "userinfo")));
            server.createContext("/realm/keys", exchange -> respond(exchange, 200,
                new JWKSet(key.toPublicJWK()).toJSONObject()));
            server.createContext("/realm/token", this::token);
            server.createContext("/realm/userinfo", exchange -> {
                Map<String,Object> response = new HashMap<>(Map.of("sub", "subject-1"));
                response.putAll(userInfo);
                boolean accepted = "Bearer access".equals(exchange.getRequestHeaders().getFirst("Authorization"));
                respond(exchange, accepted ? 200 : 401, response);
            });
            server.start();
        }

        private void token(HttpExchange exchange) throws IOException
        {
            Map<String,String> request =
                form(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String basic = "Basic " + Base64.getEncoder().encodeToString(
                "vce+client:s3cret%3A%2F%2B+value".getBytes(StandardCharsets.UTF_8));
            try
            {
                String verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest
                    .getInstance("SHA-256").digest(request.get("code_verifier").getBytes(StandardCharsets.US_ASCII)));
                if(!basic.equals(exchange.getRequestHeaders().getFirst("Authorization")) ||
                    !verifier.equals(challenge) || !"one-time".equals(request.get("code")))
                {
                    respond(exchange, 400, Map.of("error", "invalid_grant"));
                    return;
                }
                respond(exchange, 200, Map.of("id_token", idToken(), "access_token", "access", "token_type", "Bearer"));
            }
            catch(Exception exception)
            {
                throw new IOException(exception);
            }
        }

        private String idToken() throws Exception
        {
            long now = System.currentTimeMillis();
            JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder().issuer(issuer).subject("subject-1")
                .audience(CLIENT_ID).issueTime(new Date(now)).expirationTime(new Date(now + 60_000))
                .claim("nonce", nonce);
            claims.forEach(builder::claim);
            JWTClaimsSet value = builder.build();
            if(signature == Signature.NONE)
            {
                return new PlainJWT(value).serialize();
            }
            boolean hmac = signature == Signature.HMAC;
            SignedJWT token = new SignedJWT(new JWSHeader.Builder(hmac ? JWSAlgorithm.HS256 : JWSAlgorithm.RS256)
                .keyID("current").type(JOSEObjectType.JWT).build(), value);
            token.sign(hmac ? new MACSigner(key.toRSAPublicKey().getEncoded()) :
                new RSASSASigner(signature == Signature.TRUSTED ? key : untrusted));
            return token.serialize();
        }

        private static void respond(HttpExchange exchange, int status, Map<String,Object> value) throws IOException
        {
            byte[] body = JSON.writeValueAsBytes(value);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        }
    }
}
