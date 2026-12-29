/*
 * *****************************************************************************
 * Copyright (C) 2026 Dennis Sheirer
 * ****************************************************************************
 */
package io.github.dsheirer.web.auth;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.Collectors;

/** Bounded, redirect-free calls to one OpenID Connect provider and strict ID-token validation. */
final class OidcProviderClient
{
    private static final int MAXIMUM_RESPONSE_BYTES = 1024 * 1024;
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
    private static final long METADATA_LIFETIME_NANOS = Duration.ofHours(1).toNanos();
    private static final int MAXIMUM_CLOCK_SKEW_SECONDS = 60;
    /** Public-key signatures only: "none" and shared-secret algorithms are never accepted. */
    private static final Set<JWSAlgorithm> ALGORITHMS = Set.of(JWSAlgorithm.RS256, JWSAlgorithm.RS384,
        JWSAlgorithm.RS512, JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512, JWSAlgorithm.ES256,
        JWSAlgorithm.ES384, JWSAlgorithm.ES512);

    private final HttpClient mClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER).build();
    private Metadata mMetadata;
    private long mMetadataReadAt;

    synchronized Metadata metadata(String issuer, boolean refresh) throws IOException, InterruptedException
    {
        if(!refresh && mMetadata != null && mMetadata.issuer().equals(issuer) &&
            System.nanoTime() - mMetadataReadAt < METADATA_LIFETIME_NANOS)
        {
            return mMetadata;
        }
        String base = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
        Map<String,Object> document = json(send(HttpRequest.newBuilder(
            URI.create(base + "/.well-known/openid-configuration")).header("Accept", "application/json").GET()));
        if(!issuer.equals(document.get("issuer")))
        {
            throw new IOException("The provider reports a different issuer URL. Copy it exactly, including any " +
                "final slash");
        }
        Metadata metadata;
        try
        {
            List<?> methods = document.get("token_endpoint_auth_methods_supported") instanceof List<?> list ? list : null;
            boolean postSecret = methods != null && !methods.contains("client_secret_basic") &&
                methods.contains("client_secret_post");
            metadata = new Metadata(issuer, endpoint(document, "authorization_endpoint", true),
                endpoint(document, "token_endpoint", true), endpoint(document, "jwks_uri", true),
                endpoint(document, "userinfo_endpoint", false), postSecret,
                Boolean.TRUE.equals(document.get("authorization_response_iss_parameter_supported")));
        }
        catch(IllegalArgumentException exception)
        {
            throw new IOException("The provider's discovery document is incomplete", exception);
        }
        mMetadata = metadata;
        mMetadataReadAt = System.nanoTime();
        return metadata;
    }

    Tokens exchange(OidcSettings settings, Metadata metadata, String code, String verifier)
        throws IOException, InterruptedException
    {
        Map<String,String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", code);
        form.put("redirect_uri", settings.redirectUri());
        form.put("code_verifier", verifier);
        HttpRequest.Builder request = HttpRequest.newBuilder(metadata.token())
            .header("Accept", "application/json").header("Content-Type", "application/x-www-form-urlencoded");
        if(settings.clientSecret().isEmpty() || metadata.postSecret())
        {
            form.put("client_id", settings.clientId());
            if(!settings.clientSecret().isEmpty())
            {
                form.put("client_secret", settings.clientSecret());
            }
        }
        else
        {
            //RFC 6749 section 2.3.1 form-encodes both values before Basic encoding.
            String credentials = encode(settings.clientId()) + ":" + encode(settings.clientSecret());
            request.header("Authorization", "Basic " +
                Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8)));
        }
        Map<String,Object> response = json(send(request.POST(HttpRequest.BodyPublishers.ofString(encode(form)))));
        if(!(response.get("id_token") instanceof String idToken))
        {
            throw new IOException("The provider did not return an ID token");
        }
        return new Tokens(idToken, response.get("access_token") instanceof String token ? token : null);
    }

    /** Validates the signature, issuer, audience, authorized party, lifetime, and nonce. */
    JWTClaimsSet validate(OidcSettings settings, Metadata metadata, String idToken, String nonce)
        throws IOException, InterruptedException
    {
        try
        {
            JWKSet keys = JWKSet.parse(json(send(HttpRequest.newBuilder(metadata.jwks())
                .header("Accept", "application/json").GET())));
            DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
            processor.setJWSTypeVerifier(new DefaultJOSEObjectTypeVerifier<>(JOSEObjectType.JWT, null));
            processor.setJWSKeySelector(new JWSVerificationKeySelector<>(ALGORITHMS, new ImmutableJWKSet<>(keys)));
            DefaultJWTClaimsVerifier<SecurityContext> claimsVerifier = new DefaultJWTClaimsVerifier<>(
                settings.clientId(), new JWTClaimsSet.Builder().issuer(metadata.issuer()).claim("nonce", nonce).build(),
                Set.of("sub", "iat", "exp"));
            claimsVerifier.setMaxClockSkew(MAXIMUM_CLOCK_SKEW_SECONDS);
            processor.setJWTClaimsSetVerifier(claimsVerifier);
            JWTClaimsSet claims = processor.process(idToken, null);
            Object authorizedParty = claims.getClaim("azp");
            if(authorizedParty != null ? !settings.clientId().equals(authorizedParty) :
                claims.getAudience().size() != 1)
            {
                throw new IOException("The provider issued the ID token to another client");
            }
            if(claims.getSubject() == null || claims.getSubject().isBlank() || claims.getSubject().length() > 255)
            {
                throw new IOException("The provider returned an invalid subject");
            }
            return claims;
        }
        catch(ParseException | BadJOSEException | com.nimbusds.jose.JOSEException exception)
        {
            //Library messages describe the failed check, not token contents.
            throw new IOException("The provider's ID token was not accepted: " + exception.getMessage(), exception);
        }
    }

    /** Reads supplementary claims, which count only when they describe the same subject as the ID token. */
    Map<String,Object> userInfo(Metadata metadata, String accessToken, String subject)
        throws IOException, InterruptedException
    {
        Map<String,Object> claims = json(send(HttpRequest.newBuilder(metadata.userInfo())
            .header("Accept", "application/json").header("Authorization", "Bearer " + accessToken).GET()));
        if(!subject.equals(claims.get("sub")))
        {
            throw new IOException("The provider returned user information for a different subject");
        }
        return claims;
    }

    private byte[] send(HttpRequest.Builder request) throws IOException, InterruptedException
    {
        //HttpRequest timeouts end at the response headers, so one deadline covers the bounded body as well.
        CompletableFuture<HttpResponse<byte[]>> pending = mClient.sendAsync(request.timeout(REQUEST_TIMEOUT).build(),
            HttpResponse.BodyHandlers.limiting(HttpResponse.BodyHandlers.ofByteArray(), MAXIMUM_RESPONSE_BYTES));
        HttpResponse<byte[]> response;
        try
        {
            response = pending.get(REQUEST_TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
        }
        catch(ExecutionException | TimeoutException exception)
        {
            pending.cancel(true);
            throw new IOException("The provider could not be reached", exception);
        }
        catch(InterruptedException exception)
        {
            pending.cancel(true);
            throw exception;
        }
        if(response.statusCode() != 200)
        {
            throw new IOException("The provider answered with HTTP " + response.statusCode() + " at " +
                response.uri().getPath());
        }
        return response.body();
    }

    private static Map<String,Object> json(byte[] body) throws IOException
    {
        try
        {
            return JSONObjectUtils.parse(new String(body, StandardCharsets.UTF_8));
        }
        catch(ParseException exception)
        {
            throw new IOException("The provider returned an unreadable response", exception);
        }
    }

    private static URI endpoint(Map<String,Object> document, String name, boolean required)
    {
        Object value = document.get(name);
        if(value == null && !required)
        {
            return null;
        }
        if(!(value instanceof String text))
        {
            throw new IllegalArgumentException(name + " is missing");
        }
        return OidcSettings.secureUri(text, name);
    }

    static String encode(Map<String,String> values)
    {
        return values.entrySet().stream().map(entry -> encode(entry.getKey()) + "=" + encode(entry.getValue()))
            .collect(Collectors.joining("&"));
    }

    private static String encode(String value)
    {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    record Metadata(String issuer, URI authorization, URI token, URI jwks, URI userInfo, boolean postSecret,
                    boolean returnsIssuer)
    {
    }

    record Tokens(String idToken, String accessToken)
    {
        @Override
        public String toString()
        {
            return "OidcTokens[redacted]";
        }
    }
}
