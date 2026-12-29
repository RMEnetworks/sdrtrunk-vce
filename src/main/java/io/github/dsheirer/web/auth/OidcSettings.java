/*
 * *****************************************************************************
 * Copyright (C) 2026 Dennis Sheirer
 * ****************************************************************************
 */
package io.github.dsheirer.web.auth;

import java.net.URI;
import java.util.Locale;
import java.util.Objects;

/**
 * Validated OpenID Connect sign-in settings. The secret is never included in diagnostics or administration responses.
 *
 * @param publicUrl browser origin that the provider returns to; never derived from request headers
 * @param requiredGroup optional value that must be present in {@code groupsClaim} for every single sign-on
 */
public record OidcSettings(boolean enabled, String displayName, String publicUrl, String issuer, String clientId,
                           String clientSecret, String scopes, boolean createAccounts, String groupsClaim,
                           String requiredGroup)
{
    public static final String CALLBACK_PATH = "/api/v1/auth/oidc/callback";
    public static final String DEFAULT_SCOPES = "openid profile email";
    public static final String DEFAULT_GROUPS_CLAIM = "groups";

    public OidcSettings
    {
        displayName = text(displayName, 64, "Button name");
        publicUrl = text(publicUrl, 512, "VCE address");
        issuer = text(issuer, 1024, "Issuer URL");
        clientId = text(clientId, 512, "Client ID");
        clientSecret = clientSecret == null ? "" : clientSecret;
        scopes = text(scopes, 512, "Scopes");
        groupsClaim = text(groupsClaim, 256, "Groups claim");
        requiredGroup = text(requiredGroup, 256, "Required group");

        if(clientSecret.length() > 4096 || clientSecret.chars().anyMatch(Character::isISOControl))
        {
            throw new IllegalArgumentException("Client secret is invalid");
        }
        if(scopes.isEmpty())
        {
            scopes = DEFAULT_SCOPES;
        }
        scopes = scopes.replaceAll("\\s+", " ");
        if(!java.util.List.of(scopes.split(" ")).contains("openid"))
        {
            throw new IllegalArgumentException("Scopes must include openid");
        }
        if(groupsClaim.isEmpty())
        {
            groupsClaim = DEFAULT_GROUPS_CLAIM;
        }
        if(!publicUrl.isEmpty())
        {
            publicUrl = origin(publicUrl);
        }
        if(!issuer.isEmpty())
        {
            URI uri = secureUri(issuer, "Issuer URL");
            if(uri.getRawQuery() != null)
            {
                throw new IllegalArgumentException("Issuer URL cannot contain a query");
            }
        }
        if(enabled && (publicUrl.isEmpty() || issuer.isEmpty() || clientId.isEmpty()))
        {
            throw new IllegalArgumentException("Enter the VCE address, issuer URL and client ID before turning on " +
                "single sign-on");
        }
    }

    public static OidcSettings disabled()
    {
        return new OidcSettings(false, "", "", "", "", "", DEFAULT_SCOPES, false, DEFAULT_GROUPS_CLAIM, "");
    }

    public String redirectUri()
    {
        return publicUrl + CALLBACK_PATH;
    }

    public String buttonLabel()
    {
        return displayName.isEmpty() ? "single sign-on" : displayName;
    }

    /** Requires HTTPS, except for a provider or receiver on this computer. */
    static URI secureUri(String value, String label)
    {
        URI uri;
        try
        {
            uri = URI.create(Objects.requireNonNull(value));
        }
        catch(RuntimeException exception)
        {
            throw new IllegalArgumentException(label + " is invalid");
        }
        String host = uri.getHost();
        if(host == null || uri.getRawUserInfo() != null || uri.getRawFragment() != null)
        {
            throw new IllegalArgumentException(label + " is invalid");
        }
        boolean loopback = host.equals("127.0.0.1") || host.equals("[::1]") || host.equalsIgnoreCase("localhost");
        if(!"https".equalsIgnoreCase(uri.getScheme()) && !("http".equalsIgnoreCase(uri.getScheme()) && loopback))
        {
            throw new IllegalArgumentException(label + " must start with https://");
        }
        return uri;
    }

    private static String origin(String value)
    {
        URI uri = secureUri(value, "VCE address");
        if(uri.getRawQuery() != null || !(uri.getRawPath().isEmpty() || uri.getRawPath().equals("/")))
        {
            throw new IllegalArgumentException("VCE address must not contain a path, for example https://vce.example.com");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        boolean defaultPort = port < 0 || port == (scheme.equals("https") ? 443 : 80);
        return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port);
    }

    private static String text(String value, int maximum, String label)
    {
        String stripped = value == null ? "" : value.strip();
        if(stripped.length() > maximum || stripped.chars().anyMatch(Character::isISOControl))
        {
            throw new IllegalArgumentException(label + " is invalid");
        }
        return stripped;
    }

    @Override
    public String toString()
    {
        return "OidcSettings[enabled=" + enabled + ", issuer=" + issuer + ", clientSecret=<redacted>]";
    }
}
