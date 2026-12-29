/*
 * *****************************************************************************
 * Copyright (C) 2026 Dennis Sheirer
 * ****************************************************************************
 */
package io.github.dsheirer.web.http;

import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpExchange;
import io.github.dsheirer.web.auth.OidcSettings;
import io.github.dsheirer.web.auth.OidcSignInService;
import io.github.dsheirer.web.auth.WebAccessAccount;
import io.github.dsheirer.web.auth.WebAccessService;
import io.github.dsheirer.web.auth.WebAuthenticationService;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Administrator-only single sign-on settings, provider check, and account unlinking. */
public final class OidcAdminHttpController
{
    public static final String PATH = "/api/v1/admin/oidc";
    private static final String TEST_PATH = PATH + "/test";
    private static final String LINKS_PREFIX = PATH + "/links/";
    private static final Set<String> FIELDS = Set.of("enabled", "display_name", "public_url", "issuer", "client_id",
        "client_secret", "scopes", "create_accounts", "groups_claim", "required_group");
    private static final Logger mLog = LoggerFactory.getLogger(OidcAdminHttpController.class);

    private final OidcSignInService mService;
    private final WebAccessService mAccessService;
    private final WebAuthenticationService mAuthenticationService;

    public OidcAdminHttpController(OidcSignInService service, WebAccessService accessService,
                                   WebAuthenticationService authenticationService)
    {
        mService = Objects.requireNonNull(service, "Single sign-on service cannot be null");
        mAccessService = Objects.requireNonNull(accessService, "Web access service cannot be null");
        mAuthenticationService = Objects.requireNonNull(authenticationService,
            "Web authentication service cannot be null");
    }

    public void handle(HttpExchange exchange) throws IOException
    {
        WebRequestSecurity.prepareSecurityHeaders(exchange);
        if(!WebHttpSupport.requireNoQuery(exchange))
        {
            return;
        }
        String path = exchange.getRequestURI().getRawPath();
        String method = exchange.getRequestMethod();
        try
        {
            if(PATH.equals(path) && "GET".equals(method))
            {
                WebHttpSupport.sendData(exchange, 200, response());
            }
            else if(PATH.equals(path) && "PUT".equals(method))
            {
                mService.replaceSettings(read(exchange));
                WebHttpSupport.sendData(exchange, 200, response());
            }
            else if(PATH.equals(path))
            {
                WebHttpSupport.methodNotAllowed(exchange, "GET, PUT");
            }
            else if(TEST_PATH.equals(path))
            {
                test(exchange, method);
            }
            else if(path.startsWith(LINKS_PREFIX))
            {
                unlink(exchange, method, path.substring(LINKS_PREFIX.length()));
            }
            else
            {
                WebHttpSupport.notFound(exchange);
            }
        }
        catch(WebHttpSupport.RequestException exception)
        {
            WebHttpSupport.sendError(exchange, exception.status(), exception.code(), exception.getMessage());
        }
        catch(IllegalArgumentException exception)
        {
            WebHttpSupport.sendError(exchange, 422, "invalid_single_sign_on",
                WebHttpSupport.safeMessage(exception, "The single sign-on settings are invalid"));
        }
        catch(IOException exception)
        {
            if(exchange.getResponseCode() >= 0)
            {
                throw exception;
            }
            mLog.warn("Unable to save single sign-on settings", exception);
            WebHttpSupport.sendError(exchange, 503, "storage_unavailable", "The change could not be saved");
        }
    }

    private void test(HttpExchange exchange, String method) throws IOException
    {
        if(!"POST".equals(method))
        {
            WebHttpSupport.methodNotAllowed(exchange, "POST");
            return;
        }
        String failure = null;
        try
        {
            mService.testProvider();
        }
        catch(IOException exception)
        {
            failure = exception.getMessage();
        }
        if(failure != null)
        {
            WebHttpSupport.sendError(exchange, 502, "provider_unavailable", failure);
            return;
        }
        WebHttpSupport.sendData(exchange, 200, Map.of("reachable", true));
    }

    private void unlink(HttpExchange exchange, String method, String segment) throws IOException
    {
        if(!"DELETE".equals(method))
        {
            WebHttpSupport.methodNotAllowed(exchange, "DELETE");
            return;
        }
        Optional<WebAccessAccount> account =
            mAccessService.account(ApiRequestDecoder.decodeComponent(segment, false));
        if(account.isEmpty() || !mService.unlink(account.get()))
        {
            WebHttpSupport.notFound(exchange);
            return;
        }
        //The administrator making this change keeps their own session.
        if(!account.get().primaryAdmin())
        {
            mAuthenticationService.invalidateAccountSessions(account.get().username());
        }
        WebHttpSupport.sendData(exchange, 200, response());
    }

    private OidcSettings read(HttpExchange exchange) throws IOException, WebHttpSupport.RequestException
    {
        JsonNode request = WebHttpSupport.readJsonObject(exchange, FIELDS);
        OidcSettings current = mService.settings();
        String issuer = text(request, "issuer");
        String secret = request.has("client_secret") ? text(request, "client_secret") : null;
        if(secret == null)
        {
            //A saved secret must never be sent to a provider it was not entered for.
            if(!current.clientSecret().isEmpty() && !issuer.strip().equals(current.issuer()))
            {
                throw new WebHttpSupport.RequestException(422, "client_secret_required",
                    "Enter the client secret again after changing the issuer URL");
            }
            secret = current.clientSecret();
        }
        return new OidcSettings(flag(request, "enabled"), text(request, "display_name"), text(request, "public_url"),
            issuer, text(request, "client_id"), secret, text(request, "scopes"), flag(request, "create_accounts"),
            text(request, "groups_claim"), text(request, "required_group"));
    }

    private Map<String,Object> response()
    {
        OidcSettings settings = mService.settings();
        Map<String,Object> response = new LinkedHashMap<>();
        response.put("enabled", settings.enabled());
        response.put("displayName", settings.displayName());
        response.put("publicUrl", settings.publicUrl());
        response.put("callbackPath", OidcSettings.CALLBACK_PATH);
        response.put("issuer", settings.issuer());
        response.put("clientId", settings.clientId());
        response.put("clientSecretSaved", !settings.clientSecret().isEmpty());
        response.put("scopes", settings.scopes());
        response.put("createAccounts", settings.createAccounts());
        response.put("groupsClaim", settings.groupsClaim());
        response.put("requiredGroup", settings.requiredGroup());
        response.put("linkedUsernames", mService.linkedUsernames());
        return response;
    }

    private static String text(JsonNode request, String field) throws WebHttpSupport.RequestException
    {
        JsonNode value = request.get(field);
        if(value == null || !value.isTextual())
        {
            throw new WebHttpSupport.RequestException(400, "invalid_request", field + " is invalid");
        }
        return value.textValue();
    }

    private static boolean flag(JsonNode request, String field) throws WebHttpSupport.RequestException
    {
        JsonNode value = request.get(field);
        if(value == null || !value.isBoolean())
        {
            throw new WebHttpSupport.RequestException(400, "invalid_request", field + " is invalid");
        }
        return value.booleanValue();
    }
}
