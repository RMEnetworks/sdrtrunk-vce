/*
 * *****************************************************************************
 * Copyright (C) 2026 Dennis Sheirer
 * ****************************************************************************
 */
package io.github.dsheirer.web.http;

import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.dsheirer.web.auth.OidcSettings;
import io.github.dsheirer.web.auth.OidcSignInService;
import io.github.dsheirer.web.auth.WebAccessSession;
import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Browser endpoints for starting, completing, and unlinking OpenID Connect sign-in. */
public final class OidcHttpController
{
    public static final String START_PATH = "/api/v1/auth/oidc/start";
    public static final String CALLBACK_PATH = OidcSettings.CALLBACK_PATH;
    public static final String LINK_PATH = "/api/v1/auth/oidc/link";
    private static final String COOKIE_NAME = "sdrtrunk_oidc_sign_in";
    private static final int MAXIMUM_QUERY_CHARACTERS = 16 * 1024;
    private static final Logger mLog = LoggerFactory.getLogger(OidcHttpController.class);

    private final OidcSignInService mService;
    private final WebSessionHttpController mSessions;
    private final WebRequestSecurity mSecurity;

    public OidcHttpController(OidcSignInService service, WebSessionHttpController sessions, WebRequestSecurity security)
    {
        mService = Objects.requireNonNull(service, "Single sign-on service cannot be null");
        mSessions = Objects.requireNonNull(sessions, "Web session controller cannot be null");
        mSecurity = Objects.requireNonNull(security, "Web request security cannot be null");
    }

    public void register(HttpServer server)
    {
        server.createContext(START_PATH, this::handleStart);
        server.createContext(CALLBACK_PATH, this::handleCallback);
        server.createContext(LINK_PATH, this::handleUnlink);
    }

    private void handleStart(HttpExchange exchange) throws IOException
    {
        if(!accept(exchange, START_PATH, "POST") || !WebHttpSupport.requireNoQuery(exchange))
        {
            return;
        }
        if(!WebRequestSecurity.hasSameOrigin(exchange))
        {
            WebHttpSupport.sendError(exchange, 403, "request_rejected", "The sign-in request origin was rejected");
            return;
        }
        OidcSettings settings = mService.settings();
        //The one-use cookie must be set on the same address that the provider returns to.
        if(settings.enabled() && !isOrigin(exchange.getRequestHeaders().getFirst("Origin"), settings.publicUrl()))
        {
            WebHttpSupport.sendError(exchange, 409, "wrong_address",
                "Open VCE at " + settings.publicUrl() + " to use single sign-on");
            return;
        }

        boolean link;
        try
        {
            JsonNode purpose = WebHttpSupport.readJsonObject(exchange, Set.of("purpose")).get("purpose");
            String value = purpose != null ? purpose.asText() : "";
            if(!value.equals("sign_in") && !value.equals("link"))
            {
                throw new WebHttpSupport.RequestException(400, "invalid_request", "purpose is invalid");
            }
            link = value.equals("link");
        }
        catch(WebHttpSupport.RequestException exception)
        {
            WebHttpSupport.sendError(exchange, exception.status(), exception.code(), exception.getMessage());
            return;
        }
        if(link && !mSecurity.authorizeMutation(exchange))
        {
            WebHttpSupport.sendError(exchange, 403, "request_rejected", "Sign in before linking an account");
            return;
        }

        Optional<WebAccessSession> session = mSecurity.requestSession(exchange);
        OidcSignInService.Start start = mService.start(link, session.orElse(null),
            WebRequestSecurity.sourceKey(exchange));
        switch(start.status())
        {
            case SUCCESS -> {
                setCookie(exchange, start.browserToken(), 600);
                WebHttpSupport.sendData(exchange, 200, Map.of("authorizationUrl", start.authorizationUrl()));
            }
            case UNAVAILABLE -> WebHttpSupport.sendError(exchange, 404, "single_sign_on_unavailable",
                "Single sign-on is not turned on");
            case PROVIDER_ERROR -> WebHttpSupport.sendError(exchange, 502, "provider_unavailable",
                "The sign-in provider could not be reached");
            default -> WebHttpSupport.sendError(exchange, 503, "login_unavailable",
                "Sign-in is busy. Wait a moment, then try again");
        }
    }

    private void handleCallback(HttpExchange exchange) throws IOException
    {
        if(!accept(exchange, CALLBACK_PATH, "GET"))
        {
            return;
        }
        String browserToken = cookie(exchange);
        setCookie(exchange, "", 0);
        Map<String,String> parameters = parameters(exchange.getRequestURI().getRawQuery());
        OidcSignInService.Result result = parameters == null ? null : mService.finish(parameters, browserToken);

        if(result != null && result.status() == OidcSignInService.Status.SUCCESS && !result.link())
        {
            mSessions.deliverRedirect(exchange, result.session(), result.previousSessionId(), "/");
            return;
        }
        //Destinations and outcome codes are fixed here; nothing from the provider response is reflected.
        String outcome = (result == null ? OidcSignInService.Status.EXPIRED : result.status()).name()
            .toLowerCase(Locale.ROOT);
        WebSessionHttpController.redirect(exchange, result != null && result.link() ?
            "/?view=settings&section=sign-in&sso=" + outcome : "/?sso=" + outcome);
    }

    private void handleUnlink(HttpExchange exchange) throws IOException
    {
        if(!accept(exchange, LINK_PATH, "DELETE") || !WebHttpSupport.requireNoQuery(exchange))
        {
            return;
        }
        Optional<WebAccessSession> session = mSecurity.requestSession(exchange);
        if(session.isEmpty() || !mSecurity.authorizeMutation(exchange))
        {
            WebHttpSupport.sendError(exchange, 403, "request_rejected", "The change request was rejected");
            return;
        }
        try
        {
            mService.unlink(session.get().account());
        }
        catch(IOException exception)
        {
            mLog.warn("Unable to remove a single sign-on link", exception);
            WebHttpSupport.sendError(exchange, 503, "storage_unavailable", "The change could not be saved");
            return;
        }
        WebHttpSupport.sendData(exchange, 200, Map.of("linked", false));
    }

    private static boolean accept(HttpExchange exchange, String path, String method) throws IOException
    {
        WebRequestSecurity.prepareSecurityHeaders(exchange);
        if(!WebHttpSupport.hasExactPath(exchange, path))
        {
            WebHttpSupport.notFound(exchange);
            return false;
        }
        if(!method.equals(exchange.getRequestMethod()))
        {
            WebHttpSupport.methodNotAllowed(exchange, method);
            return false;
        }
        if(!WebRequestSecurity.isSecureTransport(exchange) && !WebRequestSecurity.isLoopbackPeer(exchange))
        {
            WebHttpSupport.sendError(exchange, 403, "secure_transport_required",
                "Login requires HTTPS for non-local connections");
            return false;
        }
        return true;
    }

    private static boolean isOrigin(String origin, String expected)
    {
        try
        {
            return new OidcSettings(false, "", origin, "", "", "", "", false, "", "").publicUrl().equals(expected);
        }
        catch(IllegalArgumentException exception)
        {
            return false;
        }
    }

    /** Null for oversized, malformed, or duplicated parameters. */
    private static Map<String,String> parameters(String rawQuery)
    {
        if(rawQuery == null || rawQuery.length() > MAXIMUM_QUERY_CHARACTERS)
        {
            return null;
        }
        Map<String,String> parameters = new HashMap<>();
        try
        {
            for(String pair: rawQuery.split("&"))
            {
                int separator = pair.indexOf('=');
                String name = ApiRequestDecoder.decodeComponent(separator < 0 ? pair : pair.substring(0, separator), true);
                String value = separator < 0 ? "" :
                    ApiRequestDecoder.decodeComponent(pair.substring(separator + 1), true);
                if(parameters.put(name, value) != null)
                {
                    return null;
                }
            }
        }
        catch(IllegalArgumentException exception)
        {
            return null;
        }
        return parameters;
    }

    /** Lax is required here: a Strict cookie is withheld when the provider sends the browser back. */
    private static void setCookie(HttpExchange exchange, String value, int maximumAgeSeconds)
    {
        exchange.getResponseHeaders().add("Set-Cookie", COOKIE_NAME + "=" + value + "; Path=" + CALLBACK_PATH +
            "; Max-Age=" + maximumAgeSeconds + "; HttpOnly; SameSite=Lax" +
            (WebRequestSecurity.isSecureTransport(exchange) ? "; Secure" : ""));
    }

    private static String cookie(HttpExchange exchange)
    {
        List<String> headers = exchange.getRequestHeaders().get("Cookie");
        String found = null;
        for(String header: headers == null ? List.<String>of() : headers)
        {
            for(String pair: header.split(";"))
            {
                int separator = pair.indexOf('=');
                if(separator > 0 && COOKIE_NAME.equals(pair.substring(0, separator).strip()))
                {
                    if(found != null)
                    {
                        return null;
                    }
                    found = pair.substring(separator + 1).strip();
                }
            }
        }
        return found;
    }
}
