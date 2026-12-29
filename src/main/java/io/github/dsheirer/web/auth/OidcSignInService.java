/*
 * *****************************************************************************
 * Copyright (C) 2026 Dennis Sheirer
 * ****************************************************************************
 */
package io.github.dsheirer.web.auth;

import com.nimbusds.jwt.JWTClaimsSet;
import io.github.dsheirer.web.auth.OidcStateStore.Link;
import io.github.dsheirer.web.auth.OidcStateStore.State;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Semaphore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * OpenID Connect authorization-code sign-in with PKCE for existing VCE accounts.
 *
 * <p>An identity is always the provider's issuer and subject. A matching username or email address never grants access
 * to an existing account: that account's owner links it while signed in. Automatically created accounts have ordinary
 * user access.</p>
 */
public final class OidcSignInService
{
    private static final Logger mLog = LoggerFactory.getLogger(OidcSignInService.class);
    private static final Duration TRANSACTION_LIFETIME = Duration.ofMinutes(10);
    private static final int MAXIMUM_TRANSACTIONS = 256;
    private static final int MAXIMUM_TRANSACTIONS_PER_SOURCE = 32;
    private static final int MAXIMUM_CONCURRENT_COMPLETIONS = 4;

    private final WebAccessService mAccessService;
    private final WebAuthenticationService mAuthenticationService;
    private final OidcStateStore mStore;
    private final OidcProviderClient mProvider = new OidcProviderClient();
    private final Clock mClock;
    private final SecureRandom mRandom = new SecureRandom();
    private final Semaphore mCompletions = new Semaphore(MAXIMUM_CONCURRENT_COMPLETIONS);
    /** Insertion ordered, so the oldest unfinished sign-in is replaced first. */
    private final Map<String,Transaction> mTransactions = new LinkedHashMap<>();
    private volatile OidcSettings mSettings;
    private volatile List<Link> mLinks;

    public OidcSignInService(Path applicationRoot, WebAccessService accessService,
                             WebAuthenticationService authenticationService) throws IOException
    {
        this(applicationRoot, accessService, authenticationService, Clock.systemUTC());
    }

    OidcSignInService(Path applicationRoot, WebAccessService accessService,
                      WebAuthenticationService authenticationService, Clock clock) throws IOException
    {
        mAccessService = Objects.requireNonNull(accessService, "Web access service cannot be null");
        mAuthenticationService = Objects.requireNonNull(authenticationService,
            "Web authentication service cannot be null");
        mClock = Objects.requireNonNull(clock, "Clock cannot be null");
        mStore = new OidcStateStore(applicationRoot);
        State state = mStore.read();
        try
        {
            mSettings = state.settings().toSettings();
        }
        catch(IllegalArgumentException exception)
        {
            throw new IOException("Saved single sign-on settings are invalid", exception);
        }
        mLinks = state.links();
    }

    public OidcSettings settings()
    {
        return mSettings;
    }

    public synchronized void replaceSettings(OidcSettings settings) throws IOException
    {
        Objects.requireNonNull(settings, "Single sign-on settings cannot be null");
        mStore.write(new State(1, settings, mLinks));
        mSettings = settings;
        synchronized(mTransactions)
        {
            mTransactions.clear();
        }
    }

    /** Reads the provider's discovery document without starting a sign-in. */
    public void testProvider() throws IOException
    {
        OidcSettings settings = mSettings;
        if(settings.issuer().isEmpty())
        {
            throw new IOException("Save an issuer URL first");
        }
        try
        {
            mProvider.metadata(settings.issuer(), true);
        }
        catch(InterruptedException exception)
        {
            Thread.currentThread().interrupt();
            throw new IOException("The provider check was interrupted", exception);
        }
    }

    public boolean isLinked(WebAccessAccount account)
    {
        String issuer = mSettings.issuer();
        return mLinks.stream().anyMatch(link -> link.issuer().equals(issuer) && link.belongsTo(account));
    }

    /** Usernames linked to the current provider. */
    public List<String> linkedUsernames()
    {
        return mAccessService.accounts().stream().filter(this::isLinked).map(WebAccessAccount::username).toList();
    }

    public synchronized boolean unlink(WebAccessAccount account) throws IOException
    {
        List<Link> remaining = mLinks.stream().filter(link -> !link.belongsTo(account)).toList();
        if(remaining.size() == mLinks.size())
        {
            return false;
        }
        saveLinks(remaining);
        return true;
    }

    /**
     * Creates one browser-bound transaction.
     *
     * @param link true to connect the identity to the account of {@code session} instead of signing in
     * @param session the browser's current session, if any. The provider's cross-site return does not carry its cookie.
     */
    public Start start(boolean link, WebAccessSession session, String sourceKey)
    {
        OidcSettings settings = mSettings;
        if(!settings.enabled() || !mAccessService.isPrimaryAdminConfigured() || link && session == null)
        {
            return new Start(Status.UNAVAILABLE, null, null);
        }
        OidcProviderClient.Metadata metadata;
        if(!mCompletions.tryAcquire())
        {
            return new Start(Status.BUSY, null, null);
        }
        try
        {
            metadata = mProvider.metadata(settings.issuer(), false);
        }
        catch(IOException exception)
        {
            mLog.warn("Single sign-on provider discovery failed: {}", exception.getMessage());
            return new Start(Status.PROVIDER_ERROR, null, null);
        }
        catch(InterruptedException exception)
        {
            Thread.currentThread().interrupt();
            return new Start(Status.BUSY, null, null);
        }
        finally
        {
            mCompletions.release();
        }

        String state = token();
        String browserToken = token();
        Transaction transaction = new Transaction(settings, digest(browserToken), token(), token(), link,
            session != null ? session.sessionId() : null, sourceKey, mClock.millis());
        synchronized(mTransactions)
        {
            purgeExpired();
            evictOldest(mTransactions.values().stream().filter(value -> value.sourceKey().equals(sourceKey)).toList(),
                MAXIMUM_TRANSACTIONS_PER_SOURCE);
            evictOldest(List.copyOf(mTransactions.values()), MAXIMUM_TRANSACTIONS);
            mTransactions.put(state, transaction);
        }

        Map<String,String> parameters = new LinkedHashMap<>();
        parameters.put("response_type", "code");
        parameters.put("client_id", settings.clientId());
        parameters.put("redirect_uri", settings.redirectUri());
        parameters.put("scope", settings.scopes());
        parameters.put("state", state);
        parameters.put("nonce", transaction.nonce());
        parameters.put("code_challenge", challenge(transaction.verifier()));
        parameters.put("code_challenge_method", "S256");
        String endpoint = metadata.authorization().toString();
        String location = endpoint + (metadata.authorization().getRawQuery() == null ? "?" : "&") +
            OidcProviderClient.encode(parameters);
        return new Start(Status.SUCCESS, location, browserToken);
    }

    /** Consumes a transaction exactly once and completes it for the browser that started it. */
    public Result finish(Map<String,String> parameters, String browserToken)
    {
        String state = parameters.get("state");
        Transaction transaction;
        synchronized(mTransactions)
        {
            purgeExpired();
            transaction = state != null ? mTransactions.get(state) : null;
            if(transaction == null || browserToken == null ||
                !MessageDigest.isEqual(transaction.browserDigest(), digest(browserToken)))
            {
                return Result.failure(Status.EXPIRED, false);
            }
            mTransactions.remove(state);
        }

        boolean link = transaction.link();
        OidcSettings settings = transaction.settings();
        if(!settings.enabled() || !settings.equals(mSettings))
        {
            return Result.failure(Status.EXPIRED, link);
        }
        if(!mCompletions.tryAcquire())
        {
            return Result.failure(Status.BUSY, link);
        }
        try
        {
            OidcProviderClient.Metadata metadata = mProvider.metadata(settings.issuer(), false);
            String responseIssuer = parameters.get("iss");
            if(responseIssuer != null ? !responseIssuer.equals(metadata.issuer()) : metadata.returnsIssuer())
            {
                throw new IOException("The sign-in response came from a different issuer");
            }
            if(parameters.containsKey("error"))
            {
                return Result.failure("access_denied".equals(parameters.get("error")) ? Status.CANCELLED :
                    Status.PROVIDER_ERROR, link);
            }
            String code = parameters.get("code");
            if(code == null || code.isBlank())
            {
                throw new IOException("The sign-in response has no authorization code");
            }
            OidcProviderClient.Tokens tokens = mProvider.exchange(settings, metadata, code, transaction.verifier());
            JWTClaimsSet identity = mProvider.validate(settings, metadata, tokens.idToken(), transaction.nonce());
            Map<String,Object> claims = claims(settings, metadata, tokens, identity, link);

            if(!settings.requiredGroup().isEmpty() &&
                !hasGroup(claims.get(settings.groupsClaim()), settings.requiredGroup()))
            {
                return Result.failure(Status.NOT_ALLOWED, link);
            }
            return link ? completeLink(transaction, identity.getSubject()) :
                completeSignIn(transaction, identity.getSubject(), claims);
        }
        catch(IOException | SQLException exception)
        {
            mLog.warn("Single sign-on could not be completed: {}", exception.getMessage());
            return Result.failure(Status.PROVIDER_ERROR, link);
        }
        catch(InterruptedException exception)
        {
            Thread.currentThread().interrupt();
            return Result.failure(Status.BUSY, link);
        }
        finally
        {
            mCompletions.release();
        }
    }

    /** Some providers place group and profile claims only in the user-information response. */
    private Map<String,Object> claims(OidcSettings settings, OidcProviderClient.Metadata metadata,
                                      OidcProviderClient.Tokens tokens, JWTClaimsSet identity, boolean link)
        throws IOException, InterruptedException
    {
        Map<String,Object> claims = new HashMap<>(identity.getClaims());
        boolean needsGroups = !settings.requiredGroup().isEmpty() && !claims.containsKey(settings.groupsClaim());
        boolean needsName = !link && settings.createAccounts() && !claims.containsKey("preferred_username") &&
            findLink(settings.issuer(), identity.getSubject()).isEmpty();
        if((needsGroups || needsName) && metadata.userInfo() != null && tokens.accessToken() != null)
        {
            mProvider.userInfo(metadata, tokens.accessToken(), identity.getSubject()).forEach(claims::putIfAbsent);
        }
        return claims;
    }

    private synchronized Result completeLink(Transaction transaction, String subject) throws IOException
    {
        Optional<WebAccessSession> session = mAuthenticationService.resolveSession(transaction.sessionId());
        if(session.isEmpty())
        {
            return Result.failure(Status.EXPIRED, true);
        }
        WebAccessAccount account = session.get().account();
        String issuer = transaction.settings().issuer();
        Optional<WebAccessAccount> owner = findLink(issuer, subject).flatMap(this::account);
        if(owner.isPresent() && !owner.get().equals(account))
        {
            return Result.failure(Status.IDENTITY_IN_USE, true);
        }
        saveLink(issuer, subject, account);
        return new Result(Status.SUCCESS, true, null, transaction.sessionId());
    }

    private synchronized Result completeSignIn(Transaction transaction, String subject, Map<String,Object> claims)
        throws IOException, SQLException
    {
        OidcSettings settings = transaction.settings();
        if(!settings.equals(mSettings))
        {
            return Result.failure(Status.EXPIRED, false);
        }
        WebAccessAccount account = findLink(settings.issuer(), subject).flatMap(this::account).orElse(null);
        if(account == null)
        {
            if(!settings.createAccounts())
            {
                return Result.failure(Status.NOT_LINKED, false);
            }
            String username = username(claims);
            if(username == null || mAccessService.account(username).isPresent() ||
                WebAccessService.PRIMARY_ADMIN_USERNAME.equals(username))
            {
                return Result.failure(Status.USERNAME_UNAVAILABLE, false);
            }
            account = createAccount(settings.issuer(), subject, username);
            if(account == null)
            {
                return Result.failure(Status.ACCOUNT_LIMIT, false);
            }
        }
        WebAccessSession session = mAuthenticationService.openVerifiedSession(account, transaction.sessionId())
            .orElse(null);
        return session == null ? Result.failure(Status.BUSY, false) :
            new Result(Status.SUCCESS, false, session, transaction.sessionId());
    }

    /** The random password is discarded. An administrator can set a real one if password sign-in is wanted. */
    private WebAccessAccount createAccount(String issuer, String subject, String username)
        throws IOException, SQLException
    {
        char[] password = token().toCharArray();
        WebAccessAccount account;
        try
        {
            account = mAccessService.createUser(username, password);
        }
        catch(IllegalStateException exception)
        {
            return null;
        }
        finally
        {
            Arrays.fill(password, '\u0000');
        }
        try
        {
            saveLink(issuer, subject, account);
        }
        catch(IOException | RuntimeException exception)
        {
            mAccessService.deleteUser(username);
            throw exception;
        }
        return account;
    }

    private Optional<Link> findLink(String issuer, String subject)
    {
        return mLinks.stream().filter(link -> link.issuer().equals(issuer) && link.subject().equals(subject))
            .findFirst();
    }

    private Optional<WebAccessAccount> account(Link link)
    {
        return mAccessService.accounts().stream().filter(link::belongsTo).findFirst();
    }

    /** Keeps one identity per account and provider, and drops links to deleted accounts. */
    private void saveLink(String issuer, String subject, WebAccessAccount account) throws IOException
    {
        List<Link> links = new ArrayList<>(mLinks.stream().filter(link -> account(link).isPresent())
            .filter(link -> !(link.issuer().equals(issuer) &&
                (link.subject().equals(subject) || link.belongsTo(account)))).toList());
        //One link per account keeps the file bounded when the provider changes.
        links.removeIf(link -> link.belongsTo(account));
        links.add(new Link(issuer, subject, account.id(), account.createdAtEpochMillis()));
        saveLinks(links);
    }

    private void saveLinks(List<Link> links) throws IOException
    {
        State state = new State(1, mSettings, links);
        mStore.write(state);
        mLinks = state.links();
    }

    private void purgeExpired()
    {
        long now = mClock.millis();
        mTransactions.values().removeIf(value -> now < value.createdAt() ||
            now - value.createdAt() >= TRANSACTION_LIFETIME.toMillis());
    }

    private void evictOldest(List<Transaction> candidates, int maximum)
    {
        if(candidates.size() >= maximum)
        {
            mTransactions.values().remove(candidates.getFirst());
        }
    }

    private static boolean hasGroup(Object claim, String required)
    {
        return claim instanceof Collection<?> values ? values.contains(required) : required.equals(claim);
    }

    /** Derives an ordinary account name; the result never selects an existing account. */
    static String username(Map<String,Object> claims)
    {
        for(String name: List.of("preferred_username", "email"))
        {
            if(claims.get(name) instanceof String value && !value.isBlank())
            {
                String candidate = value.strip().toLowerCase(Locale.ROOT);
                int at = candidate.indexOf('@');
                candidate = (at >= 0 ? candidate.substring(0, at) : candidate)
                    .replaceAll("[^a-z0-9._-]+", "-").replaceAll("^[^a-z0-9]+", "");
                if(!candidate.isEmpty())
                {
                    return candidate.substring(0,
                        Math.min(candidate.length(), WebPasswordVerifier.MAXIMUM_USERNAME_CHARACTERS));
                }
            }
        }
        return null;
    }

    private String token()
    {
        byte[] bytes = new byte[32];
        mRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String challenge(String verifier)
    {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest(verifier));
    }

    private static byte[] digest(String value)
    {
        try
        {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII));
        }
        catch(NoSuchAlgorithmException exception)
        {
            throw new IllegalStateException("Required digest is unavailable", exception);
        }
    }

    public enum Status
    {
        SUCCESS,
        UNAVAILABLE,
        BUSY,
        EXPIRED,
        CANCELLED,
        PROVIDER_ERROR,
        NOT_ALLOWED,
        NOT_LINKED,
        USERNAME_UNAVAILABLE,
        ACCOUNT_LIMIT,
        IDENTITY_IN_USE
    }

    public record Start(Status status, String authorizationUrl, String browserToken)
    {
        @Override
        public String toString()
        {
            return "OidcStart[status=" + status + "]";
        }
    }

    /** {@code session} is present only for a successful sign-in, not for a completed link. */
    public record Result(Status status, boolean link, WebAccessSession session, String previousSessionId)
    {
        private static Result failure(Status status, boolean link)
        {
            return new Result(status, link, null, null);
        }

        @Override
        public String toString()
        {
            return "OidcResult[status=" + status + ", link=" + link + "]";
        }
    }

    private record Transaction(OidcSettings settings, byte[] browserDigest, String nonce, String verifier, boolean link,
                               String sessionId, String sourceKey, long createdAt)
    {
        @Override
        public String toString()
        {
            return "OidcTransaction[redacted]";
        }
    }
}
