/*
 * *****************************************************************************
 * Copyright (C) 2026 Dennis Sheirer
 * ****************************************************************************
 */
package io.github.dsheirer.web.auth;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/** Owner-only file for the provider settings and identity links, kept out of the configuration database. */
final class OidcStateStore
{
    private static final int MAXIMUM_BYTES = 1024 * 1024;
    private static final int MAXIMUM_LINKS = WebAccessService.MAXIMUM_USERS + 1;
    private static final ObjectMapper JSON = new ObjectMapper(JsonFactory.builder()
        .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final Path mFile;

    OidcStateStore(Path applicationRoot)
    {
        mFile = applicationRoot.resolve("security").resolve("oidc").resolve("oidc.json");
    }

    State read() throws IOException
    {
        if(!Files.exists(mFile, LinkOption.NOFOLLOW_LINKS))
        {
            return new State(1, OidcSettings.disabled(), List.of());
        }
        if(!Files.isRegularFile(mFile, LinkOption.NOFOLLOW_LINKS) || Files.size(mFile) > MAXIMUM_BYTES)
        {
            throw new IOException("Single sign-on state is not a bounded regular file");
        }
        privateAccess(mFile.getParent(), true);
        privateAccess(mFile, false);
        State state = JSON.readValue(Files.readAllBytes(mFile), State.class);
        if(state == null || state.version() != 1)
        {
            throw new IOException("Single sign-on state is invalid");
        }
        return state;
    }

    void write(State state) throws IOException
    {
        Path directory = mFile.getParent();
        if(Files.exists(directory, LinkOption.NOFOLLOW_LINKS) &&
            !Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS))
        {
            throw new IOException("Single sign-on state directory is invalid");
        }
        Files.createDirectories(directory);
        privateAccess(directory, true);
        Path temporary = Files.createTempFile(directory, ".oidc-", ".tmp");
        try
        {
            privateAccess(temporary, false);
            ByteBuffer buffer = ByteBuffer.wrap(JSON.writeValueAsBytes(state));
            try(FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE))
            {
                while(buffer.hasRemaining())
                {
                    channel.write(buffer);
                }
                channel.force(true);
            }
            Files.move(temporary, mFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        }
        finally
        {
            Files.deleteIfExists(temporary);
        }
    }

    private static void privateAccess(Path path, boolean directory) throws IOException
    {
        if(Files.isSymbolicLink(path))
        {
            throw new IOException("Single sign-on state cannot use symbolic links");
        }
        PosixFileAttributeView posix = Files.getFileAttributeView(path, PosixFileAttributeView.class,
            LinkOption.NOFOLLOW_LINKS);
        if(posix != null)
        {
            posix.setPermissions(PosixFilePermissions.fromString(directory ? "rwx------" : "rw-------"));
        }
        AclFileAttributeView acl = Files.getFileAttributeView(path, AclFileAttributeView.class,
            LinkOption.NOFOLLOW_LINKS);
        if(acl != null)
        {
            AclEntry.Builder entry = AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(acl.getOwner())
                .setPermissions(EnumSet.allOf(AclEntryPermission.class));
            if(directory)
            {
                entry.setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT);
            }
            acl.setAcl(List.of(entry.build()));
        }
    }

    record State(int version, StoredSettings settings, List<Link> links)
    {
        State
        {
            Objects.requireNonNull(settings, "Single sign-on settings cannot be null");
            links = List.copyOf(links);
            Set<String> identities = new HashSet<>();
            if(links.size() > MAXIMUM_LINKS ||
                links.stream().anyMatch(link -> !identities.add(link.issuer() + '\n' + link.subject())))
            {
                throw new IllegalArgumentException("Single sign-on identity links are invalid");
            }
        }

        State(int version, OidcSettings settings, List<Link> links)
        {
            this(version, StoredSettings.from(settings), links);
        }

        @Override
        public String toString()
        {
            return "OidcState[redacted]";
        }
    }

    /** Plain persisted form, so derived settings accessors never become file fields. */
    record StoredSettings(boolean enabled, String display_name, String public_url, String issuer, String client_id,
                          String client_secret, String scopes, boolean create_accounts, String groups_claim,
                          String required_group)
    {
        static StoredSettings from(OidcSettings value)
        {
            return new StoredSettings(value.enabled(), value.displayName(), value.publicUrl(), value.issuer(),
                value.clientId(), value.clientSecret(), value.scopes(), value.createAccounts(), value.groupsClaim(),
                value.requiredGroup());
        }

        OidcSettings toSettings()
        {
            return new OidcSettings(enabled, display_name, public_url, issuer, client_id, client_secret, scopes,
                create_accounts, groups_claim, required_group);
        }

        @Override
        public String toString()
        {
            return "StoredOidcSettings[redacted]";
        }
    }

    /** Account creation time guards the row identity in addition to its never-reused identifier. */
    record Link(String issuer, String subject, long account_id, long account_created_at_ms)
    {
        Link
        {
            if(issuer == null || issuer.isBlank() || subject == null || subject.isBlank() || subject.length() > 255 ||
                account_id <= 0 || account_created_at_ms <= 0)
            {
                throw new IllegalArgumentException("Single sign-on identity link is invalid");
            }
        }

        boolean belongsTo(WebAccessAccount account)
        {
            return account.id() == account_id && account.createdAtEpochMillis() == account_created_at_ms;
        }
    }
}
