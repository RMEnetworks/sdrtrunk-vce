# Single sign-on

VCE can let people sign in with an OpenID Connect provider such as Authentik, Authelia, Keycloak, Zitadel, Pocket ID, or
Microsoft Entra ID. It is off until you set it up. VCE passwords keep working, so a provider outage cannot lock you out.

## Before you start

- Open VCE at the address people will use. It must start with `https://`, except on the receiver computer itself.
- If a reverse proxy sits in front of VCE, it must connect to VCE over HTTPS and pass the original `Host` header.
  Password sign-in has the same requirement.
- The receiver must be able to reach the provider and trust its certificate.

## Set up the provider

1. In VCE, sign in as the administrator and open **Settings > Administration > Web accounts > Single sign-on**.
2. In your provider, create a web application that uses the authorization code flow. Register the **Redirect URI** shown
   in VCE exactly. It ends in `/api/v1/auth/oidc/callback`.
3. Copy the provider's **Issuer URL**, **Client ID**, and **Client secret** into VCE. The issuer must match exactly,
   including a final slash if there is one. Leave the secret blank for a public client.
4. Turn on **Allow single sign-on**, save, and choose **Test provider**.

ID tokens must be signed with an RS, PS, or ES algorithm. Encrypted tokens and shared-secret (HS) signatures are not
supported.

## Choose who can sign in

**Existing accounts, including the administrator:** sign in with the VCE password, open **My Settings > Sign-in**, and
choose **Link**. VCE never connects an identity to an existing account because the username or email matches. Otherwise,
anyone who could choose that name at the provider could take over the account.

**New accounts:** turn on **Create accounts automatically** to give people user access the first time they sign in. The
username comes from `preferred_username`, or from the part of `email` before the `@`. If that name is taken, sign-in
stops and no account is created. Automatic accounts never receive administrator access.

**Required group:** enter a group to limit every single sign-on, including linked accounts. VCE looks in the ID token,
then in the provider's user-information response. Change **Groups claim** if your provider uses another name. Without a
required group, automatic creation covers everyone the provider lets sign in, so restrict access there instead.

## Remove access

VCE checks the provider only when someone signs in. Disabling a person there does not end a VCE session that is already
open. To remove someone immediately, delete their VCE account. If automatic creation is on, also remove them at the
provider or from the required group, because otherwise they could sign in again and get a new account.

The administrator can unlink an account under **Single sign-on**, which signs that person out. Changing an account's VCE
password does not unlink it. Signing out of VCE does not sign you out of the provider.

## Troubleshooting

| Message | What to check |
| --- | --- |
| Open VCE at … to use single sign-on | The page address differs from **VCE address**. Use the configured address, or correct it. |
| The provider reports a different issuer URL | Copy the `issuer` value from the provider's `/.well-known/openid-configuration` page. |
| The sign-in provider's response could not be accepted | See **Administration > Application log**. Common causes are a wrong client secret, a redirect URI mismatch, or an incorrect receiver clock. |
| No VCE account is linked to that identity | Link the account in **My Settings > Sign-in**, or turn on automatic creation. |

Settings, the client secret, and account links are stored in `security/oidc/oidc.json` inside the data folder. Only the
operating-system account that runs VCE can read the file. Include it in backups and protect those copies.
