# Zitadel identity provider for Spitzli Cloud

![Plugin icon](assets/icon.svg)

This source release supplies the private Greenfield identity provider. Core selects a named installation for login, administration or organization management.

This repository contains the standalone provider source for Spitzli Cloud Greenfield. The workspace pins the shared Provider SDK to a Git revision.

```sh
cargo build --locked --workspace
```

See the [Spitzli Cloud documentation](https://docs.spitzli.cloud/) for the Core runtime and plugin configuration.

The provider runs with `zitadel-identity-provider --config PATH`. See [the configuration example](provider/config.example.yml).

Start the separately configured provider and bind its endpoint, bearer credential and issuer in Core. Core verifies the selected identity contract, provider name and issuer. Use the [provider configuration example](provider/config.example.yml) for TLS, optional administrative access and directory permissions.

## Customer invitations

Off by default. Set `directory.allow_provisioning: true` and
`directory.invitation_application_name` to enable
`CheckOrganizationAccountInvitations`, `InviteOrganizationAccount` and
`RemoveOrganizationAccount`. Core supplies a stable provisioning key per
invitation. The provider derives the organization ID and the first account's
user ID from that key:

1. It creates the organization, or reuses the one with the same ID and name.
2. It creates the first human user (given name, family name, unverified email).
   No separate verification email is sent.
3. When `send_invitation` is set, it sends a Zitadel invite code. A retry
   replaces the code. Once the account has accepted (verified email), a retry
   returns the same result without a new code.

A retry with the same key but a different organization name, email or name
returns `ALREADY_EXISTS`. An email that already belongs to another account
also returns `ALREADY_EXISTS`. Removal deletes only the organization derived
from an `organization-invite-*` key, together with its accounts.

`invitation_url_template` is optional. It must be an HTTPS URL containing
`{{.Code}}`, for example
`https://auth.example.com/ui/v2/login/verify?userId={{.UserID}}&code={{.Code}}&organization={{.OrgID}}&invite=true`.
Without it, Zitadel uses its default login link. The instance needs an active
SMTP provider.

### Zitadel permissions

Use a dedicated machine user and a PAT for `directory.token_file`. Do not
reuse the settings credential.

| Feature | Instance role | Permissions used |
| --- | --- | --- |
| Directory read | `IAM_USER_MANAGER` | `org.global.read`, `user.global.read` |
| Provisioning, invitations, removal | `IAM_ORG_MANAGER` | `org.create`, `org.delete`, `org.global.read`, `user.write`, `user.global.read` |

`IAM_ORG_MANAGER` is the narrowest built-in Zitadel v4.21 role with
`org.create`. It also grants project, policy and IdP rights in every
organization, so keep its PAT private and short-lived. Organization roles
such as `ORG_OWNER` cannot create organizations. `IAM_OWNER` is not needed.
