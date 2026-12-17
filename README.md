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

Invitations are off by default. To enable the three organization account
invitation RPCs, configure the provider as follows.

```yaml
directory:
  token_file: /run/secrets/zitadel-directory-pat
  allow_provisioning: true
  invitation_application_name: Spitzli Cloud
  invitation_secret_file: /run/secrets/zitadel-invitation-hmac
  invitation_state_dir: /var/lib/zitadel-provider/invitations
```

- Generate a dedicated random key, for example 32 random bytes encoded as
  hex. Mount it as a private file owned by the service user (0600).
  The loader accepts 32–4096 printable, non-space ASCII bytes plus a trailing
  newline within the file size limit. Keep the key separate from the PAT and
  the Core bearer credential. Core sends no new RPC fields.
- Pre-create the private, writable state directory (0700, same owner) on
  persistent storage. Paths resolve relative to the provider YAML. All
  replicas for one issuer must share the same secret and directory, with
  working directory locks, atomic rename and fsync. Prefer one replica on
  local storage. Calls wait up to about five seconds for the lock.
- Keep the issuer, key and state stable across restarts. Back up the key and
  state securely. Rotation changes the IDs and requires a planned migration.
  Earlier unkeyed invitation IDs are incompatible. Ordinary provisioning is
  unchanged. The provider retains one file per reserved organization ID,
  including deletion receipts, with a keyed input digest, generation UUID
  and phase. Never roll back or discard this state independently of Zitadel.

### Keys and identifiers

Core supplies a stable key starting with `organization-invite-` or
`customer-invite-`. The prefix is part of the key. Other keys fail with
`INVALID_ARGUMENT`, and `EnsureOrganization` rejects invitation prefixes.
Keys allow up to 128 characters from `A-Z a-z 0-9 - _ : .`. Given and family
names allow up to 100 bytes each. Organization names and emails allow up to
200 characters each. Names are trimmed.

The provider uses domain-separated HMAC-SHA256 with length-prefixed fields.
The issuer and key determine the organization ID. The subject also binds the
organization name, email and both person names. Numeric IDs use 96 digest
bits with distinct prefixes (`8` for invitation organizations, `7` for their
first accounts and `9` for ordinary organizations).

### Creation and retries

1. Search for the email across the instance, ignoring case and verification.
   Persist the input binding before asking Zitadel to create an organization.
   Changed inputs return `ALREADY_EXISTS` even during a projection delay,
   after restart or after removal. The send flag may change.
2. Record a successful create and write a marker under
   `spitzli.invitation.<random UUID>`. Its MAC authenticates the key,
   organization ID, input digest and creation generation. A fresh generation
   prevents replay of a previous invitation's marker after provider removal.
   A retry can finish an interrupted marker write only with a recorded
   successful create, matching name and empty organization. A matching name
   or ID alone never authorizes adoption.
3. Create an unverified human account without a separate verification email.
   Read the exact subject and check its owner, names, email and active state.
   Repeat the duplicate search even after acceptance or an ambiguous create.
   A duplicate returns `ALREADY_EXISTS`. For a known pending account, confirm
   the marker and re-read the account before withdrawing it. Delete the
   organization only if no accounts remain. A missing subject alone cannot
   authorize cleanup.
4. With `send_invitation` enabled, re-read verification before issuing a code.
   A retry can replace a pending code. Verified accounts receive no new code
   and are excluded from automatic cleanup. Audit field `succeeded` describes
   the RPC result independently of email verification.

### Removal and limits

- Explicit removal includes all accounts, even verified ones. It requires the
  stored creation record and a valid MAC on every matching entry across all
  metadata pages. Missing or invalid provenance blocks removal. An owner
  with metadata write access can prevent removal by deleting or corrupting
  markers. Protect the provider host, state and instance administrator access.
  An administrator able to replace an organization under the same ID and
  replay its current metadata is outside this trust model.
- A confirmed delete leaves a receipt. Only that receipt plus an absent
  organization permits `removed: false`. Without it, a negative search after
  about 850 ms returns `ABORTED` (uncertain), even for an unknown key.
  The same inputs can be invited again after confirmed removal.
- A lost organization create or delete response can require operator
  reconciliation. Retry with identical inputs. If an organization exists
  without a recorded successful create, the provider refuses to mark it.
  If a delete succeeded without a receipt, a negative search remains
  inconclusive. Check Zitadel audit events before intervening.
- The lock serializes participating provider calls. Zitadel projections may
  lag, and other writers can still create duplicate emails, accept an
  invitation or change membership between the last check and the write.
  These operations have no atomic cross-request guard.

### Invitation link

`invitation_url_template` is optional. It must be an HTTPS URL of at most 200
characters, which is Zitadel's limit, and contain `{{.Code}}`, `{{.UserID}}`
and `{{.OrgID}}`, for example
`https://auth.example.com/ui/v2/login/verify?userId={{.UserID}}&code={{.Code}}&organization={{.OrgID}}&invite=true`.
The provider checks this when it loads the configuration. Without a template,
Zitadel uses its default login link. The instance needs an active SMTP
provider.

### Zitadel permissions

Use a dedicated machine user and a PAT for `directory.token_file`. Do not
reuse the settings credential.

| Feature | Instance role | Permissions used |
| --- | --- | --- |
| Directory read | `IAM_USER_MANAGER` | `org.global.read`, `user.global.read` |
| Provisioning, invitations, removal | `IAM_ORG_MANAGER` | `org.create`, `org.write`, `org.delete`, `org.global.read`, `user.write`, `user.delete`, `user.global.read` |

`IAM_ORG_MANAGER` is the recommended role for the full feature set. In Zitadel
v4.21, `IAM_OWNER` and `SELF_MANAGEMENT_GLOBAL` also hold `org.create`.
`IAM_OWNER` is broader than needed. `SELF_MANAGEMENT_GLOBAL` lacks the other
permissions, in particular the instance-wide account search that the email
check depends on. `IAM_ORG_MANAGER` also grants project, policy and IdP rights
in every organization, so keep its PAT private and short-lived. Organization
roles such as `ORG_OWNER` cannot create organizations.
