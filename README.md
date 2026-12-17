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
`RemoveOrganizationAccount`.

### Keys and identifiers

Core supplies a stable provisioning key per invitation. Invitation keys start
with `organization-invite-` or `customer-invite-`. Both prefixes are accepted,
and the whole key identifies the invitation, so the same suffix under the
other prefix is a different invitation. Any other key returns
`INVALID_ARGUMENT` for invitations and removals, and `EnsureOrganization`
rejects keys with an invitation prefix.

The provider derives the organization ID and the first account's user ID from
the issuer and the key. Invitations use their own derivation, so their IDs
never coincide with those of `EnsureOrganization`: provisioned organizations
start with `9`, invitation organizations with `8` and their first accounts
with `7`.

Validation follows the SDK contract: keys of up to 128 characters from
`A-Z a-z 0-9 - _ : .`, given and family names of up to 100 bytes, and the
SDK's email rule. Zitadel adds two limits: organization names and emails hold
at most 200 characters. Names are stored without surrounding whitespace.

### What an invitation does

1. It searches all accounts of the instance for the email, ignoring case and
   whether the email is verified. Zitadel does not keep emails unique across
   organizations, so the provider does. Any account other than the one derived
   from this key returns `ALREADY_EXISTS`. An existing account is never reused
   or taken over.
2. It creates the organization and, before any account exists, writes a marker
   into the organization metadata (an entry under `spitzli.invitation.`). The
   marker holds a fingerprint of the key and a fingerprint of the inputs
   (organization name, email, given and family name).
3. It creates the first human user (given name, family name, unverified email).
   No separate verification email is sent. It then searches for the email
   again and withdraws the invitation if a second account has appeared.
4. When `send_invitation` is set, it sends a Zitadel invite code. A retry
   replaces the code. Once the account has accepted (verified email), a retry
   returns the same result without a new code.

A retry with the same key but a different organization name, email or name
returns `ALREADY_EXISTS`. This also holds while only the organization exists,
because the marker binds the inputs. Ambiguous writes return `ABORTED`. A
retry with the same key and inputs then completes the invitation, including an
organization whose marker was never written, as long as it carries the
requested name and no account other than this key's.

When an unaccepted invitation meets a duplicate email, the provider withdraws
it before it answers `ALREADY_EXISTS`: it deletes the invitation's account,
then the organization unless another account lives in it. This also applies
to a pending invitation whose email shows up on another account later. An
accepted account is never touched. If Zitadel refuses the account for another
reason, the organization stays bound to the key. The same inputs resume it and
a removal deletes it.

### Removal

`RemoveOrganizationAccount` deletes an organization, together with its
accounts, only when its ID is the one derived for this invitation key and it
carries that key's marker. Organizations from `EnsureOrganization`, the home
organization and anything created elsewhere have neither. An organization
under the derived ID without the marker returns `ALREADY_EXISTS` and is left
alone. A key that was removed can be invited again.

### Limits

- The email check cannot be atomic. Zitadel has no instance-wide email
  constraint, and its search trails writes by a moment. One provider process
  serializes its invitations, which closes the race between its own calls. Two
  provider processes, or another client of the same Zitadel instance, can
  still create two accounts with one email at the same moment. Each later call
  for the unaccepted invitation repeats the check. Run one provider process
  per Zitadel instance.
- Zitadel cannot create an organization together with its metadata. Between
  the two writes the organization has no marker. A call with different inputs
  that arrives in that window can bind the key to its own inputs. It still
  cannot change an account that already exists.
- Zitadel serves organizations and metadata from projections that trail
  writes. The provider waits up to about a second before it treats an
  organization or its marker as absent. Beyond that, a removal reports
  `removed: false` or `ALREADY_EXISTS`, and a retry settles it.
- The marker lives in organization metadata, which an organization owner can
  edit. Without it the provider no longer removes the organization.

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
