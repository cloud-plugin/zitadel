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
```

- Generate a dedicated random key, for example 32 random bytes encoded as
  hex. Mount it as a private file owned by the service user (0600).
  The loader accepts 32–4096 printable, non-space ASCII bytes plus a trailing
  newline within the file size limit. Keep the key separate from the PAT and
  the Core bearer credential. Core sends no new RPC fields.
- Treat the HMAC secret as a **non-rotating derivation key**. Back it up
  securely and restore it with the same issuer on every replica. Losing or
  rotating it changes both IDs and strands existing invitations, including
  removal by key. There is no previous-key fallback.
- The provider needs no writable state volume. Remove the old state directory
  setting from YAML before upgrading. Paths resolve relative to the YAML file.
  Core persists each operation key and its original inputs. Send the same
  inputs on retries, even after an uncertain response. Only the send flag
  may change.

### Keys and identifiers

Core supplies a stable key starting with `organization-invite-` or
`customer-invite-`. The prefix is part of the key. Other keys fail with
`INVALID_ARGUMENT`, and `EnsureOrganization` rejects invitation prefixes.
Keys allow up to 128 characters from `A-Z a-z 0-9 - _ : .`. Given and family
names allow up to 100 bytes each. Organization names and emails allow up to
200 characters each. Names are trimmed.

The provider derives both IDs from the issuer and full operation key using
domain-separated HMAC-SHA256 with length-prefixed fields. Numeric IDs use 96
digest bits and distinct prefixes (`8` for invitation organizations, `7` for
their first accounts, `9` for ordinary organizations). The provider trusts
the exact derived IDs because another party cannot predict them before use.
Protect the key, Core's operation records and permissions to create objects
with caller-supplied IDs. IDs become visible after use. An administrator
able to recreate objects at known IDs is outside this trust model.

Compared with the stateful preview, organization IDs are unchanged but
subjects no longer include the input digest. Reconcile existing preview
accounts before switching. A previous subject is treated as a foreign member.
Ordinary provisioning is unchanged.

### Creation and retries

1. Search for the email across the instance without regard to case or
   verification. A duplicate causes `ALREADY_EXISTS` without automatic cleanup.
   The provider repeats the search around account creation and on retries.
   Only the derived subject can receive an invitation.
2. Create the organization at its derived ID if absent. After a timeout,
   retry the same operation. The provider can resume an existing active
   organization with a matching name, no other members and a matching or
   absent account. It checks owner, profile, email and account state.
3. A marker under `spitzli.invitation.<random UUID>` carries a keyed digest
   of the trimmed names and lowercase email, authenticated with the operation
   key and organization ID. A valid marker for different inputs returns
   `ALREADY_EXISTS`. Unauthenticated entries are ignored. If no valid marker
   becomes visible, the provider writes a fresh one after the checks above.
   A mismatch during repair returns `ABORTED` (uncertain). Without a visible
   marker or account, only Core can enforce the original input binding.
4. Create an unverified human without a separate verification email. When
   `send_invitation` is enabled, re-read verification immediately before
   requesting a code. A retry can replace a pending code. Verified accounts
   receive no new code. An invite never withdraws an account. Audit field
   `succeeded` describes RPC success independently of acceptance.

### Removal and limits

- Before **every** removal, call `CheckOrganizationAccountInvitations` on
  the target provider and require `removal_guard: true`. Older providers
  ignore field 3 and can delete the whole organization without checking.
  Keep all replicas on a guarded version before enabling removals.
- Removal targets only the derived organization. Any account other than
  the derived invitee, including a machine or an unverified human, blocks
  removal with `FAILED_PRECONDITION` and `spitzli-reason=foreign_account`.
  Even staff approval cannot override this. Resolve it manually in Zitadel.
- For the derived invitee, a verified email or phone, password change, IdP
  link, passkey or registered authentication method (including MFA) blocks
  removal with `FAILED_PRECONDITION` and `spitzli-reason=verified_account`.
  Pending invitees are already `ACTIVE` in Zitadel 4.21. Core may set
  `allow_verified_accounts` only after recording an explicit staff decision
  for this invitee. The provider logs the request ID, derived organization
  ID, override flag and outcome.
- Removal has a 20-second deadline including the mutex wait. The provider
  first checks the active organization, its users and the derived subject
  (including credentials). Failed or incomplete guard reads and less than
  12 seconds remaining before deactivation return `UNAVAILABLE` with
  `spitzli-reason=removal_read_unavailable` without writing. The budget
  allows five seconds each for deactivation and deletion or recovery,
  plus at least two seconds for the recheck.
- After `POST /v2/organizations/{id}/deactivate`, the provider scans users,
  waits 250 ms, checks for the inactive state, checks credentials and
  fetches the derived subject directly, then scans users again immediately
  before DELETE. All three scans must agree on account IDs (at most 50
  pages each). The [4.21 user lookup](https://github.com/zitadel/zitadel/blob/v4.21.0/internal/api/grpc/user/v2/user_query.go)
  requests a [best-effort projection update](https://github.com/zitadel/zitadel/blob/v4.21.0/internal/query/user.go).
  Deactivation returned a change date and the user list a timestamp, with
  no shared sequence to prove the list was current.
- A failed recheck triggers `POST /v2/organizations/{id}/activate` before
  returning a verified or foreign account refusal. A read failure after
  deactivation, failed recovery, ambiguous write or unconfirmed DELETE
  returns `ABORTED`. Core must retain the lease. A definite DELETE rejection
  also triggers activation. The provider never races an ambiguous DELETE
  with activation. After an interruption or lost response the organization
  may remain inactive. Inspect it manually before retrying. An already
  inactive organization returns `ABORTED` without changing its state.

**Limits verified on disposable Zitadel 4.21.0.** A new password session
(`POST /v2/sessions`) succeeded while active and failed with
`Errors.User.NotActive` while inactive. This does not establish revocation
of existing sessions. While inactive, the instance admin could still
verify an email with its code, create both human and machine users and
add a project grant to a user. Deactivation is not a write lock.

Zitadel has no atomic check-and-delete. Projection lag can hide changes
from every read. A new account or email verification can still commit
between the final post-deactivation scan and the unconditional DELETE.
Credentials can change after their individual checks. Use dedicated tenant
organizations and prevent other writers during removal where possible.

- A confirmed deletion returns `removed: true`. If the organization is absent
  after about 850 ms of visibility retries, removal returns `removed: false`,
  including when creation never happened or a previous delete response was
  lost. Transport failures remain retryable. Projection lag beyond the wait
  can produce false absence. If an invite for this key may still commit,
  treat this result as a snapshot and retry removal later.
- A new invitation after removal reuses both IDs. Core must serialize
  operations for the same key and suppress stale removals after success.
  An old remove request cannot distinguish a newly created organization.
- Replicas are supported, but route **all invitations and removals through
  one provider process**. The mutex only serializes operations within that
  process. Other writers can race the checks. Zitadel has no atomic
  instance-wide email uniqueness check. A duplicate can appear after the
  last search, membership can change, or acceptance can race the final
  code request.
- Invitations have a 20-second deadline, including time waiting for the
  mutex. On timeout the provider returns an uncertain outcome and starts
  no further writes. Requests already sent to Zitadel may still commit.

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

The removal guard requires **instance-wide** `user.global.read`. A partial
view of users can hide accounts that would be deleted. The directory
credential must also be able to read the invitee's IdP links, passkeys and
authentication methods through the v2 API. A denied read blocks deletion.

`IAM_ORG_MANAGER` is the recommended role for the full feature set. In Zitadel
v4.21, `IAM_OWNER` and `SELF_MANAGEMENT_GLOBAL` also hold `org.create`.
`IAM_OWNER` is broader than needed. `SELF_MANAGEMENT_GLOBAL` lacks the other
permissions, in particular the instance-wide account search that the email
check depends on. `IAM_ORG_MANAGER` also grants project, policy and IdP rights
in every organization, so keep its PAT private and short-lived. Organization
roles such as `ORG_OWNER` cannot create organizations.
