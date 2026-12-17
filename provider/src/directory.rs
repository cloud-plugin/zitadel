use std::{
    io::Read as _,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use reqwest::{Client, Method, StatusCode, header::HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use wire::identity::{
    DirectoryMember, ExternalOrganization, InviteOrganizationAccountRequest, MemberPage,
    OrganizationAccountInvitation, OrganizationAccountRemoval, OrganizationPage,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConfig {
    pub token_file: PathBuf,
    #[serde(default)]
    pub allow_provisioning: bool,
    #[serde(default)]
    pub invitation_application_name: Option<String>,
    /// HTTPS link in the invitation email, e.g. a Login V2 verify page. It
    /// must contain {{.UserID}}, {{.Code}} and {{.OrgID}}, which Zitadel fills
    /// in, and fit Zitadel's limit of 200 characters.
    #[serde(default)]
    pub invitation_url_template: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryError {
    Invalid,
    NotFound,
    Forbidden,
    Conflict,
    Unavailable,
    Uncertain,
    Protocol,
}

/// Core marks customer invitations with one of these key prefixes. They form
/// their own namespace: ordinary provisioning rejects them, and invitations
/// and removals accept nothing else.
const INVITATION_PREFIXES: [&str; 2] = ["organization-invite-", "customer-invite-"];
const ORGANIZATION: &str = "spitzli-zitadel-organization-v1";
const INVITED_ORGANIZATION: &str = "spitzli-zitadel-invitation-organization-v1";
const INVITED_ACCOUNT: &str = "spitzli-zitadel-invitation-account-v1";
/// Organization metadata under this prefix proves that an invitation created
/// the organization and binds the key to the inputs of its first call. Each
/// entry holds the key fingerprint and the inputs fingerprint.
const MARKER: &str = "spitzli.invitation.";
const MARKER_KEY: &str = "spitzli.invitation.key";
const MARKER_INPUTS: &str = "spitzli.invitation.inputs";
const USERS: &str = "/v2/users";

#[derive(Clone)]
pub struct Directory {
    origin: Url,
    token: HeaderValue,
    client: Client,
    provision: bool,
    invitation_application_name: Option<String>,
    invitation_url_template: Option<String>,
    // ponytail: one lock for every invitation and removal of this process;
    // per-key locks if invitation throughput ever matters.
    invitations: Arc<tokio::sync::Mutex<()>>,
}

impl Directory {
    pub fn open(origin: Url, config: DirectoryConfig) -> anyhow::Result<Self> {
        crate::check_zitadel_origin(&origin)?;
        anyhow::ensure!(
            config
                .invitation_application_name
                .as_ref()
                .is_none_or(|name| {
                    config.allow_provisioning
                        && (1..=100).contains(&name.len())
                        && name.trim() == name
                        && !name.chars().any(char::is_control)
                }),
            "organization invitations require an application name and provisioning permission"
        );
        anyhow::ensure!(
            config
                .invitation_url_template
                .as_ref()
                .is_none_or(|template| {
                    config.invitation_application_name.is_some()
                        // Zitadel v4.21 rejects a longer `urlTemplate`.
                        && template.chars().count() <= 200
                        && ["{{.Code}}", "{{.UserID}}", "{{.OrgID}}"]
                            .iter()
                            .all(|placeholder| template.contains(placeholder))
                        && Url::parse(template).is_ok_and(|url| url.scheme() == "https")
                }),
            "the invitation URL template must be an HTTPS URL of at most 200 characters \
             with {{{{.Code}}}}, {{{{.UserID}}}} and {{{{.OrgID}}}}"
        );
        let token = private_token(&config.token_file)?;
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            origin,
            token,
            client,
            provision: config.allow_provisioning,
            invitation_application_name: config.invitation_application_name,
            invitation_url_template: config.invitation_url_template,
            invitations: Arc::default(),
        })
    }

    pub fn can_provision(&self) -> bool {
        self.provision
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        write: bool,
    ) -> Result<Value, DirectoryError> {
        let url = self
            .origin
            .join(path)
            .map_err(|_| DirectoryError::Invalid)?;
        let mut request = self
            .client
            .request(method, url)
            .header(reqwest::header::AUTHORIZATION, self.token.clone());
        if let Some(body) = body {
            request = request.json(body);
        }
        let transport_failure = || {
            if write {
                DirectoryError::Uncertain
            } else {
                DirectoryError::Unavailable
            }
        };
        let mut response = request.send().await.map_err(|_| transport_failure())?;
        let status = response.status();
        if !status.is_success() {
            return Err(match status {
                StatusCode::NOT_FOUND => DirectoryError::NotFound,
                StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => DirectoryError::Forbidden,
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                    DirectoryError::Invalid
                }
                StatusCode::CONFLICT => DirectoryError::Conflict,
                _ => transport_failure(),
            });
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| transport_failure())? {
            if bytes.len() + chunk.len() > 1024 * 1024 {
                return Err(transport_failure());
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| {
            if write {
                DirectoryError::Uncertain
            } else {
                DirectoryError::Protocol
            }
        })
    }

    pub async fn list(&self, cursor: &str, limit: u32) -> Result<OrganizationPage, DirectoryError> {
        let (offset, limit) = page(cursor, limit)?;
        let response = self
            .request(
                Method::POST,
                "/v2/organizations/_search",
                Some(&json!({"query":{"offset":offset.to_string(),"limit":limit}})),
                false,
            )
            .await?;
        let items = result_items(&response)?;
        let organizations = items
            .iter()
            .map(organization)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(OrganizationPage {
            organizations,
            next_cursor: next_cursor(offset, limit, items.len()),
        })
    }

    pub async fn get(&self, external_id: &str) -> Result<ExternalOrganization, DirectoryError> {
        if !safe_id(external_id) {
            return Err(DirectoryError::Invalid);
        }
        let found = self
            .search(
                "/v2/organizations/_search",
                &json!({"query":{"limit":2},"queries":[{"idQuery":{"id":external_id}}]}),
                "result",
                "details",
            )
            .await?;
        match found.as_slice() {
            [] => Err(DirectoryError::NotFound),
            [item] if item["id"] == external_id => organization(item),
            _ => Err(DirectoryError::Protocol),
        }
    }

    /// A search whose empty answer counts as evidence of absence. A missing
    /// endpoint or an unexpected body is never read as "nothing found".
    async fn search(
        &self,
        path: &str,
        body: &Value,
        items: &str,
        envelope: &str,
    ) -> Result<Vec<Value>, DirectoryError> {
        let response = self
            .request(Method::POST, path, Some(body), false)
            .await
            .map_err(|error| match error {
                DirectoryError::NotFound => DirectoryError::Protocol,
                error => error,
            })?;
        match response.get(items) {
            None if response[envelope].is_object() => Ok(Vec::new()),
            Some(Value::Array(items)) => Ok(items.clone()),
            _ => Err(DirectoryError::Protocol),
        }
    }

    /// Whether the search finds any account other than `except`.
    async fn others(&self, query: Value, except: &str) -> Result<bool, DirectoryError> {
        let users = self
            .search(
                USERS,
                &json!({"query":{"limit":2},"queries":[query]}),
                "result",
                "details",
            )
            .await?;
        Ok(users.iter().any(|user| user["userId"] != except))
    }

    pub async fn ensure(
        &self,
        provisioning_key: &str,
        name: &str,
    ) -> Result<ExternalOrganization, DirectoryError> {
        if !self.provision {
            return Err(DirectoryError::Forbidden);
        }
        let Some(name) = organization_name(name) else {
            return Err(DirectoryError::Invalid);
        };
        if !provisioning_key_valid(provisioning_key)
            || INVITATION_PREFIXES
                .iter()
                .any(|prefix| provisioning_key.starts_with(prefix))
        {
            return Err(DirectoryError::Invalid);
        }
        let external_id = derived_id('9', ORGANIZATION, self.origin.as_str(), provisioning_key);
        match self.get(&external_id).await {
            Ok(existing) => return match_name(existing, name),
            Err(DirectoryError::NotFound) => {}
            Err(error) => return Err(error),
        }
        let result = self
            .request(
                Method::POST,
                "/v2/organizations",
                Some(&json!({"organizationId":external_id,"name":name})),
                true,
            )
            .await;
        match &result {
            Ok(response) if response["organizationId"] != external_id => {
                return Err(DirectoryError::Uncertain);
            }
            Ok(_) | Err(DirectoryError::Conflict | DirectoryError::Uncertain) => {}
            Err(error) => return Err(*error),
        }
        // Query by the exact ID even if the provider lost its response. A
        // display-name match never authorizes linking a different organization.
        for delay in [0, 100, 250] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            if let Ok(existing) = self.get(&external_id).await {
                return match_name(existing, name);
            }
        }
        if result == Err(DirectoryError::Conflict) {
            return Err(DirectoryError::Conflict);
        }
        Err(DirectoryError::Uncertain)
    }

    pub fn can_invite(&self) -> bool {
        self.invitation_application_name.is_some()
    }

    /// Prepares an organization and its first account for an invitation key.
    ///
    /// Zitadel does not keep emails unique: the same address can belong to
    /// accounts in any number of organizations, and there is no atomic
    /// "create unless the email exists". So the account always gets its own
    /// key-derived ID (an existing account is never reused), the email is
    /// searched across the instance before and again after the account is
    /// created, and an invitation that meets a duplicate before it was
    /// accepted is withdrawn. What remains is the window in which two writers
    /// both search before either account is visible to the other. Calls
    /// through one provider process are serialized, and every later call for
    /// an unaccepted invitation repeats the search.
    pub async fn invite_account(
        &self,
        input: &InviteOrganizationAccountRequest,
    ) -> Result<OrganizationAccountInvitation, DirectoryError> {
        let application_name = self
            .invitation_application_name
            .as_ref()
            .ok_or(DirectoryError::Forbidden)?;
        let key = input.provisioning_key.as_str();
        let email = input.email.as_str();
        let (Some(name), Some(given), Some(family)) = (
            organization_name(&input.organization_name),
            person_name(&input.given_name),
            person_name(&input.family_name),
        ) else {
            return Err(DirectoryError::Invalid);
        };
        if !invitation_key(key) || !email_address(email) {
            return Err(DirectoryError::Invalid);
        }
        let issuer = self.origin.as_str();
        let organization_id = derived_id('8', INVITED_ORGANIZATION, issuer, key);
        let subject = derived_id('7', INVITED_ACCOUNT, issuer, key);
        let marker = [
            fingerprint(&[MARKER_KEY, issuer, key]),
            fingerprint(&[MARKER_INPUTS, issuer, key, name, email, given, family]),
        ];
        let invitation = OrganizationAccountInvitation {
            external_organization_id: organization_id.clone(),
            subject: subject.clone(),
        };
        // Returns whether the account, which must match the inputs, was accepted.
        let accepted = |response: &Value| {
            let user = &response["user"];
            let human = &user["human"];
            if user["userId"] != subject
                || user["details"]["resourceOwner"] != organization_id
                || !human["email"]["email"]
                    .as_str()
                    .is_some_and(|stored| stored.eq_ignore_ascii_case(email))
                || human["profile"]["givenName"] != given
                || human["profile"]["familyName"] != family
                || user["state"] != "USER_STATE_ACTIVE"
            {
                return Err(DirectoryError::Conflict);
            }
            Ok(human["email"]["isVerified"] == true)
        };
        let email_query = || json!({"emailQuery":{"emailAddress":email,"method":"TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE"}});
        let _serialized = self.invitations.lock().await;

        let exists = self
            .bound(&organization_id, &subject, name, &marker)
            .await?;
        let path = format!("{USERS}/{subject}");
        let existing = match self.request(Method::GET, &path, None, false).await {
            Ok(found) => Some(found),
            Err(DirectoryError::NotFound) => None,
            Err(error) => return Err(error),
        };
        // A verified email means the invitation was already accepted, so a
        // retry with the same key succeeds without issuing a new code.
        if let Some(found) = &existing
            && accepted(found)?
        {
            return Ok(invitation);
        }
        if self.others(email_query(), &subject).await? {
            self.withdraw(&organization_id, &subject, exists, existing.is_some())
                .await?;
            return Err(DirectoryError::Conflict);
        }
        if !exists {
            let created = self
                .request(
                    Method::POST,
                    "/v2/organizations",
                    Some(&json!({"organizationId":&organization_id,"name":name})),
                    true,
                )
                .await;
            match created {
                // Bind the key and its inputs before the first account exists.
                Ok(response) if response["organizationId"] == organization_id => {
                    self.mark(&organization_id, &marker).await?;
                }
                Ok(_) => return Err(DirectoryError::Uncertain),
                // Only the exact ID decides. `bound` also completes a creation
                // whose response or marker was lost.
                Err(error @ (DirectoryError::Conflict | DirectoryError::Uncertain)) => {
                    let mut bound = false;
                    for delay in [0, 100, 250] {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        if self
                            .bound(&organization_id, &subject, name, &marker)
                            .await?
                        {
                            bound = true;
                            break;
                        }
                    }
                    if !bound {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        if existing.is_none() {
            let created = self
                .request(
                    Method::POST,
                    "/v2/users/new",
                    Some(&json!({
                        "organizationId": &organization_id,
                        "userId": &subject,
                        "human": {
                            "profile": {"givenName": given, "familyName": family},
                            "email": {"email": email, "returnCode": {}},
                        },
                    })),
                    true,
                )
                .await;
            let ambiguous = match created {
                Ok(response) if response["id"] == subject => DirectoryError::Uncertain,
                Ok(_) => return Err(DirectoryError::Uncertain),
                Err(error @ (DirectoryError::Conflict | DirectoryError::Uncertain)) => error,
                Err(error) => return Err(error),
            };
            // Read only the pinned subject after an ambiguous create response.
            let mut read = Err(DirectoryError::NotFound);
            for delay in [0, 100, 250] {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                read = self.request(Method::GET, &path, None, false).await;
                if read.is_ok() {
                    break;
                }
            }
            // Zitadel can refuse the account while the subject stays unseen,
            // for instance over a username. The organization then stays bound
            // to this key: the same inputs resume it and a removal deletes it.
            if read == Err(DirectoryError::NotFound) {
                return Err(ambiguous);
            }
            accepted(&read?)?;
            // The search and the create are not atomic, so look again.
            if self.others(email_query(), &subject).await? {
                self.withdraw(&organization_id, &subject, true, true)
                    .await?;
                return Err(DirectoryError::Conflict);
            }
        }
        if input.send_invitation {
            let mut send = json!({"applicationName": application_name});
            if let Some(template) = &self.invitation_url_template {
                send["urlTemplate"] = json!(template);
            }
            self.request(
                Method::POST,
                &format!("{path}/invite_code"),
                Some(&json!({"sendCode": send})),
                true,
            )
            .await?;
        }
        Ok(invitation)
    }

    /// Whether the invitation organization exists and is bound to these
    /// inputs. An organization that an interrupted creation left without a
    /// marker is adopted only while it carries the requested name and holds
    /// no account but this key's own. Any other organization under this ID
    /// is a conflict.
    async fn bound(
        &self,
        organization_id: &str,
        subject: &str,
        name: &str,
        marker: &[String; 2],
    ) -> Result<bool, DirectoryError> {
        let existing = match self.get(organization_id).await {
            Ok(existing) => existing,
            Err(DirectoryError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !existing.active {
            return Err(DirectoryError::Conflict);
        }
        let found = self.settled_marker(organization_id).await?;
        if found.is_empty() {
            if existing.name != name || self.others(members_query(organization_id), subject).await?
            {
                return Err(DirectoryError::Conflict);
            }
            self.mark(organization_id, marker).await?;
        } else if found.iter().any(|entry| entry != marker) {
            return Err(DirectoryError::Conflict);
        }
        Ok(true)
    }

    /// The marker once it is visible. Zitadel serves it from a projection
    /// that can trail the write, so "absent" is only final after a short wait.
    async fn settled_marker(
        &self,
        organization_id: &str,
    ) -> Result<Vec<[String; 2]>, DirectoryError> {
        let mut found = Vec::new();
        for delay in [0, 100, 250, 500] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            found = self.marker(organization_id).await?;
            if !found.is_empty() {
                break;
            }
        }
        Ok(found)
    }

    /// Every key and inputs fingerprint pair stored on the organization.
    async fn marker(&self, organization_id: &str) -> Result<Vec<[String; 2]>, DirectoryError> {
        let entries = self
            .search(
                &format!("/v2/organizations/{organization_id}/metadata/search"),
                &json!({"filters":[{"keyFilter":{"key":MARKER,"method":"TEXT_FILTER_METHOD_STARTS_WITH"}}]}),
                "metadata",
                "pagination",
            )
            .await?;
        // An unreadable entry is present but matches nothing.
        Ok(entries
            .iter()
            .map(|entry| {
                entry["value"]
                    .as_str()
                    .and_then(|value| BASE64.decode(value).ok())
                    .and_then(|value| String::from_utf8(value).ok())
                    .and_then(|value| {
                        let (key, inputs) = value.split_once('.')?;
                        Some([key.to_owned(), inputs.to_owned()])
                    })
                    .unwrap_or_default()
            })
            .collect())
    }

    async fn mark(
        &self,
        organization_id: &str,
        marker: &[String; 2],
    ) -> Result<(), DirectoryError> {
        // Zitadel v4.21 keeps hiding a metadata key that an organization
        // deleted under this ID once carried: writing it again stays
        // invisible and clearing it is ignored. A key invited again after its
        // removal would stay unmarked, so every write uses a new metadata key.
        let written = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        self.request(
            Method::POST,
            &format!("/v2/organizations/{organization_id}/metadata"),
            Some(&json!({"metadata":[{
                "key": format!("{MARKER}{written}"),
                "value": BASE64.encode(marker.join(".")),
            }]})),
            true,
        )
        .await
        // The organization was just seen, so its absence here is not final.
        .map_err(|error| match error {
            DirectoryError::NotFound => DirectoryError::Uncertain,
            error => error,
        })?;
        Ok(())
    }

    /// Takes back an invitation nobody accepted: its account, then its
    /// organization unless another account lives there. Callers have matched
    /// the marker to this key and its inputs. A failure is returned so that a
    /// retry finishes the cleanup before the caller sees the conflict.
    async fn withdraw(
        &self,
        organization_id: &str,
        subject: &str,
        organization: bool,
        account: bool,
    ) -> Result<(), DirectoryError> {
        let gone = |result| match result {
            Ok(_) | Err(DirectoryError::NotFound) => Ok(()),
            Err(error) => Err(error),
        };
        if account {
            gone(
                self.request(Method::DELETE, &format!("{USERS}/{subject}"), None, true)
                    .await,
            )?;
        }
        if organization && !self.others(members_query(organization_id), subject).await? {
            gone(
                self.request(
                    Method::DELETE,
                    &format!("/v2/organizations/{organization_id}"),
                    None,
                    true,
                )
                .await,
            )?;
        }
        Ok(())
    }

    /// Removes the organization an invitation created for this key, together
    /// with its accounts. The key-derived ID alone is not provenance: the
    /// organization must also carry this key's marker, which ordinary
    /// provisioning and organizations created elsewhere never have.
    pub async fn remove_account(
        &self,
        provisioning_key: &str,
    ) -> Result<OrganizationAccountRemoval, DirectoryError> {
        if !self.provision || !self.can_invite() {
            return Err(DirectoryError::Forbidden);
        }
        if !invitation_key(provisioning_key) {
            return Err(DirectoryError::Invalid);
        }
        let issuer = self.origin.as_str();
        let external_id = derived_id('8', INVITED_ORGANIZATION, issuer, provisioning_key);
        let expected = fingerprint(&[MARKER_KEY, issuer, provisioning_key]);
        let _serialized = self.invitations.lock().await;
        // Zitadel serves organizations from a projection that can trail a
        // write. "Absent" is only final after a short wait, or a removal right
        // after an invitation would leave the organization behind.
        let mut removed = false;
        for delay in [0, 100, 250, 500] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            match self.get(&external_id).await {
                Ok(_) => {
                    removed = true;
                    break;
                }
                Err(DirectoryError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        if removed {
            let found = self.settled_marker(&external_id).await?;
            if found.is_empty() || found.iter().any(|[key, _]| *key != expected) {
                return Err(DirectoryError::Conflict);
            }
            match self
                .request(
                    Method::DELETE,
                    &format!("/v2/organizations/{external_id}"),
                    None,
                    true,
                )
                .await
            {
                Ok(_) | Err(DirectoryError::NotFound | DirectoryError::Uncertain) => {}
                Err(error) => return Err(error),
            }
        }
        // Confirm by exact ID, also after an ambiguous delete response.
        for delay in [0, 100, 250, 500] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            if self.get(&external_id).await == Err(DirectoryError::NotFound) {
                return Ok(OrganizationAccountRemoval {
                    external_organization_id: external_id,
                    removed,
                });
            }
        }
        Err(DirectoryError::Uncertain)
    }

    pub async fn account(&self, subject: &str) -> Result<DirectoryMember, DirectoryError> {
        if !safe_id(subject) {
            return Err(DirectoryError::Invalid);
        }
        let response = self
            .request(Method::GET, &format!("/v2/users/{subject}"), None, false)
            .await?;
        let user = &response["user"];
        if user["userId"] != subject {
            return Err(DirectoryError::Protocol);
        }
        member(user).ok_or(DirectoryError::NotFound)
    }

    pub async fn members(
        &self,
        external_id: &str,
        cursor: &str,
        limit: u32,
    ) -> Result<MemberPage, DirectoryError> {
        if !safe_id(external_id) {
            return Err(DirectoryError::Invalid);
        }
        let (offset, limit) = page(cursor, limit)?;
        let response = self
            .request(
                Method::POST,
                "/v2/users",
                Some(&json!({"query":{"offset":offset.to_string(),"limit":limit},
                "queries":[{"organizationIdQuery":{"organizationId":external_id}}]})),
                false,
            )
            .await?;
        let items = result_items(&response)?;
        if items
            .iter()
            .any(|user| user["details"]["resourceOwner"] != external_id)
        {
            return Err(DirectoryError::Protocol);
        }
        Ok(MemberPage {
            members: items.iter().filter_map(member).collect(),
            next_cursor: next_cursor(offset, limit, items.len()),
        })
    }
}

pub(crate) fn private_token(path: &Path) -> anyhow::Result<HeaderValue> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o077 == 0,
        "provider credential file must be private and owned by the service user"
    );
    let mut secret = String::new();
    file.take(4097).read_to_string(&mut secret)?;
    let secret = secret.trim_end_matches(['\r', '\n']);
    anyhow::ensure!(
        (32..=4096).contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_graphic()),
        "invalid provider credential"
    );
    let mut token = HeaderValue::from_str(&format!("Bearer {secret}"))?;
    token.set_sensitive(true);
    Ok(token)
}

/// The SDK's provisioning key rule.
fn provisioning_key_valid(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
}

fn invitation_key(value: &str) -> bool {
    provisioning_key_valid(value)
        && INVITATION_PREFIXES
            .iter()
            .any(|prefix| value.len() > prefix.len() && value.starts_with(prefix))
}

/// The SDK's organization name rule, trimmed the way Zitadel stores it and
/// capped at Zitadel's 200 characters (the SDK itself allows 256).
fn organization_name(value: &str) -> Option<&str> {
    let name = value.trim();
    (!name.is_empty() && name.chars().count() <= 200 && !value.chars().any(char::is_control))
        .then_some(name)
}

/// The SDK's given and family name rule. Zitadel stores names trimmed.
fn person_name(value: &str) -> Option<&str> {
    let name = value.trim();
    (!name.is_empty() && value.len() <= 100 && !value.chars().any(char::is_control)).then_some(name)
}

/// The SDK's email rule, capped at the 200 characters Zitadel stores and searches.
fn email_address(value: &str) -> bool {
    value.len() <= 200
        && value.bytes().all(|b| b.is_ascii_graphic())
        && value.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && local.len() <= 64 && domain.contains('.') && !domain.contains('@')
        })
}

fn members_query(organization_id: &str) -> Value {
    json!({"organizationIdQuery":{"organizationId":organization_id}})
}

fn safe_id(value: &str) -> bool {
    (1..=200).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn page(cursor: &str, limit: u32) -> Result<(u64, u32), DirectoryError> {
    let limit = if limit == 0 { 50 } else { limit };
    if limit > 100 {
        return Err(DirectoryError::Invalid);
    }
    let offset = if cursor.is_empty() {
        0
    } else {
        cursor
            .parse::<u64>()
            .ok()
            .filter(|offset| *offset <= i64::MAX as u64 - 100)
            .ok_or(DirectoryError::Invalid)?
    };
    Ok((offset, limit))
}

fn next_cursor(offset: u64, limit: u32, length: usize) -> String {
    if length == limit as usize {
        (offset + u64::from(limit)).to_string()
    } else {
        String::new()
    }
}

fn result_items(data: &Value) -> Result<&[Value], DirectoryError> {
    match data.get("result") {
        None => Ok(&[]),
        Some(items) => items
            .as_array()
            .map(Vec::as_slice)
            .ok_or(DirectoryError::Protocol),
    }
}

fn organization(data: &Value) -> Result<ExternalOrganization, DirectoryError> {
    Ok(ExternalOrganization {
        external_id: data["id"]
            .as_str()
            .filter(|id| safe_id(id))
            .ok_or(DirectoryError::Protocol)?
            .to_owned(),
        name: data["name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .ok_or(DirectoryError::Protocol)?
            .to_owned(),
        primary_domain: data["primaryDomain"].as_str().unwrap_or("").to_owned(),
        active: data["state"] == "ORGANIZATION_STATE_ACTIVE",
    })
}

fn member(data: &Value) -> Option<DirectoryMember> {
    let human = data["human"].as_object()?;
    let profile = human.get("profile")?;
    let email = human.get("email");
    Some(DirectoryMember {
        subject: data["userId"].as_str().filter(|id| safe_id(id))?.to_owned(),
        display_name: profile["displayName"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        email: email
            .and_then(|email| email["email"].as_str())
            .unwrap_or_default()
            .to_owned(),
        email_verified: email
            .and_then(|email| email["isVerified"].as_bool())
            .unwrap_or(false),
        active: data["state"] == "USER_STATE_ACTIVE",
    })
}

fn match_name(
    existing: ExternalOrganization,
    name: &str,
) -> Result<ExternalOrganization, DirectoryError> {
    if existing.name == name && existing.active {
        Ok(existing)
    } else {
        Err(DirectoryError::Conflict)
    }
}

/// A numeric Zitadel ID derived from the issuer and key. The domain separates
/// the hashes and the leading digit keeps the ID ranges disjoint: 9 for
/// provisioned organizations, 8 for invitation organizations, 7 for their
/// first accounts. No part contains a NUL, so the joined input is unambiguous.
fn derived_id(lead: char, domain: &str, issuer: &str, key: &str) -> String {
    let digest = Sha256::digest([domain, issuer, key].join("\0"));
    let mut number = [0u8; 16];
    number[4..].copy_from_slice(&digest[..12]);
    format!("{lead}{}", u128::from_be_bytes(number))
}

fn fingerprint(parts: &[&str]) -> String {
    hex::encode(Sha256::digest(parts.join("\0")))
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, HashSet, VecDeque},
        os::unix::fs::PermissionsExt,
        sync::{Arc, Mutex},
    };

    use axum::{
        Json, Router,
        extract::{Path as Route, State},
        http::StatusCode as Status,
        routing::{get, post},
    };

    use super::*;

    const TEMPLATE: &str = "https://login.example/ui/v2/login/verify?userId={{.UserID}}&code={{.Code}}&organization={{.OrgID}}&invite=true";
    const KEY: &str = "organization-invite-0123456789abcdef0123456789abcdef";
    const EMAIL: &str = "anna@example.test";

    fn token_file() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zitadel-directory-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = dir.join("token");
        if !token.exists() {
            // Written under another name first, so no test reads half a file.
            let draft = dir.join(format!("token-{:?}", std::thread::current().id()));
            std::fs::write(&draft, "fixture-token-fixture-token-fixture-token").unwrap();
            std::fs::set_permissions(&draft, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::rename(draft, &token).unwrap();
        }
        token
    }

    fn open(origin: &Url, name: Option<&str>, template: Option<&str>) -> anyhow::Result<Directory> {
        Directory::open(
            origin.clone(),
            DirectoryConfig {
                token_file: token_file(),
                allow_provisioning: true,
                invitation_application_name: name.map(Into::into),
                invitation_url_template: template.map(Into::into),
            },
        )
    }

    fn invite(key: &str) -> InviteOrganizationAccountRequest {
        InviteOrganizationAccountRequest {
            provisioning_key: key.into(),
            organization_name: "Muster GmbH · muster".into(),
            email: EMAIL.into(),
            given_name: "Anna".into(),
            family_name: "Muster".into(),
            context: None,
            send_invitation: true,
        }
    }

    /// The IDs an invitation must use for this key on this mock instance.
    fn derived(origin: &Url, key: &str) -> OrganizationAccountInvitation {
        OrganizationAccountInvitation {
            external_organization_id: derived_id('8', INVITED_ORGANIZATION, origin.as_str(), key),
            subject: derived_id('7', INVITED_ACCOUNT, origin.as_str(), key),
        }
    }

    #[test]
    fn invitation_url_template_is_checked_at_load() {
        let origin = Url::parse("https://zitadel.example").unwrap();
        let load = |template: &str| open(&origin, Some("App"), Some(template));
        assert_eq!(
            load(TEMPLATE).unwrap().invitation_url_template.as_deref(),
            Some(TEMPLATE)
        );
        assert!(
            open(&origin, Some("App"), None)
                .unwrap()
                .invitation_url_template
                .is_none()
        );
        assert!(open(&origin, None, Some(TEMPLATE)).is_err());
        assert!(load(&TEMPLATE.replace("https://", "http://")).is_err());
        for placeholder in ["{{.Code}}", "{{.UserID}}", "{{.OrgID}}"] {
            assert!(load(&TEMPLATE.replace(placeholder, "x")).is_err());
        }
        // Zitadel v4.21 accepts at most 200 characters.
        let padded =
            |length: usize| format!("{TEMPLATE}&p={}", "a".repeat(length - TEMPLATE.len() - 3));
        assert_eq!(padded(200).chars().count(), 200);
        assert!(load(&padded(200)).is_ok());
        assert!(load(&padded(201)).is_err());
    }

    #[test]
    fn validation_follows_the_sdk_contract() {
        assert!(provisioning_key_valid("tenant:2026.12_a-b"));
        assert!(provisioning_key_valid(&"k".repeat(128)));
        assert!(!provisioning_key_valid(&"k".repeat(129)));
        assert!(!provisioning_key_valid(""));
        assert!(!provisioning_key_valid("key/with/slash"));
        assert!(invitation_key("customer-invite-a:b.c"));
        assert!(invitation_key("organization-invite-1"));
        assert!(!invitation_key("customer-invite-"));
        assert!(!invitation_key("organization-1"));
        assert_eq!(person_name(&"n".repeat(100)).map(str::len), Some(100));
        assert_eq!(person_name(&"n".repeat(101)), None);
        assert_eq!(person_name(" Anna "), Some("Anna"));
        assert_eq!(person_name(" "), None);
        assert_eq!(person_name("An\nna"), None);
        assert!(organization_name(&"ü".repeat(200)).is_some());
        assert!(organization_name(&"ü".repeat(201)).is_none());
        assert!(email_address("anna@example.test"));
        for invalid in [
            "anna",
            "@example.test",
            "anna@localhost",
            "a@b@c.test",
            "an na@example.test",
        ] {
            assert!(!email_address(invalid), "{invalid}");
        }
        assert!(!email_address(&format!("{}@example.test", "a".repeat(65))));
    }

    #[test]
    fn identifiers_are_separated_by_purpose() {
        let issuer = "https://zitadel.example/";
        // Unchanged for organizations provisioned before invitations existed.
        assert_eq!(
            derived_id('9', ORGANIZATION, issuer, "spitzli-local-test-org"),
            "936106046687778595519700953301"
        );
        let organization = derived_id('8', INVITED_ORGANIZATION, issuer, KEY);
        let account = derived_id('7', INVITED_ACCOUNT, issuer, KEY);
        assert!(organization.starts_with('8') && account.starts_with('7'));
        assert_ne!(
            organization[1..],
            derived_id('9', ORGANIZATION, issuer, KEY)[1..]
        );
        assert_ne!(organization[1..], account[1..]);
        assert!(safe_id(&organization) && safe_id(&account));
    }

    enum Fault {
        /// Answers with this status and changes nothing.
        Refuse(Status),
        /// Applies the write and loses the response.
        Lose,
    }

    /// In-memory stand-in for the Zitadel v2 endpoints the invitation uses.
    /// Like Zitadel it keeps organization names and all IDs unique, but not
    /// emails: the same email may exist in any number of organizations.
    #[derive(Default)]
    struct Mock {
        organizations: HashMap<String, String>,
        metadata: HashMap<String, HashMap<String, String>>,
        users: HashMap<String, Value>,
        creates: usize,
        codes: Vec<Value>,
        faults: HashMap<&'static str, VecDeque<Fault>>,
        /// Reads by ID that still miss a new organization or account.
        lag: usize,
        hidden: HashMap<String, usize>,
        /// Another writer creates an account with the same email right after ours.
        rival: bool,
        /// Metadata keys of deleted organizations. Zitadel v4.21 keeps such a
        /// key hidden when an organization with the same ID writes it again.
        stale: HashSet<(String, String)>,
    }

    impl Mock {
        fn fault(&mut self, operation: &'static str) -> Result<bool, Status> {
            match self.faults.get_mut(operation).and_then(VecDeque::pop_front) {
                Some(Fault::Refuse(status)) => Err(status),
                Some(Fault::Lose) => Ok(true),
                None => Ok(false),
            }
        }

        fn fail(&mut self, operation: &'static str, fault: Fault) {
            self.faults.entry(operation).or_default().push_back(fault);
        }

        fn seen(&mut self, id: &str) -> bool {
            match self.hidden.get_mut(id) {
                Some(left) if *left > 0 => {
                    *left -= 1;
                    false
                }
                _ => true,
            }
        }

        fn add_user(&mut self, id: &str, organization: &str, email: &str) {
            self.users.insert(
                id.into(),
                json!({
                    "userId": id,
                    "state": "USER_STATE_ACTIVE",
                    "details": {"resourceOwner": organization},
                    "human": {
                        "profile": {"givenName": "Other", "familyName": "Person"},
                        "email": {"email": email, "isVerified": false},
                    },
                }),
            );
        }

        fn emails(&self, email: &str) -> usize {
            self.users
                .values()
                .filter(|user| user["human"]["email"]["email"] == email)
                .count()
        }

        fn marked(&self, organization: &str) -> bool {
            self.metadata
                .get(organization)
                .is_some_and(|entries| entries.keys().any(|key| key.starts_with(MARKER)))
        }
    }

    type Shared = State<Arc<Mutex<Mock>>>;
    type Reply = Result<Json<Value>, Status>;

    fn answer(lost: bool, body: Value) -> Reply {
        if lost {
            Err(Status::SERVICE_UNAVAILABLE)
        } else {
            Ok(Json(body))
        }
    }

    async fn search_organizations(State(mock): Shared, Json(body): Json<Value>) -> Json<Value> {
        let id = body["queries"][0]["idQuery"]["id"].as_str().unwrap();
        let mut mock = mock.lock().unwrap();
        let visible = mock.seen(id);
        Json(match mock.organizations.get(id).filter(|_| visible) {
            Some(name) => json!({"details":{},"result":[
                {"id":id,"name":name,"state":"ORGANIZATION_STATE_ACTIVE"}]}),
            None => json!({"details":{}}),
        })
    }

    async fn create_organization(State(mock): Shared, Json(body): Json<Value>) -> Reply {
        let id = body["organizationId"].as_str().unwrap().to_owned();
        let name = body["name"].as_str().unwrap().to_owned();
        let mut mock = mock.lock().unwrap();
        let lost = mock.fault("organization")?;
        if mock.organizations.contains_key(&id) || mock.organizations.values().any(|n| *n == name) {
            return Err(Status::CONFLICT);
        }
        let lag = mock.lag;
        mock.hidden.insert(id.clone(), lag);
        mock.organizations.insert(id.clone(), name);
        answer(lost, json!({"organizationId": id}))
    }

    async fn delete_organization(State(mock): Shared, Route(id): Route<String>) -> Reply {
        let mut mock = mock.lock().unwrap();
        mock.organizations.remove(&id).ok_or(Status::NOT_FOUND)?;
        for key in mock.metadata.remove(&id).unwrap_or_default().into_keys() {
            mock.stale.insert((id.clone(), key));
        }
        mock.users
            .retain(|_, user| user["details"]["resourceOwner"] != id);
        Ok(Json(json!({})))
    }

    async fn set_metadata(
        State(mock): Shared,
        Route(id): Route<String>,
        Json(body): Json<Value>,
    ) -> Reply {
        let entries = body["metadata"].as_array().unwrap();
        let mut mock = mock.lock().unwrap();
        let lost = mock.fault("marker")?;
        if !mock.organizations.contains_key(&id) {
            return Err(Status::NOT_FOUND);
        }
        let lag = mock.lag;
        mock.hidden.entry(format!("marker:{id}")).or_insert(lag);
        for entry in entries {
            let key = entry["key"].as_str().unwrap().to_owned();
            if !mock.stale.contains(&(id.clone(), key.clone())) {
                let value = entry["value"].as_str().unwrap().into();
                mock.metadata
                    .entry(id.clone())
                    .or_default()
                    .insert(key, value);
            }
        }
        answer(lost, json!({"setDate":"2026-01-01T00:00:00Z"}))
    }

    async fn search_metadata(
        State(mock): Shared,
        Route(id): Route<String>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        let filter = &body["filters"][0]["keyFilter"];
        assert_eq!(filter["method"], "TEXT_FILTER_METHOD_STARTS_WITH");
        let prefix = filter["key"].as_str().unwrap();
        let mut mock = mock.lock().unwrap();
        let visible = mock.seen(&format!("marker:{id}"));
        let entries: Vec<_> = mock
            .metadata
            .get(&id)
            .filter(|_| visible)
            .into_iter()
            .flatten()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| json!({"key":key,"value":value}))
            .collect();
        let mut reply = json!({"pagination":{"appliedLimit":"100"}});
        if !entries.is_empty() {
            reply["metadata"] = json!(entries);
        }
        Json(reply)
    }

    async fn search_users(State(mock): Shared, Json(body): Json<Value>) -> Json<Value> {
        let query = &body["queries"][0];
        let mock = mock.lock().unwrap();
        let found: Vec<_> = mock
            .users
            .iter()
            .filter(|(id, _)| mock.hidden.get(*id).is_none_or(|left| *left == 0))
            .filter(|(_, user)| {
                if let Some(email) = query["emailQuery"]["emailAddress"].as_str() {
                    assert_eq!(
                        query["emailQuery"]["method"],
                        "TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE"
                    );
                    user["human"]["email"]["email"]
                        .as_str()
                        .is_some_and(|stored| stored.eq_ignore_ascii_case(email))
                } else {
                    user["details"]["resourceOwner"]
                        == query["organizationIdQuery"]["organizationId"]
                }
            })
            .map(|(_, user)| user.clone())
            .collect();
        let mut reply = json!({"details":{"totalResult":found.len().to_string()}});
        if !found.is_empty() {
            reply["result"] = json!(found);
        }
        Json(reply)
    }

    async fn user(State(mock): Shared, Route(id): Route<String>) -> Reply {
        let mut mock = mock.lock().unwrap();
        let visible = mock.seen(&id);
        let user = mock
            .users
            .get(&id)
            .filter(|_| visible)
            .ok_or(Status::NOT_FOUND)?;
        Ok(Json(json!({ "user": user })))
    }

    async fn delete_user(State(mock): Shared, Route(id): Route<String>) -> Reply {
        let mut mock = mock.lock().unwrap();
        mock.users.remove(&id).ok_or(Status::NOT_FOUND)?;
        Ok(Json(json!({})))
    }

    async fn create_user(State(mock): Shared, Json(body): Json<Value>) -> Reply {
        let mut mock = mock.lock().unwrap();
        let lost = mock.fault("account")?;
        let id = body["userId"].as_str().unwrap().to_owned();
        let organization = body["organizationId"].as_str().unwrap();
        if !mock.organizations.contains_key(organization) {
            return Err(Status::NOT_FOUND);
        }
        // Only the ID is unique. The email may already exist elsewhere.
        if body["human"]["email"]["returnCode"] != json!({}) || mock.users.contains_key(&id) {
            return Err(Status::CONFLICT);
        }
        let email = body["human"]["email"]["email"].as_str().unwrap();
        mock.creates += 1;
        let lag = mock.lag;
        mock.hidden.insert(id.clone(), lag);
        mock.add_user(&id, organization, email);
        mock.users.get_mut(&id).unwrap()["human"]["profile"] = body["human"]["profile"].clone();
        if mock.rival {
            mock.add_user("rival", "elsewhere", email);
        }
        answer(lost, json!({ "id": id }))
    }

    async fn invite_code(
        State(mock): Shared,
        Route(id): Route<String>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        let mut mock = mock.lock().unwrap();
        assert!(mock.users.contains_key(&id));
        mock.codes.push(body);
        Json(json!({"details":{}}))
    }

    /// Starts a mock Zitadel and returns its state with a directory that may invite.
    async fn zitadel() -> (Arc<Mutex<Mock>>, Url, Directory) {
        let state = Arc::new(Mutex::new(Mock::default()));
        let app = Router::new()
            .route("/v2/organizations/_search", post(search_organizations))
            .route("/v2/organizations", post(create_organization))
            .route(
                "/v2/organizations/{id}",
                axum::routing::delete(delete_organization),
            )
            .route("/v2/organizations/{id}/metadata", post(set_metadata))
            .route(
                "/v2/organizations/{id}/metadata/search",
                post(search_metadata),
            )
            .route("/v2/users", post(search_users))
            .route("/v2/users/new", post(create_user))
            .route("/v2/users/{id}", get(user).delete(delete_user))
            .route("/v2/users/{id}/invite_code", post(invite_code))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let directory = open(&origin, Some("Spitzli Cloud"), Some(TEMPLATE)).unwrap();
        (state, origin, directory)
    }

    #[tokio::test]
    async fn invitation_is_idempotent_per_key() {
        let (state, origin, directory) = zitadel().await;
        let request = invite(KEY);

        let disabled = open(&origin, None, None).unwrap();
        assert!(!disabled.can_invite());
        assert_eq!(
            disabled.invite_account(&request).await,
            Err(DirectoryError::Forbidden)
        );

        let first = directory.invite_account(&request).await.unwrap();
        assert_eq!(directory.invite_account(&request).await, Ok(first.clone()));
        assert!(first.external_organization_id.starts_with('8'));
        assert!(first.subject.starts_with('7'));
        {
            let mock = state.lock().unwrap();
            assert_eq!(mock.organizations.len(), 1);
            assert_eq!(
                mock.organizations[&first.external_organization_id],
                "Muster GmbH · muster"
            );
            assert!(mock.marked(&first.external_organization_id));
            assert_eq!(mock.creates, 1);
            assert_eq!(mock.codes.len(), 2, "a retry replaces the code");
            assert_eq!(
                mock.codes[0],
                json!({"sendCode":{"applicationName":"Spitzli Cloud","urlTemplate":TEMPLATE}})
            );
        }

        // Same key, other inputs: never silently relinked.
        for changed in [
            InviteOrganizationAccountRequest {
                email: "other@example.test".into(),
                ..request.clone()
            },
            InviteOrganizationAccountRequest {
                organization_name: "Andere GmbH".into(),
                ..request.clone()
            },
            InviteOrganizationAccountRequest {
                family_name: "Beispiel".into(),
                ..request.clone()
            },
        ] {
            assert_eq!(
                directory.invite_account(&changed).await,
                Err(DirectoryError::Conflict)
            );
        }
        for invalid in [
            InviteOrganizationAccountRequest {
                given_name: " ".into(),
                ..request.clone()
            },
            // Outside the invitation namespace.
            invite("organization-0123456789abcdef0123456789abcdef"),
            invite("customer-invite-"),
        ] {
            assert_eq!(
                directory.invite_account(&invalid).await,
                Err(DirectoryError::Invalid)
            );
        }
        assert_eq!(state.lock().unwrap().codes.len(), 2);

        // The second prefix and the SDK's full key alphabet, as a separate tenant.
        let customer = InviteOrganizationAccountRequest {
            organization_name: "Beispiel AG".into(),
            email: "bert@example.test".into(),
            ..invite("customer-invite-2026.12:0123456789abcdef")
        };
        let second = directory.invite_account(&customer).await.unwrap();
        assert_ne!(second, first);
        assert_eq!(state.lock().unwrap().organizations.len(), 2);

        // After acceptance a retry succeeds without a new code, and an account
        // that appears elsewhere later no longer touches it.
        {
            let mut mock = state.lock().unwrap();
            mock.users.get_mut(&first.subject).unwrap()["human"]["email"]["isVerified"] =
                json!(true);
            mock.add_user("later", "elsewhere", EMAIL);
        }
        assert_eq!(directory.invite_account(&request).await, Ok(first.clone()));
        let mock = state.lock().unwrap();
        assert_eq!(mock.codes.len(), 3);
        assert!(mock.users.contains_key(&first.subject));
    }

    #[tokio::test]
    async fn email_of_another_account_conflicts_before_anything_is_created() {
        let (state, _, directory) = zitadel().await;
        // Unverified, in another organization, spelled with other casing.
        state
            .lock()
            .unwrap()
            .add_user("existing", "elsewhere", "Anna@Example.TEST");
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Conflict)
        );
        let mock = state.lock().unwrap();
        assert!(mock.organizations.is_empty());
        assert_eq!(mock.creates, 0);
        assert!(mock.codes.is_empty());
        assert_eq!(mock.users.len(), 1);
    }

    #[tokio::test]
    async fn duplicate_email_withdraws_an_unaccepted_invitation() {
        // A rival account appears between the search and the create.
        let (state, _, directory) = zitadel().await;
        state.lock().unwrap().rival = true;
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Conflict)
        );
        {
            let mut mock = state.lock().unwrap();
            assert_eq!(mock.creates, 1);
            assert_eq!(mock.users.keys().collect::<Vec<_>>(), ["rival"]);
            assert!(
                mock.organizations.is_empty(),
                "the fresh organization is removed"
            );
            assert!(mock.codes.is_empty(), "no code for a withdrawn account");
            mock.rival = false;
            mock.users.clear();
        }

        // A duplicate that appears while the invitation is still pending.
        let pending = directory.invite_account(&invite(KEY)).await.unwrap();
        {
            let mut mock = state.lock().unwrap();
            mock.add_user("later", "elsewhere", EMAIL);
            // Somebody else now lives in the invited organization.
            mock.add_user(
                "colleague",
                &pending.external_organization_id,
                "c@example.test",
            );
        }
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Conflict)
        );
        let mock = state.lock().unwrap();
        assert!(!mock.users.contains_key(&pending.subject));
        assert!(mock.users.contains_key("later") && mock.users.contains_key("colleague"));
        assert!(
            mock.organizations
                .contains_key(&pending.external_organization_id),
            "an organization with another account is kept"
        );
        assert_eq!(mock.codes.len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_invitations_create_one_account() {
        // The same key through two provider instances, which share no lock.
        let (state, origin, directory) = zitadel().await;
        let other = open(&origin, Some("Spitzli Cloud"), None).unwrap();
        let mut calls = tokio::task::JoinSet::new();
        for index in 0..8 {
            let directory = if index % 2 == 0 { &directory } else { &other }.clone();
            calls.spawn(async move { directory.invite_account(&invite(KEY)).await });
        }
        let results = calls.join_all().await;
        assert!(
            results
                .iter()
                .all(|result| result == &results[0] && result.is_ok())
        );
        {
            let mut mock = state.lock().unwrap();
            assert_eq!(
                (mock.organizations.len(), mock.users.len(), mock.creates),
                (1, 1, 1)
            );
            *mock = Mock::default();
        }

        // Different keys for one email. One instance serializes them.
        let tenant = |index: usize| InviteOrganizationAccountRequest {
            organization_name: format!("Tenant {index}"),
            ..invite(&format!("customer-invite-{index}"))
        };
        let mut calls = tokio::task::JoinSet::new();
        for index in 0..6 {
            let directory = directory.clone();
            calls.spawn(async move { directory.invite_account(&tenant(index)).await });
        }
        let results = calls.join_all().await;
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(
            results
                .iter()
                .all(|result| matches!(result, Ok(_) | Err(DirectoryError::Conflict)))
        );
        {
            let mut mock = state.lock().unwrap();
            assert_eq!((mock.organizations.len(), mock.emails(EMAIL)), (1, 1));
            *mock = Mock::default();
        }

        // Two instances can only search and look again. Both may lose, but
        // the email never ends up on two accounts.
        let mut calls = tokio::task::JoinSet::new();
        for index in 0..6 {
            let directory = if index % 2 == 0 { &directory } else { &other }.clone();
            calls.spawn(async move { directory.invite_account(&tenant(index)).await });
        }
        let results = calls.join_all().await;
        let invited = results.iter().filter(|result| result.is_ok()).count();
        assert!(invited <= 1);
        assert!(
            results
                .iter()
                .all(|result| matches!(result, Ok(_) | Err(DirectoryError::Conflict)))
        );
        let mock = state.lock().unwrap();
        assert_eq!(
            (mock.organizations.len(), mock.emails(EMAIL)),
            (invited, invited)
        );
    }

    #[tokio::test]
    async fn interrupted_writes_resume_only_with_the_same_inputs() {
        let request = invite(KEY);
        let other_email = InviteOrganizationAccountRequest {
            email: "other@example.test".into(),
            ..request.clone()
        };

        // Organization created, response lost: completed within the same call.
        let (state, origin, directory) = zitadel().await;
        let invited = derived(&origin, KEY);
        state.lock().unwrap().fail("organization", Fault::Lose);
        assert_eq!(
            directory.invite_account(&request).await,
            Ok(invited.clone())
        );
        {
            let mock = state.lock().unwrap();
            assert_eq!((mock.organizations.len(), mock.creates), (1, 1));
            assert!(mock.marked(&invited.external_organization_id));
        }

        // Organization created, marker not written: unmarked and therefore
        // not removable until the same inputs complete it.
        let (state, origin, directory) = zitadel().await;
        let invited = derived(&origin, KEY);
        state
            .lock()
            .unwrap()
            .fail("marker", Fault::Refuse(Status::SERVICE_UNAVAILABLE));
        assert_eq!(
            directory.invite_account(&request).await,
            Err(DirectoryError::Uncertain)
        );
        {
            let mock = state.lock().unwrap();
            assert_eq!((mock.organizations.len(), mock.creates), (1, 0));
            assert!(!mock.marked(&invited.external_organization_id));
        }
        assert_eq!(
            directory.remove_account(KEY).await,
            Err(DirectoryError::Conflict)
        );
        assert_eq!(
            directory.invite_account(&request).await,
            Ok(invited.clone())
        );
        assert!(
            state
                .lock()
                .unwrap()
                .marked(&invited.external_organization_id)
        );

        // Marker written, response lost.
        let (state, origin, directory) = zitadel().await;
        let invited = derived(&origin, KEY);
        state.lock().unwrap().fail("marker", Fault::Lose);
        assert_eq!(
            directory.invite_account(&request).await,
            Err(DirectoryError::Uncertain)
        );
        assert_eq!(
            directory.invite_account(&other_email).await,
            Err(DirectoryError::Conflict)
        );
        assert_eq!(
            directory.invite_account(&request).await,
            Ok(invited.clone())
        );

        // Only the organization exists: the key is already bound to its inputs.
        let (state, origin, directory) = zitadel().await;
        let invited = derived(&origin, KEY);
        state
            .lock()
            .unwrap()
            .fail("account", Fault::Refuse(Status::SERVICE_UNAVAILABLE));
        assert_eq!(
            directory.invite_account(&request).await,
            Err(DirectoryError::Uncertain)
        );
        for changed in [
            other_email.clone(),
            InviteOrganizationAccountRequest {
                organization_name: "Andere GmbH".into(),
                ..request.clone()
            },
            InviteOrganizationAccountRequest {
                given_name: "Anne".into(),
                ..request.clone()
            },
        ] {
            assert_eq!(
                directory.invite_account(&changed).await,
                Err(DirectoryError::Conflict)
            );
        }
        {
            let mock = state.lock().unwrap();
            assert_eq!((mock.organizations.len(), mock.creates), (1, 0));
            assert!(mock.codes.is_empty());
        }
        assert_eq!(
            directory.invite_account(&request).await,
            Ok(invited.clone())
        );

        // Account created, response lost: found again by its pinned ID.
        let (state, origin, directory) = zitadel().await;
        let invited = derived(&origin, KEY);
        state.lock().unwrap().fail("account", Fault::Lose);
        assert_eq!(directory.invite_account(&request).await, Ok(invited));
        let mock = state.lock().unwrap();
        assert_eq!((mock.creates, mock.codes.len()), (1, 1));
    }

    #[tokio::test]
    async fn organization_without_an_account_is_resumed_or_cleaned_up() {
        let request = invite(KEY);

        // Zitadel refuses the account: the organization stays bound to the
        // key, so the same inputs resume it and a removal deletes it.
        let (state, origin, directory) = zitadel().await;
        state
            .lock()
            .unwrap()
            .fail("account", Fault::Refuse(Status::CONFLICT));
        assert_eq!(
            directory.invite_account(&request).await,
            Err(DirectoryError::Conflict)
        );
        {
            let mock = state.lock().unwrap();
            assert_eq!((mock.organizations.len(), mock.users.len()), (1, 0));
            assert!(mock.codes.is_empty());
            assert!(mock.marked(&derived(&origin, KEY).external_organization_id));
        }
        assert_eq!(
            directory.invite_account(&request).await,
            Ok(derived(&origin, KEY))
        );

        let (state, origin, directory) = zitadel().await;
        state
            .lock()
            .unwrap()
            .fail("account", Fault::Refuse(Status::CONFLICT));
        assert_eq!(
            directory.invite_account(&request).await,
            Err(DirectoryError::Conflict)
        );
        let removal = directory.remove_account(KEY).await.unwrap();
        assert!(removal.removed);
        assert_eq!(
            removal.external_organization_id,
            derived(&origin, KEY).external_organization_id
        );
        assert!(state.lock().unwrap().organizations.is_empty());

        // The email turns out to belong to another account: nothing is left.
        let (state, _, directory) = zitadel().await;
        state
            .lock()
            .unwrap()
            .fail("account", Fault::Refuse(Status::SERVICE_UNAVAILABLE));
        assert_eq!(
            directory.invite_account(&request).await,
            Err(DirectoryError::Uncertain)
        );
        state
            .lock()
            .unwrap()
            .add_user("existing", "elsewhere", EMAIL);
        assert_eq!(
            directory.invite_account(&request).await,
            Err(DirectoryError::Conflict)
        );
        let mock = state.lock().unwrap();
        assert!(mock.organizations.is_empty());
        assert_eq!(mock.users.keys().collect::<Vec<_>>(), ["existing"]);
    }

    #[tokio::test]
    async fn delayed_visibility_never_duplicates() {
        // Visible within the polling budget.
        let (state, _, directory) = zitadel().await;
        state.lock().unwrap().lag = 2;
        let invited = directory.invite_account(&invite(KEY)).await.unwrap();
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Ok(invited.clone())
        );
        {
            let mock = state.lock().unwrap();
            assert_eq!(
                (mock.organizations.len(), mock.users.len(), mock.creates),
                (1, 1, 1)
            );
        }

        // A removal right after the invitation waits for the organization
        // and its marker instead of reporting "already gone" or "unmarked".
        let (state, _, directory) = zitadel().await;
        state.lock().unwrap().lag = 1;
        directory.invite_account(&invite(KEY)).await.unwrap();
        assert!(directory.remove_account(KEY).await.unwrap().removed);
        assert!(state.lock().unwrap().organizations.is_empty());

        // Not visible in time: uncertain, and the retry finds the same account.
        let (state, origin, directory) = zitadel().await;
        state.lock().unwrap().lag = 10;
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Uncertain)
        );
        assert!(state.lock().unwrap().codes.is_empty());
        // Still hidden on the retry: the creates conflict, nothing is deleted.
        assert!(directory.invite_account(&invite(KEY)).await.is_err());
        {
            let mut mock = state.lock().unwrap();
            assert_eq!(
                (mock.organizations.len(), mock.users.len(), mock.creates),
                (1, 1, 1)
            );
            mock.hidden.clear();
        }
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Ok(derived(&origin, KEY))
        );
        let mock = state.lock().unwrap();
        assert_eq!(
            (mock.organizations.len(), mock.users.len(), mock.creates),
            (1, 1, 1)
        );
        assert_eq!(mock.codes.len(), 1);
    }

    #[tokio::test]
    async fn removal_requires_invitation_provenance() {
        let (state, origin, directory) = zitadel().await;
        let issuer = origin.as_str();

        // Ordinary provisioning lives in another namespace.
        let staff = directory.ensure("spitzli-staff", "Staff").await.unwrap();
        assert!(staff.external_id.starts_with('9'));
        assert_eq!(
            directory.remove_account("spitzli-staff").await,
            Err(DirectoryError::Invalid)
        );
        for key in [KEY, "customer-invite-1"] {
            assert_eq!(
                directory.ensure(key, "Tenant").await,
                Err(DirectoryError::Invalid)
            );
        }
        assert_eq!(
            open(&origin, None, None).unwrap().remove_account(KEY).await,
            Err(DirectoryError::Forbidden)
        );

        // The derived ID without the marker, or with another key's marker.
        let unmarked = derived_id('8', INVITED_ORGANIZATION, issuer, KEY);
        let foreign = "customer-invite-foreign";
        let mismarked = derived_id('8', INVITED_ORGANIZATION, issuer, foreign);
        {
            let mut mock = state.lock().unwrap();
            mock.organizations
                .insert(unmarked.clone(), "Unmarked".into());
            mock.organizations
                .insert(mismarked.clone(), "Mismarked".into());
            mock.metadata.entry(mismarked.clone()).or_default().insert(
                format!("{MARKER}1"),
                BASE64.encode(format!(
                    "{}.inputs",
                    fingerprint(&[MARKER_KEY, issuer, KEY])
                )),
            );
        }
        for key in [KEY, foreign] {
            assert_eq!(
                directory.remove_account(key).await,
                Err(DirectoryError::Conflict)
            );
        }
        // Nor does an invitation take such an organization over.
        assert_eq!(
            directory
                .invite_account(&InviteOrganizationAccountRequest {
                    organization_name: "Mismarked".into(),
                    ..invite(foreign)
                })
                .await,
            Err(DirectoryError::Conflict)
        );

        let tenant = InviteOrganizationAccountRequest {
            organization_name: "Tenant".into(),
            ..invite("customer-invite-tenant")
        };
        let invited = directory.invite_account(&tenant).await.unwrap();
        let removal = directory
            .remove_account("customer-invite-tenant")
            .await
            .unwrap();
        assert!(removal.removed);
        assert_eq!(
            removal.external_organization_id,
            invited.external_organization_id
        );
        assert!(
            !directory
                .remove_account("customer-invite-tenant")
                .await
                .unwrap()
                .removed
        );
        // The same key again reuses the IDs and must be removable again.
        assert_eq!(directory.invite_account(&tenant).await, Ok(invited));
        assert!(
            directory
                .remove_account("customer-invite-tenant")
                .await
                .unwrap()
                .removed
        );

        let mock = state.lock().unwrap();
        let mut left: Vec<_> = mock.organizations.keys().cloned().collect();
        left.sort();
        let mut expected = vec![staff.external_id, unmarked, mismarked];
        expected.sort();
        assert_eq!(left, expected);
        assert!(mock.users.is_empty());
    }
}
