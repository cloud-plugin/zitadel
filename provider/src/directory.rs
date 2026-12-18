mod binding;

use std::{
    collections::HashSet,
    io::Read as _,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use binding::DerivationKey;
use reqwest::{Client, Method, StatusCode, header::HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use url::Url;
use wire::identity::{
    DirectoryMember, ExternalOrganization, InviteOrganizationAccountRequest, MemberPage,
    OrganizationAccountInvitation, OrganizationAccountRemoval, OrganizationPage,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConfig {
    pub token_file: PathBuf,
    #[serde(default)]
    pub allow_provisioning: bool,
    #[serde(default)]
    pub invitation_application_name: Option<String>,
    pub invitation_secret_file: Option<PathBuf>,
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
    VerifiedAccount,
    ForeignAccount,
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
const MARKER: &str = "spitzli.invitation.";
static INVITATION_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const USERS: &str = "/v2/users";
const MAX_REMOVAL_PAGES: usize = 50;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
// Budget one HTTP timeout each for deactivation and DELETE (or recovery),
// plus at least two seconds for the bounded guard.
const MIN_FENCE_TIME: Duration = Duration::from_secs(12);
const INVITATION_TIMEOUT: Duration = Duration::from_secs(20);

enum Operation {
    Read,
    Write,
    TimedWrite(Instant),
}

#[derive(Clone)]
pub struct Directory {
    origin: Url,
    token: HeaderValue,
    client: Client,
    provision: bool,
    invitation_application_name: Option<String>,
    invitation_url_template: Option<String>,
    invitations: Option<Arc<DerivationKey>>,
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
        let invitations = match (
            config.invitation_application_name.is_some(),
            config.invitation_secret_file,
        ) {
            (false, None) => None,
            (true, Some(secret)) => Some(Arc::new(DerivationKey::open(&secret, &token)?)),
            _ => anyhow::bail!(
                "invitations require application name and invitation_secret_file together"
            ),
        };
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(REQUEST_TIMEOUT)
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
            invitations,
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
        operation: Operation,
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
        let write = !matches!(operation, Operation::Read);
        let transport_failure = || {
            if write {
                DirectoryError::Uncertain
            } else {
                DirectoryError::Unavailable
            }
        };
        // A ready future may keep running in the same poll past timeout_at.
        if let Operation::TimedWrite(deadline) = operation
            && Instant::now() >= deadline
        {
            return Err(DirectoryError::Uncertain);
        }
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
                Operation::Read,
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
        organization(&self.organization_record(external_id).await?)
    }

    async fn organization_record(&self, external_id: &str) -> Result<Value, DirectoryError> {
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
        let mut records = found.into_iter();
        match (records.next(), records.next()) {
            (None, _) => Err(DirectoryError::NotFound),
            (Some(item), None) if item["id"] == external_id => Ok(item),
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
            .request(Method::POST, path, Some(body), Operation::Read)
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
                Operation::Write,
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

    pub(crate) fn check_grpc_token(&self, token: &str) -> anyhow::Result<()> {
        if let Some(key) = &self.invitations {
            key.check_grpc_token(token)?;
        }
        Ok(())
    }

    pub fn can_invite(&self) -> bool {
        self.invitation_application_name.is_some()
    }

    /// Prepares an organization and its first account for an invitation key.
    ///
    /// Only the two keyed IDs identify our objects. Core persists the original
    /// inputs for retries. A signed marker detects inconsistent retries while
    /// visible, but is neither necessary nor sufficient to authorize deletion.
    pub async fn invite_account(
        &self,
        input: &InviteOrganizationAccountRequest,
    ) -> Result<OrganizationAccountInvitation, DirectoryError> {
        // Include queueing on the process mutex in the budget below Core's 30 s limit.
        let deadline = Instant::now() + INVITATION_TIMEOUT;
        match tokio::time::timeout_at(deadline, self.invite_until(input, deadline)).await {
            Ok(result) if Instant::now() < deadline => result,
            _ => Err(DirectoryError::Uncertain),
        }
    }

    async fn invite_until(
        &self,
        input: &InviteOrganizationAccountRequest,
        deadline: Instant,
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
        let derivation = self.invitations.as_ref().ok_or(DirectoryError::Forbidden)?;
        let organization_id = derivation.organization(issuer, key);
        let inputs = derivation.inputs(issuer, key, [name, email, given, family]);
        let subject = derivation.subject(issuer, key);
        let invitation = OrganizationAccountInvitation {
            external_organization_id: organization_id.clone(),
            subject: subject.clone(),
        };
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
            // ProtoJSON omits the default false for this scalar in Zitadel v4.
            match human["email"].get("isVerified") {
                None => Ok(false),
                Some(Value::Bool(value)) => Ok(*value),
                Some(_) => Err(DirectoryError::Uncertain),
            }
        };
        let email_query = || json!({"emailQuery":{"emailAddress":email,"method":"TEXT_QUERY_METHOD_EQUALS_IGNORE_CASE"}});
        let _serialized = INVITATION_LOCK.lock().await;
        let path = format!("{USERS}/{subject}");
        let mut account = match self
            .request(Method::GET, &path, None, Operation::Read)
            .await
        {
            Ok(found) => Some(found),
            Err(DirectoryError::NotFound) => None,
            Err(error) => return Err(error),
        };
        let organization = if account.is_some() {
            // The account can become visible before its organization.
            self.wait_for_organization(&organization_id).await
        } else {
            self.get(&organization_id).await
        };
        match organization {
            Ok(org) => {
                let marked = self
                    .has_marker(derivation, key, &organization_id, &inputs)
                    .await?;
                if !org.active
                    || org.name != name
                    || self
                        .others(members_query(&organization_id), &subject)
                        .await?
                {
                    return Err(DirectoryError::Uncertain);
                }
                if !marked {
                    // The marker visibility wait may have outlasted the user
                    // projection. Check the subject again before binding inputs.
                    account = match self
                        .request(Method::GET, &path, None, Operation::Read)
                        .await
                    {
                        Ok(found) => {
                            accepted(&found).map_err(|_| DirectoryError::Uncertain)?;
                            Some(found)
                        }
                        Err(DirectoryError::NotFound) if account.is_none() => None,
                        Err(DirectoryError::NotFound) => return Err(DirectoryError::Uncertain),
                        Err(error) => return Err(error),
                    };
                    self.mark(deadline, derivation, key, &organization_id, &inputs)
                        .await?;
                }
            }
            Err(DirectoryError::NotFound) => {
                if account.is_some() {
                    return Err(DirectoryError::Uncertain);
                }
                if self.others(email_query(), &subject).await? {
                    return Err(DirectoryError::Conflict);
                }
                let created = self
                    .request(
                        Method::POST,
                        "/v2/organizations",
                        Some(&json!({"organizationId":&organization_id,"name":name})),
                        Operation::TimedWrite(deadline),
                    )
                    .await;
                match created {
                    Ok(response) if response["organizationId"] == organization_id => {}
                    Ok(_) => return Err(DirectoryError::Uncertain),
                    Err(DirectoryError::Conflict) => {
                        // A previous attempt may have won while its ID was
                        // still hidden. Retry if that ID has appeared.
                        return Err(match self.wait_for_organization(&organization_id).await {
                            Ok(_) => DirectoryError::Uncertain,
                            Err(DirectoryError::NotFound) => DirectoryError::Conflict,
                            Err(error) => error,
                        });
                    }
                    Err(error) => return Err(error),
                }
                self.mark(deadline, derivation, key, &organization_id, &inputs)
                    .await?;
            }
            Err(error) => return Err(error),
        }
        if account.is_none() {
            // Absence may be a lagging projection of an accepted account.
            // A duplicate here must never trigger organization deletion.
            if self.others(email_query(), &subject).await? {
                return Err(DirectoryError::Conflict);
            }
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
                    Operation::TimedWrite(deadline),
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
                read = self
                    .request(Method::GET, &path, None, Operation::Read)
                    .await;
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
            account = Some(read?);
        }
        // Existing, newly created and recovered accounts share one decision.
        let verified = accepted(account.as_ref().ok_or(DirectoryError::Uncertain)?)?;
        // A duplicate may race account creation. Leave all cleanup to Core's
        // explicit remove operation, even when the account appears pending.
        if self.others(email_query(), &subject).await? {
            return Err(DirectoryError::Conflict);
        }
        if !verified && input.send_invitation {
            // Acceptance can still race the send after this last read.
            let latest = self
                .request(Method::GET, &path, None, Operation::Read)
                .await
                .map_err(|_| DirectoryError::Uncertain)?;
            if !accepted(&latest)? {
                let mut send = json!({"applicationName": application_name});
                if let Some(template) = &self.invitation_url_template {
                    send["urlTemplate"] = json!(template);
                }
                self.request(
                    Method::POST,
                    &format!("{path}/invite_code"),
                    Some(&json!({"sendCode": send})),
                    Operation::TimedWrite(deadline),
                )
                .await?;
            }
        }
        Ok(invitation)
    }

    async fn has_marker(
        &self,
        derivation: &DerivationKey,
        key: &str,
        id: &str,
        inputs: &str,
    ) -> Result<bool, DirectoryError> {
        for delay in [0, 100, 250, 500] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            if self.marker_pages(derivation, key, id, inputs).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn marker_pages(
        &self,
        derivation: &DerivationKey,
        key: &str,
        id: &str,
        inputs: &str,
    ) -> Result<bool, DirectoryError> {
        let path = format!("/v2/organizations/{id}/metadata/search");
        let mut offset = 0u64;
        let mut total = None;
        let mut matched = false;
        let mut seen = HashSet::new();
        loop {
            let query = json!({
                "pagination": {"offset": offset.to_string(), "limit": 100, "asc": true},
                "filters": [{"keyFilter": {"key": MARKER, "method": "TEXT_FILTER_METHOD_STARTS_WITH"}}]
            });
            let page = self
                .request(Method::POST, &path, Some(&query), Operation::Read)
                .await?;
            let pagination = page["pagination"]
                .as_object()
                .ok_or(DirectoryError::Protocol)?;
            let count = match pagination.get("totalResult") {
                None => 0,
                Some(value) => value
                    .as_u64()
                    .or_else(|| value.as_str()?.parse().ok())
                    .ok_or(DirectoryError::Protocol)?,
            };
            if total.replace(count).is_some_and(|old| old != count) {
                return Err(DirectoryError::Uncertain);
            }
            let entries = match page.get("metadata") {
                Some(Value::Array(entries)) => entries.as_slice(),
                None => &[],
                _ => return Err(DirectoryError::Protocol),
            };
            for entry in entries {
                let Some(metadata_key) = entry["key"].as_str().and_then(|k| k.strip_prefix(MARKER))
                else {
                    continue;
                };
                let Some(value) = entry["value"].as_str().and_then(|v| BASE64.decode(v).ok())
                else {
                    continue;
                };
                let Some(authenticated) = derivation.authenticated_inputs(key, id, &value) else {
                    continue;
                };
                if authenticated != inputs {
                    return Err(DirectoryError::Conflict);
                }
                if !seen.insert(metadata_key.to_owned()) {
                    return Err(DirectoryError::Uncertain);
                }
                matched = true;
            }
            offset += entries.len() as u64;
            if offset == count {
                return Ok(matched);
            }
            if entries.is_empty() || offset > count {
                return Err(DirectoryError::Uncertain);
            }
        }
    }

    async fn mark(
        &self,
        deadline: Instant,
        derivation: &DerivationKey,
        key: &str,
        id: &str,
        inputs: &str,
    ) -> Result<(), DirectoryError> {
        // Zitadel can hide reused metadata keys after deletion.
        self.request(
            Method::POST,
            &format!("/v2/organizations/{id}/metadata"),
            Some(&json!({"metadata":[{
                "key":format!("{MARKER}{}",uuid::Uuid::new_v4()),
                "value":BASE64.encode(derivation.marker(key,id,inputs)),
            }]})),
            Operation::TimedWrite(deadline),
        )
        .await
        .map_err(|error| match error {
            DirectoryError::NotFound => DirectoryError::Uncertain,
            error => error,
        })?;
        Ok(())
    }

    // Unlike members(), deletion must not silently filter malformed users or
    // assume a short page is the last one.
    async fn removal_users(
        &self,
        id: &str,
        subject: &str,
        allow_verified: bool,
    ) -> Result<HashSet<String>, DirectoryError> {
        let mut seen = HashSet::new();
        let mut expected = None;
        let mut protected = false;
        let mut foreign = false;
        for _ in 0..MAX_REMOVAL_PAGES {
            let query = json!({
                "query": {"offset": seen.len().to_string(), "limit": 100, "asc": true},
                "queries": [members_query(id)],
            });
            let response = self
                .request(Method::POST, USERS, Some(&query), Operation::Read)
                .await
                .map_err(|_| DirectoryError::Unavailable)?;
            let items = result_items(&response).map_err(|_| DirectoryError::Unavailable)?;
            let details = &response["details"];
            let total = match details.get("totalResult") {
                Some(Value::String(count)) => count
                    .parse::<usize>()
                    .map_err(|_| DirectoryError::Unavailable)?,
                // v4.21 omits both zero and the empty repeated field.
                None if response.get("result").is_none()
                    && seen.is_empty()
                    && details["timestamp"].as_str().is_some_and(|s| !s.is_empty()) =>
                {
                    0
                }
                _ => return Err(DirectoryError::Unavailable),
            };
            if expected
                .replace(total)
                .is_some_and(|previous| previous != total)
                || items.len() > total.saturating_sub(seen.len())
                || (items.is_empty() && seen.len() != total)
            {
                return Err(DirectoryError::Unavailable);
            }
            for user in items {
                // Foreign IDs never enter a URL. Custom IDs outside the
                // provider's own alphabet still block removal.
                let user_id = user["userId"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or(DirectoryError::Unavailable)?;
                if user["details"]["resourceOwner"] != id || !seen.insert(user_id.to_owned()) {
                    return Err(DirectoryError::Unavailable);
                }
                if user_id != subject || user.get("machine").is_some() {
                    foreign = true;
                } else {
                    protected = protected_invitee(user)?;
                }
            }
            if seen.len() == total {
                // A foreign account always takes precedence over staff approval.
                if foreign {
                    return Err(DirectoryError::ForeignAccount);
                }
                if protected && !allow_verified {
                    return Err(DirectoryError::VerifiedAccount);
                }
                return Ok(seen);
            }
        }
        Err(DirectoryError::Unavailable)
    }

    // Authentication methods include MFA. Also check the underlying links
    // and passkeys, including credentials not yet usable for login.
    async fn has_credentials(&self, subject: &str) -> Result<bool, DirectoryError> {
        let search = json!({"query":{"limit":1}});
        for (path, body, field) in [
            ("links/_search", Some(&search), "result"),
            ("passkeys/_search", Some(&search), "result"),
            ("authentication_methods", None, "authMethodTypes"),
        ] {
            let method = if body.is_some() {
                Method::POST
            } else {
                Method::GET
            };
            let response = self
                .request(
                    method,
                    &format!("{USERS}/{subject}/{path}"),
                    body,
                    Operation::Read,
                )
                .await
                .map_err(|_| DirectoryError::Unavailable)?;
            let details = &response["details"];
            match response.get(field) {
                Some(Value::Array(entries)) if !entries.is_empty() => return Ok(true),
                Some(Value::Array(_)) | None => {}
                _ => return Err(DirectoryError::Unavailable),
            }
            // ProtoJSON omits zero totals and empty repeated fields.
            if !details["timestamp"].as_str().is_some_and(|s| !s.is_empty())
                || details.get("totalResult").is_some_and(|v| v != "0")
            {
                return Err(DirectoryError::Unavailable);
            }
        }
        Ok(false)
    }

    async fn check_invitee(
        &self,
        id: &str,
        subject: &str,
        allow_verified: bool,
        listed: bool,
    ) -> Result<(), DirectoryError> {
        if listed && self.has_credentials(subject).await? && !allow_verified {
            return Err(DirectoryError::VerifiedAccount);
        }
        // The derived subject is known even if Core never received the invite result.
        match self
            .request(
                Method::GET,
                &format!("{USERS}/{subject}"),
                None,
                Operation::Read,
            )
            .await
        {
            Ok(response) => {
                let user = &response["user"];
                if user["userId"] != subject || user["details"]["resourceOwner"] != id {
                    return Err(DirectoryError::Unavailable);
                }
                if user.get("machine").is_some() {
                    return Err(DirectoryError::ForeignAccount);
                }
                if protected_invitee(user)? && !allow_verified {
                    return Err(DirectoryError::VerifiedAccount);
                }
                if !listed {
                    return Err(DirectoryError::Unavailable);
                }
            }
            Err(DirectoryError::NotFound) if !listed => {}
            _ => return Err(DirectoryError::Unavailable),
        }
        Ok(())
    }

    async fn recheck_removal(
        &self,
        id: &str,
        subject: &str,
        allow_verified: bool,
        previously_listed: bool,
    ) -> Result<(), DirectoryError> {
        let first = self.removal_users(id, subject, allow_verified).await?;
        tokio::time::sleep(Duration::from_millis(250)).await;
        if self.organization_record(id).await?["state"] != "ORGANIZATION_STATE_INACTIVE" {
            return Err(DirectoryError::Unavailable);
        }
        // In 4.21 GetUserByID triggers a best-effort projection update.
        // List again afterwards to catch other accounts made visible by it.
        self.check_invitee(id, subject, allow_verified, first.contains(subject))
            .await?;
        let last = self.removal_users(id, subject, allow_verified).await?;
        if first != last || first.contains(subject) != previously_listed {
            return Err(DirectoryError::Unavailable);
        }
        Ok(())
    }

    pub(crate) fn removal_organization_id(&self, key: &str) -> Result<String, DirectoryError> {
        let derivation = self.invitations.as_ref().ok_or(DirectoryError::Forbidden)?;
        if !invitation_key(key) {
            return Err(DirectoryError::Invalid);
        }
        Ok(derivation.organization(self.origin.as_str(), key))
    }

    pub async fn remove_account(
        &self,
        provisioning_key: &str,
        allow_verified_accounts: bool,
    ) -> Result<OrganizationAccountRemoval, DirectoryError> {
        self.remove_until(
            provisioning_key,
            allow_verified_accounts,
            Instant::now() + INVITATION_TIMEOUT,
        )
        .await
    }

    async fn remove_until(
        &self,
        provisioning_key: &str,
        allow_verified_accounts: bool,
        deadline: Instant,
    ) -> Result<OrganizationAccountRemoval, DirectoryError> {
        let derivation = self.invitations.as_ref().ok_or(DirectoryError::Forbidden)?;
        let id = self.removal_organization_id(provisioning_key)?;
        let subject = derivation.subject(self.origin.as_str(), provisioning_key);
        let _serialized = tokio::time::timeout_at(deadline, INVITATION_LOCK.lock())
            .await
            .map_err(|_| DirectoryError::Unavailable)?;
        let preflight = async {
            match self.wait_for_organization(&id).await {
                Err(DirectoryError::NotFound) => return Ok(None),
                // Never activate an organization disabled by someone else.
                Ok(org) if !org.active => return Err(DirectoryError::Uncertain),
                Ok(_) => {}
                Err(error) => return Err(error),
            }
            let users = self
                .removal_users(&id, &subject, allow_verified_accounts)
                .await?;
            let listed = users.contains(&subject);
            self.check_invitee(&id, &subject, allow_verified_accounts, listed)
                .await?;
            Ok(Some(listed))
        };
        let present = tokio::time::timeout_at(deadline, preflight)
            .await
            .map_err(|_| DirectoryError::Unavailable)??;
        if let Some(listed) = present {
            if deadline.saturating_duration_since(Instant::now()) < MIN_FENCE_TIME {
                return Err(DirectoryError::Unavailable);
            }
            tokio::time::timeout_at(
                deadline,
                self.fenced_delete(&id, &subject, allow_verified_accounts, listed, deadline),
            )
            .await
            .map_err(|_| {
                tracing::error!(
                    organization_id = id,
                    "Zitadel removal timed out after starting deactivation"
                );
                DirectoryError::Uncertain
            })??;
        }
        let removed = present.is_some();
        Ok(OrganizationAccountRemoval {
            external_organization_id: id,
            removed,
        })
    }

    async fn fenced_delete(
        &self,
        id: &str,
        subject: &str,
        allow_verified: bool,
        listed: bool,
        deadline: Instant,
    ) -> Result<(), DirectoryError> {
        let set_active = async |active: bool| {
            let action = if active { "activate" } else { "deactivate" };
            let response = self
                .request(
                    Method::POST,
                    &format!("/v2/organizations/{id}/{action}"),
                    None,
                    Operation::TimedWrite(deadline),
                )
                .await?;
            if !response["changeDate"]
                .as_str()
                .is_some_and(|date| !date.is_empty())
            {
                return Err(DirectoryError::Uncertain);
            }
            Ok(())
        };
        set_active(false)
            .await
            .map_err(|_| DirectoryError::Uncertain)?;

        let cutoff = deadline - REQUEST_TIMEOUT;
        let guard = tokio::time::timeout_at(
            cutoff,
            self.recheck_removal(id, subject, allow_verified, listed),
        )
        .await;
        let refusal = match guard {
            Ok(Ok(())) if Instant::now() < cutoff => {
                match self.delete_organization(id, deadline).await {
                    // Never race an in-flight or unconfirmed DELETE with activation.
                    result @ (Ok(()) | Err(DirectoryError::Uncertain)) => return result,
                    Err(error) => error,
                }
            }
            Ok(Err(error @ (DirectoryError::VerifiedAccount | DirectoryError::ForeignAccount))) => {
                error
            }
            // Only preflight failures can carry the definite no-write reason.
            _ => DirectoryError::Uncertain,
        };
        if let Err(error) = set_active(true).await {
            tracing::error!(
                organization_id = id,
                ?error,
                ?refusal,
                "Failed to reactivate Zitadel organization after removal stopped"
            );
            return Err(DirectoryError::Uncertain);
        }
        Err(refusal)
    }

    async fn wait_for_organization(
        &self,
        id: &str,
    ) -> Result<ExternalOrganization, DirectoryError> {
        for delay in [0, 100, 250, 500] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            match self.get(id).await {
                Err(DirectoryError::NotFound) => continue,
                result => return result,
            }
        }
        Err(DirectoryError::NotFound)
    }

    async fn delete_organization(&self, id: &str, deadline: Instant) -> Result<(), DirectoryError> {
        self.request(
            Method::DELETE,
            &format!("/v2/organizations/{id}"),
            None,
            Operation::TimedWrite(deadline),
        )
        .await
        .map_err(|error| match error {
            DirectoryError::NotFound => DirectoryError::Uncertain,
            error => error,
        })?;
        for delay in [0, 100, 250, 500] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            if self.get(id).await == Err(DirectoryError::NotFound) {
                return Ok(());
            }
        }
        Err(DirectoryError::Uncertain)
    }

    pub async fn account(&self, subject: &str) -> Result<DirectoryMember, DirectoryError> {
        if !safe_id(subject) {
            return Err(DirectoryError::Invalid);
        }
        let response = self
            .request(
                Method::GET,
                &format!("/v2/users/{subject}"),
                None,
                Operation::Read,
            )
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
                Operation::Read,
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
    let secret = private_secret(path)?;
    let mut token = HeaderValue::from_str(&format!("Bearer {}", secret.as_str()))?;
    token.set_sensitive(true);
    Ok(token)
}

fn private_secret(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o077 == 0,
        "provider credential file must be private and owned by the service user"
    );
    let mut secret = Zeroizing::new(String::with_capacity(4097));
    file.take(4097).read_to_string(&mut secret)?;
    let len = secret.trim_end_matches(['\r', '\n']).len();
    secret.truncate(len);
    anyhow::ensure!(
        (32..=4096).contains(&secret.len()) && secret.bytes().all(|b| b.is_ascii_graphic()),
        "invalid provider credential"
    );
    Ok(secret)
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

fn protected_invitee(user: &Value) -> Result<bool, DirectoryError> {
    let human = &user["human"];
    let email = &human["email"];
    if !email["email"].as_str().is_some_and(|s| !s.is_empty())
        || human.get("phone").is_some_and(|phone| !phone.is_object())
    {
        return Err(DirectoryError::Unavailable);
    }
    // ProtoJSON omits false. Even a pending invitation is ACTIVE.
    let verified = |contact: &Value| match contact.get("isVerified") {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err(DirectoryError::Unavailable),
    };
    let email_verified = verified(email)?;
    let phone_verified = verified(&human["phone"])?;
    Ok(email_verified || phone_verified || human.get("passwordChanged").is_some())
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
    numeric_id(lead, &digest)
}

fn numeric_id(lead: char, digest: &[u8]) -> String {
    let mut number = [0u8; 16];
    number[4..].copy_from_slice(&digest[..12]);
    format!("{lead}{}", u128::from_be_bytes(number))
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

    fn open(origin: &Url, name: Option<&str>, template: Option<&str>) -> anyhow::Result<Directory> {
        let token = tempfile::NamedTempFile::new()?;
        std::fs::write(token.path(), "fixture-token-fixture-token-fixture-token")?;
        let secret = tempfile::NamedTempFile::new()?;
        std::fs::write(secret.path(), "fixture-key-fixture-key-fixture-key")?;
        Directory::open(
            origin.clone(),
            DirectoryConfig {
                token_file: token.path().into(),
                allow_provisioning: true,
                invitation_application_name: name.map(Into::into),
                invitation_url_template: template.map(Into::into),
                invitation_secret_file: name.map(|_| secret.path().into()),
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
        let directory = open(origin, Some("App"), None).unwrap();
        let derivation = directory.invitations.unwrap();
        OrganizationAccountInvitation {
            external_organization_id: derivation.organization(origin.as_str(), key),
            subject: derivation.subject(origin.as_str(), key),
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
        let ids = derived(&Url::parse(issuer).unwrap(), KEY);
        let organization = ids.external_organization_id;
        let account = ids.subject;
        assert_ne!(
            organization,
            derived_id('8', INVITED_ORGANIZATION, issuer, KEY)
        );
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
        inactive: HashSet<String>,
        calls: Vec<&'static str>,
        on_deactivate: Option<fn(&mut Mock)>,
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
        verified_on_create: bool,
        verify_on_search: bool,
        pages: VecDeque<(usize, Value)>,
        credential: Option<&'static str>,
        /// Metadata keys of deleted organizations. Zitadel v4.21 keeps such a
        /// key hidden when an organization with the same ID writes it again.
        stale: HashSet<(String, String)>,
    }

    impl Mock {
        fn fault(&mut self, operation: &'static str) -> Result<bool, Status> {
            self.calls.push(operation);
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
        let state = if mock.inactive.contains(id) {
            "ORGANIZATION_STATE_INACTIVE"
        } else {
            "ORGANIZATION_STATE_ACTIVE"
        };
        Json(match mock.organizations.get(id).filter(|_| visible) {
            Some(name) => json!({"details":{},"result":[
                {"id":id,"name":name,"state":state}]}),
            None => json!({"details":{}}),
        })
    }

    async fn create_organization(State(mock): Shared, Json(body): Json<Value>) -> Reply {
        let id = body["organizationId"].as_str().unwrap().to_owned();
        let name = body["name"].as_str().unwrap().to_owned();
        let lost = {
            let mut mock = mock.lock().unwrap();
            let lost = mock.fault("organization")?;
            if mock.organizations.contains_key(&id)
                || mock.organizations.values().any(|n| *n == name)
            {
                return Err(Status::CONFLICT);
            }
            let lag = mock.lag;
            mock.hidden.insert(id.clone(), lag);
            mock.organizations.insert(id.clone(), name);
            lost
        };
        if lost {
            // Commit before stalling the response past the client timeout.
            return std::future::pending().await;
        }
        Ok(Json(json!({"organizationId": id})))
    }

    async fn deactivate(State(mock): Shared, Route(id): Route<String>) -> Reply {
        let mut mock = mock.lock().unwrap();
        let lost = mock.fault("deactivate")?;
        assert!(mock.inactive.insert(id));
        if let Some(change) = mock.on_deactivate.take() {
            change(&mut mock);
        }
        answer(lost, json!({"changeDate":"2026-01-01T00:00:00Z"}))
    }

    async fn activate(State(mock): Shared, Route(id): Route<String>) -> Reply {
        let mut mock = mock.lock().unwrap();
        let lost = mock.fault("activate")?;
        assert!(mock.inactive.remove(&id));
        answer(lost, json!({"changeDate":"2026-01-01T00:00:00Z"}))
    }

    async fn delete_organization(State(mock): Shared, Route(id): Route<String>) -> Reply {
        let mut mock = mock.lock().unwrap();
        let lost = mock.fault("delete")?;
        assert!(mock.inactive.remove(&id));
        mock.organizations.remove(&id).ok_or(Status::NOT_FOUND)?;
        for key in mock.metadata.remove(&id).unwrap_or_default().into_keys() {
            mock.stale.insert((id.clone(), key));
        }
        mock.users
            .retain(|_, user| user["details"]["resourceOwner"] != id);
        answer(lost, json!({}))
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
        let mut entries: Vec<_> = mock
            .metadata
            .get(&id)
            .filter(|_| visible)
            .into_iter()
            .flatten()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| json!({"key":key,"value":value}))
            .collect();
        entries.sort_by_key(|e| e["key"].as_str().unwrap().to_string());
        let offset: usize = body["pagination"]["offset"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let mut reply =
            json!({"pagination":{"appliedLimit":"1","totalResult":entries.len().to_string()}});
        let entries: Vec<_> = entries.into_iter().skip(offset).take(1).collect();
        if !entries.is_empty() {
            reply["metadata"] = json!(entries);
        }
        Json(reply)
    }

    async fn search_users(State(mock): Shared, Json(body): Json<Value>) -> Reply {
        let query = &body["queries"][0];
        let mut mock = mock.lock().unwrap();
        mock.fault("users")?;
        if let Some((offset, page)) = mock.pages.pop_front() {
            assert_eq!(body["query"]["offset"], offset.to_string());
            return Ok(Json(page));
        }
        if mock.verify_on_search && query.get("emailQuery").is_some() {
            for user in mock.users.values_mut() {
                user["human"]["email"]["isVerified"] = json!(true);
            }
        }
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
        Ok(Json(reply))
    }

    async fn credentials(
        State(mock): Shared,
        axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    ) -> Reply {
        let mut mock = mock.lock().unwrap();
        mock.fault("credentials")?;
        let mut reply = json!({"details":{"timestamp":"2026-01-01T00:00:00Z"}});
        if mock
            .credential
            .is_some_and(|path| uri.path().ends_with(path))
        {
            reply["details"]["totalResult"] = json!("1");
            if uri.path().ends_with("authentication_methods") {
                reply["authMethodTypes"] = json!(["AUTHENTICATION_METHOD_TYPE_TOTP"]);
            } else {
                reply["result"] = json!([{}]);
            }
        }
        Ok(Json(reply))
    }

    async fn user(State(mock): Shared, Route(id): Route<String>) -> Reply {
        let mut mock = mock.lock().unwrap();
        mock.fault("user")?;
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
        if mock.verified_on_create {
            mock.users.get_mut(&id).unwrap()["human"]["email"]["isVerified"] = json!(true);
        }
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
            .route("/v2/organizations/{id}/deactivate", post(deactivate))
            .route("/v2/organizations/{id}/activate", post(activate))
            .route("/v2/organizations/{id}/metadata", post(set_metadata))
            .route(
                "/v2/organizations/{id}/metadata/search",
                post(search_metadata),
            )
            .route("/v2/users", post(search_users))
            .route("/v2/users/new", post(create_user))
            .route("/v2/users/{id}", get(user).delete(delete_user))
            .route("/v2/users/{id}/invite_code", post(invite_code))
            .route("/v2/users/{id}/links/_search", post(credentials))
            .route("/v2/users/{id}/passkeys/_search", post(credentials))
            .route("/v2/users/{id}/authentication_methods", get(credentials))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let directory = open(&origin, Some("Spitzli Cloud"), Some(TEMPLATE)).unwrap();
        (state, origin, directory)
    }

    #[tokio::test]
    async fn invitation_deadline_includes_lock_wait() {
        let (state, _, directory) = zitadel().await;
        let _guard = INVITATION_LOCK.lock().await;
        tokio::time::pause();
        let start = Instant::now();
        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(21),
                directory.invite_account(&invite(KEY))
            )
            .await
            .expect("invitation must time out while queued"),
            Err(DirectoryError::Uncertain)
        );
        // Tokio rounds timers up to the next millisecond.
        assert_eq!(start.elapsed().as_secs(), 20);
        assert!(state.lock().unwrap().organizations.is_empty());
    }

    #[tokio::test]
    async fn expired_invitation_cannot_create_or_send_a_code() {
        let (state, _, directory) = zitadel().await;
        let mut request = invite(KEY);
        assert_eq!(
            directory.invite_until(&request, Instant::now()).await,
            Err(DirectoryError::Uncertain)
        );
        assert!(state.lock().unwrap().organizations.is_empty());
        request.send_invitation = false;
        directory.invite_account(&request).await.unwrap();
        request.send_invitation = true;
        assert_eq!(
            directory.invite_until(&request, Instant::now()).await,
            Err(DirectoryError::Uncertain)
        );
        assert!(state.lock().unwrap().codes.is_empty());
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
        }
        assert_eq!(directory.invite_account(&request).await, Ok(first.clone()));
        state.lock().unwrap().add_user("later", "elsewhere", EMAIL);
        assert_eq!(
            directory.invite_account(&request).await,
            Err(DirectoryError::Conflict)
        );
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
    async fn duplicate_email_never_triggers_cleanup() {
        let (state, origin, directory) = zitadel().await;
        state.lock().unwrap().rival = true;
        for _ in 0..2 {
            assert_eq!(
                directory.invite_account(&invite(KEY)).await,
                Err(DirectoryError::Conflict)
            );
            let mock = state.lock().unwrap();
            assert_eq!(mock.creates, 1);
            assert!(mock.users.contains_key("rival"));
            assert!(mock.users.contains_key(&derived(&origin, KEY).subject));
            assert_eq!(mock.organizations.len(), 1);
            assert!(mock.codes.is_empty());
        }
        assert!(directory.remove_account(KEY, false).await.unwrap().removed);
        assert_eq!(
            state.lock().unwrap().users.keys().collect::<Vec<_>>(),
            ["rival"]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_invitations_create_one_account() {
        // Separate directory instances in this process share one mutex.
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

        // The same lock also serializes different keys across instances.
        let mut calls = tokio::task::JoinSet::new();
        for index in 6..12 {
            let directory = if index % 2 == 0 { &directory } else { &other }.clone();
            calls.spawn(async move { directory.invite_account(&tenant(index)).await });
        }
        let results = calls.join_all().await;
        let invited = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(invited, 1);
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

        // The write committed, but the client timed out. Resume after restart.
        let (state, origin, mut directory) = zitadel().await;
        directory.client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(300))
            .build()
            .unwrap();
        state.lock().unwrap().fail("organization", Fault::Lose);
        assert_eq!(
            directory.invite_account(&request).await,
            Err(DirectoryError::Uncertain)
        );
        assert!(state.lock().unwrap().metadata.is_empty());
        let restarted = open(&origin, Some("App"), None).unwrap();
        assert_eq!(
            restarted.invite_account(&request).await,
            Ok(derived(&origin, KEY))
        );
        assert_eq!(state.lock().unwrap().creates, 1);

        // A missing marker can be repaired on an empty organization.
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
        let removal = directory.remove_account(KEY, false).await.unwrap();
        assert!(removal.removed);
        assert_eq!(
            removal.external_organization_id,
            derived(&origin, KEY).external_organization_id
        );
        assert!(state.lock().unwrap().organizations.is_empty());

        // A hidden subject could be verified. Leave the organization intact.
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
        assert_eq!(mock.organizations.len(), 1);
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
        // instead of reporting it absent on the first negative projection.
        let (state, _, directory) = zitadel().await;
        state.lock().unwrap().lag = 1;
        directory.invite_account(&invite(KEY)).await.unwrap();
        assert!(directory.remove_account(KEY, false).await.unwrap().removed);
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
    async fn unverified_colleague_on_later_page_blocks_even_staff_removal() {
        let (state, _, directory) = zitadel().await;
        let invitee = directory.invite_account(&invite(KEY)).await.unwrap();
        let id = &invitee.external_organization_id;
        {
            let mut mock = state.lock().unwrap();
            mock.add_user("colleague@example.test", id, "other@example.test");
            mock.users.get_mut(&invitee.subject).unwrap()["human"]["email"]["isVerified"] =
                json!(true);
            let first = mock.users[&invitee.subject].clone();
            let second = mock.users["colleague@example.test"].clone();
            mock.pages.extend([
                (0, json!({"details":{"totalResult":"2"},"result":[first]})),
                (1, json!({"details":{"totalResult":"2"},"result":[second]})),
            ]);
        }
        assert_eq!(
            directory.remove_account(KEY, false).await,
            Err(DirectoryError::ForeignAccount)
        );
        {
            let mock = state.lock().unwrap();
            assert!(mock.pages.is_empty());
            assert!(mock.organizations.contains_key(id));
            assert_eq!(mock.users.len(), 2);
            assert!(mock.marked(id));
        }
        assert_eq!(
            directory.remove_account(KEY, true).await,
            Err(DirectoryError::ForeignAccount)
        );
        let mock = state.lock().unwrap();
        assert_eq!(mock.users.len(), 2);
    }

    #[tokio::test]
    async fn removal_checks_again_while_inactive_then_deletes() {
        let (state, _, directory) = zitadel().await;
        directory.invite_account(&invite(KEY)).await.unwrap();
        state.lock().unwrap().calls.clear();
        assert!(directory.remove_account(KEY, false).await.unwrap().removed);
        assert_eq!(
            state.lock().unwrap().calls,
            [
                "users",
                "credentials",
                "credentials",
                "credentials",
                "user",
                "deactivate",
                "users",
                "credentials",
                "credentials",
                "credentials",
                "user",
                "users",
                "delete"
            ]
        );
    }

    #[tokio::test]
    async fn short_removal_budget_never_writes() {
        let (state, _, directory) = zitadel().await;
        directory.invite_account(&invite(KEY)).await.unwrap();
        state.lock().unwrap().calls.clear();
        assert_eq!(
            directory
                .remove_until(KEY, false, Instant::now() + Duration::from_secs(10))
                .await,
            Err(DirectoryError::Unavailable)
        );
        assert!(!state.lock().unwrap().calls.contains(&"deactivate"));
        let _guard = INVITATION_LOCK.lock().await;
        tokio::time::pause();
        assert_eq!(
            directory.remove_account(KEY, false).await,
            Err(DirectoryError::Unavailable)
        );
        assert!(!state.lock().unwrap().calls.contains(&"deactivate"));
    }

    fn verify_invitee(mock: &mut Mock) {
        mock.users.values_mut().next().unwrap()["human"]["email"]["isVerified"] = json!(true);
    }

    #[tokio::test]
    async fn late_verification_restores_before_refusal_unless_overridden() {
        for allow in [false, true] {
            let (state, _, directory) = zitadel().await;
            directory.invite_account(&invite(KEY)).await.unwrap();
            state.lock().unwrap().on_deactivate = Some(verify_invitee);
            let result = directory.remove_account(KEY, allow).await;
            let mock = state.lock().unwrap();
            if allow {
                assert!(result.unwrap().removed);
            } else {
                assert_eq!(result, Err(DirectoryError::VerifiedAccount));
                assert!(mock.calls.ends_with(&["deactivate", "users", "activate"]));
                assert_eq!(mock.users.len(), 1);
            }
            assert!(mock.inactive.is_empty());
        }
    }

    #[tokio::test]
    async fn failed_reactivation_is_uncertain_and_retry_leaves_inactive_org_alone() {
        let (state, _, directory) = zitadel().await;
        directory.invite_account(&invite(KEY)).await.unwrap();
        {
            let mut mock = state.lock().unwrap();
            mock.on_deactivate = Some(verify_invitee);
            mock.fail("activate", Fault::Refuse(Status::FORBIDDEN));
        }
        for allow in [false, true] {
            assert_eq!(
                directory.remove_account(KEY, allow).await,
                Err(DirectoryError::Uncertain)
            );
        }
        let mock = state.lock().unwrap();
        assert!(mock.calls.ends_with(&["deactivate", "users", "activate"]));
        assert_eq!(mock.inactive.len(), 1);
        assert_eq!(mock.users.len(), 1);
    }

    #[tokio::test]
    async fn recheck_cutoff_reserves_time_for_activation() {
        let (state, _, directory) = zitadel().await;
        let invitee = directory.invite_account(&invite(KEY)).await.unwrap();
        let deadline = Instant::now() + REQUEST_TIMEOUT + Duration::from_millis(100);
        assert_eq!(
            directory
                .fenced_delete(
                    &invitee.external_organization_id,
                    &invitee.subject,
                    false,
                    true,
                    deadline
                )
                .await,
            Err(DirectoryError::Uncertain)
        );
        let mock = state.lock().unwrap();
        assert!(mock.calls.ends_with(&["activate"]));
        assert!(mock.inactive.is_empty());
        assert!(!mock.calls.contains(&"delete"));
    }

    #[tokio::test]
    async fn failed_recheck_restores_without_reporting_no_write() {
        let (state, _, directory) = zitadel().await;
        directory.invite_account(&invite(KEY)).await.unwrap();
        state.lock().unwrap().on_deactivate =
            Some(|mock| mock.fail("credentials", Fault::Refuse(Status::FORBIDDEN)));
        assert_eq!(
            directory.remove_account(KEY, true).await,
            Err(DirectoryError::Uncertain)
        );
        let mock = state.lock().unwrap();
        assert!(mock.calls.ends_with(&["credentials", "activate"]));
        assert!(mock.inactive.is_empty());
    }

    #[tokio::test]
    async fn lost_deactivation_never_deletes_or_blindly_activates() {
        let (state, _, directory) = zitadel().await;
        directory.invite_account(&invite(KEY)).await.unwrap();
        state.lock().unwrap().fail("deactivate", Fault::Lose);
        assert_eq!(
            directory.remove_account(KEY, false).await,
            Err(DirectoryError::Uncertain)
        );
        assert!(state.lock().unwrap().calls.ends_with(&["deactivate"]));
    }

    #[tokio::test]
    async fn rejected_delete_restores_organization() {
        let (state, _, directory) = zitadel().await;
        directory.invite_account(&invite(KEY)).await.unwrap();
        state
            .lock()
            .unwrap()
            .fail("delete", Fault::Refuse(Status::FORBIDDEN));
        assert_eq!(
            directory.remove_account(KEY, false).await,
            Err(DirectoryError::Forbidden)
        );
        let mock = state.lock().unwrap();
        assert!(mock.calls.ends_with(&["delete", "activate"]));
        assert!(mock.inactive.is_empty());
    }

    #[tokio::test]
    async fn machine_joining_between_scans_blocks_staff_removal() {
        let (state, _, directory) = zitadel().await;
        let invitee = directory.invite_account(&invite(KEY)).await.unwrap();
        {
            let mut mock = state.lock().unwrap();
            let first = mock.users[&invitee.subject].clone();
            // The preflight and first inactive scan both miss the machine.
            let page = (0, json!({"details":{"totalResult":"1"},"result":[first]}));
            mock.pages.extend([page.clone(), page]);
            mock.users.insert("machine".into(), json!({
                "userId":"machine","details":{"resourceOwner":invitee.external_organization_id},"machine":{}
            }));
        }
        for allow in [true, false] {
            assert_eq!(
                directory.remove_account(KEY, allow).await,
                Err(DirectoryError::ForeignAccount)
            );
        }
        let mock = state.lock().unwrap();
        assert_eq!(mock.users.len(), 2);
        assert!(
            mock.calls
                .windows(3)
                .any(|w| w == ["user", "users", "activate"])
        );
        assert!(mock.inactive.is_empty());
        assert!(
            mock.organizations
                .contains_key(&invitee.external_organization_id)
        );
    }

    #[tokio::test]
    async fn changing_total_or_more_than_fifty_pages_fails_closed() {
        let (state, _, directory) = zitadel().await;
        let invitee = directory.invite_account(&invite(KEY)).await.unwrap();
        let page = |i: usize, total: usize| {
            (
                i,
                json!({
                    "details":{"totalResult":total.to_string()},
                    "result":[{"userId":format!("u{i}"),"details":{"resourceOwner":invitee.external_organization_id},"machine":{}}]
                }),
            )
        };
        state.lock().unwrap().pages.extend([page(0, 2), page(1, 3)]);
        assert_eq!(
            directory.remove_account(KEY, true).await,
            Err(DirectoryError::Unavailable)
        );
        state
            .lock()
            .unwrap()
            .pages
            .extend((0..51).map(|i| page(i, 51)));
        assert_eq!(
            directory.remove_account(KEY, true).await,
            Err(DirectoryError::Unavailable)
        );
        let mock = state.lock().unwrap();
        assert_eq!(mock.pages.len(), 1);
        assert!(mock.users.contains_key(&invitee.subject));
    }

    #[tokio::test]
    async fn failed_subject_or_credential_read_blocks_staff_removal() {
        let (state, _, directory) = zitadel().await;
        let invitee = directory.invite_account(&invite(KEY)).await.unwrap();
        for operation in ["user", "credentials"] {
            state
                .lock()
                .unwrap()
                .fail(operation, Fault::Refuse(Status::FORBIDDEN));
            assert_eq!(
                directory.remove_account(KEY, true).await,
                Err(DirectoryError::Unavailable)
            );
        }
        assert!(state.lock().unwrap().users.contains_key(&invitee.subject));
    }

    #[tokio::test]
    async fn phone_idp_passkey_and_mfa_protect_the_invitee() {
        let (state, _, directory) = zitadel().await;
        let invitee = directory.invite_account(&invite(KEY)).await.unwrap();
        for path in [
            "links/_search",
            "passkeys/_search",
            "authentication_methods",
        ] {
            state.lock().unwrap().credential = Some(path);
            assert_eq!(
                directory.remove_account(KEY, false).await,
                Err(DirectoryError::VerifiedAccount)
            );
        }
        {
            let mut mock = state.lock().unwrap();
            mock.credential = None;
            mock.users.get_mut(&invitee.subject).unwrap()["human"]["phone"] =
                json!({"isVerified":true});
        }
        assert_eq!(
            directory.remove_account(KEY, false).await,
            Err(DirectoryError::VerifiedAccount)
        );
        assert!(directory.remove_account(KEY, true).await.unwrap().removed);
    }

    #[tokio::test]
    async fn removal_rechecks_sign_up_even_with_unverified_email() {
        let (state, _, directory) = zitadel().await;
        let invitee = directory.invite_account(&invite(KEY)).await.unwrap();
        {
            let mut mock = state.lock().unwrap();
            let first = mock.users[&invitee.subject].clone();
            mock.pages
                .push_back((0, json!({"details":{"totalResult":"1"},"result":[first]})));
            mock.users.get_mut(&invitee.subject).unwrap()["human"]["passwordChanged"] =
                json!("2026-01-01T00:00:00Z");
        }
        assert_eq!(
            directory.remove_account(KEY, false).await,
            Err(DirectoryError::VerifiedAccount)
        );
        assert_eq!(state.lock().unwrap().users.len(), 1);
    }

    #[tokio::test]
    async fn stale_listing_cannot_hide_a_verified_derived_subject() {
        let (state, _, directory) = zitadel().await;
        let invitee = directory.invite_account(&invite(KEY)).await.unwrap();
        {
            let mut mock = state.lock().unwrap();
            let empty = json!({"details":{"timestamp":"2026-01-01T00:00:00Z"}});
            mock.pages.extend([(0, empty.clone()), (0, empty)]);
            mock.users.get_mut(&invitee.subject).unwrap()["human"]["email"]["isVerified"] =
                json!(true);
        }
        assert_eq!(
            directory.remove_account(KEY, false).await,
            Err(DirectoryError::VerifiedAccount)
        );
        assert!(state.lock().unwrap().users.contains_key(&invitee.subject));
    }

    #[tokio::test]
    async fn failed_or_incomplete_listing_never_authorizes_removal() {
        let (state, _, directory) = zitadel().await;
        let invitee = directory.invite_account(&invite(KEY)).await.unwrap();
        let user = state.lock().unwrap().users[&invitee.subject].clone();
        for allow in [false, true] {
            state
                .lock()
                .unwrap()
                .fail("users", Fault::Refuse(Status::FORBIDDEN));
            assert_eq!(
                directory.remove_account(KEY, allow).await,
                Err(DirectoryError::Unavailable)
            );
            for page in [
                json!({}),
                json!({"details":{"totalResult":"2"}}),
                json!({"details":{"totalResult":"2"},"result":[user,user]}),
                json!({"details":{"totalResult":"1"},"result":[{}]}),
            ] {
                state.lock().unwrap().pages.push_back((0, page));
                assert_eq!(
                    directory.remove_account(KEY, allow).await,
                    Err(DirectoryError::Unavailable)
                );
            }
        }
        let mock = state.lock().unwrap();
        assert!(
            mock.organizations
                .contains_key(&invitee.external_organization_id)
        );
        assert!(mock.users.contains_key(&invitee.subject));
    }

    #[tokio::test]
    async fn removal_requires_invitation_provenance() {
        let (state, origin, directory) = zitadel().await;

        // Ordinary provisioning lives in another namespace.
        let staff = directory.ensure("spitzli-staff", "Staff").await.unwrap();
        assert!(staff.external_id.starts_with('9'));
        assert_eq!(
            directory.remove_account("spitzli-staff", false).await,
            Err(DirectoryError::Invalid)
        );
        for key in [KEY, "customer-invite-1"] {
            assert_eq!(
                directory.ensure(key, "Tenant").await,
                Err(DirectoryError::Invalid)
            );
        }
        assert_eq!(
            open(&origin, None, None)
                .unwrap()
                .remove_account(KEY, false)
                .await,
            Err(DirectoryError::Forbidden)
        );

        // An interrupted create with no marker is removable by ID alone.
        state
            .lock()
            .unwrap()
            .fail("marker", Fault::Refuse(Status::SERVICE_UNAVAILABLE));
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Uncertain)
        );
        assert!(directory.remove_account(KEY, false).await.unwrap().removed);

        let tenant = InviteOrganizationAccountRequest {
            organization_name: "Tenant".into(),
            ..invite("customer-invite-tenant")
        };
        let invited = directory.invite_account(&tenant).await.unwrap();
        let removal = directory
            .remove_account("customer-invite-tenant", false)
            .await
            .unwrap();
        assert!(removal.removed);
        assert_eq!(
            removal.external_organization_id,
            invited.external_organization_id
        );
        assert!(
            !directory
                .remove_account("customer-invite-tenant", false)
                .await
                .unwrap()
                .removed
        );
        // The same key again reuses the IDs and must be removable again.
        assert_eq!(directory.invite_account(&tenant).await, Ok(invited));
        assert!(
            directory
                .remove_account("customer-invite-tenant", false)
                .await
                .unwrap()
                .removed
        );

        let mock = state.lock().unwrap();
        assert_eq!(
            mock.organizations.keys().collect::<Vec<_>>(),
            [&staff.external_id]
        );
        assert!(mock.users.is_empty());
    }

    #[test]
    fn invitation_credentials_are_required_private_and_separate_from_the_pat() {
        let secret = tempfile::NamedTempFile::new().unwrap();
        let token = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token.path(), "a".repeat(32)).unwrap();
        let load = |secret_file: Option<PathBuf>| {
            Directory::open(
                Url::parse("https://example.test/").unwrap(),
                DirectoryConfig {
                    token_file: token.path().into(),
                    allow_provisioning: true,
                    invitation_application_name: Some("App".into()),
                    invitation_url_template: None,
                    invitation_secret_file: secret_file,
                },
            )
        };
        assert!(load(None).is_err());
        assert!(load(Some(token.path().into())).is_err());
        let configured = || load(Some(secret.path().into()));
        std::fs::write(secret.path(), "b".repeat(31)).unwrap();
        assert!(configured().is_err());
        std::fs::write(secret.path(), "b".repeat(32)).unwrap();
        let directory = configured().unwrap();
        assert!(directory.check_grpc_token(&"b".repeat(32)).is_err());
        assert!(directory.check_grpc_token(&"c".repeat(32)).is_ok());
        let first = directory.invitations.unwrap();
        std::fs::write(secret.path(), "c".repeat(32)).unwrap();
        let second = configured().unwrap().invitations.unwrap();
        assert_ne!(
            first.organization("issuer", KEY),
            second.organization("issuer", KEY)
        );
        assert_ne!(first.subject("issuer", KEY), second.subject("issuer", KEY));
        assert_ne!(
            first.subject("issuer", KEY),
            first.subject("issuer", "customer-invite-other")
        );
        std::fs::set_permissions(secret.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(configured().is_err());
    }

    #[tokio::test]
    async fn restart_repairs_invisible_markers() {
        for fault in [Fault::Lose, Fault::Refuse(Status::SERVICE_UNAVAILABLE)] {
            let (state, origin, directory) = zitadel().await;
            state.lock().unwrap().fail("marker", fault);
            assert_eq!(
                directory.invite_account(&invite(KEY)).await,
                Err(DirectoryError::Uncertain)
            );
            let id = derived(&origin, KEY).external_organization_id;
            state
                .lock()
                .unwrap()
                .hidden
                .insert(format!("marker:{id}"), 100);
            let restarted = open(&origin, Some("App"), None).unwrap();
            assert_eq!(state.lock().unwrap().creates, 0);
            restarted.invite_account(&invite(KEY)).await.unwrap();
            let mock = state.lock().unwrap();
            assert_eq!(mock.creates, 1);
            for key in mock.metadata[&id].keys() {
                let uuid = uuid::Uuid::parse_str(key.strip_prefix(MARKER).unwrap()).unwrap();
                assert_eq!(uuid.get_version_num(), 4);
            }
        }
    }

    #[tokio::test]
    async fn recovered_or_just_verified_accounts_are_never_withdrawn_or_reinvited() {
        for lost in [false, true] {
            for rival in [false, true] {
                for during_search in [false, true] {
                    let (state, _, directory) = zitadel().await;
                    {
                        let mut mock = state.lock().unwrap();
                        mock.rival = rival;
                        mock.verified_on_create = !during_search;
                        mock.verify_on_search = during_search;
                        if lost {
                            mock.fail("account", Fault::Lose);
                        }
                    }
                    let result = directory.invite_account(&invite(KEY)).await;
                    if rival {
                        assert_eq!(result, Err(DirectoryError::Conflict));
                    } else {
                        result.unwrap();
                    }
                    let mock = state.lock().unwrap();
                    assert_eq!(mock.users.len(), 1 + usize::from(rival));
                    assert_eq!(mock.organizations.len(), 1);
                    assert!(mock.codes.is_empty());
                }
            }
        }
    }

    #[tokio::test]
    async fn unknown_verification_never_authorizes_cleanup() {
        let (state, _, directory) = zitadel().await;
        let account = directory.invite_account(&invite(KEY)).await.unwrap();
        {
            let mut mock = state.lock().unwrap();
            mock.add_user("other", "elsewhere", EMAIL);
            mock.users.get_mut(&account.subject).unwrap()["human"]["email"]["isVerified"] =
                json!("false");
        }
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Uncertain)
        );
        assert_eq!(state.lock().unwrap().users.len(), 2);
    }

    #[tokio::test]
    async fn tenant_metadata_cannot_block_repair_or_removal() {
        let (state, _, directory) = zitadel().await;
        let invited = directory.invite_account(&invite(KEY)).await.unwrap();
        let id = &invited.external_organization_id;
        {
            let mut mock = state.lock().unwrap();
            let entries = mock.metadata.get_mut(id).unwrap();
            entries.clear();
            entries.insert(format!("{MARKER}000"), BASE64.encode([0; 96]));
            entries.insert(format!("{MARKER}zzz"), "invalid!".into());
        }
        let mut retry = invite(KEY);
        retry.email = EMAIL.to_ascii_uppercase();
        assert_eq!(directory.invite_account(&retry).await, Ok(invited.clone()));
        assert_eq!(state.lock().unwrap().metadata[id].len(), 3);
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Ok(invited.clone())
        );
        assert_eq!(state.lock().unwrap().metadata[id].len(), 3);
        assert!(directory.remove_account(KEY, false).await.unwrap().removed);
    }

    #[tokio::test]
    async fn only_authenticated_input_mismatches_conflict_across_marker_pages() {
        let (state, _, directory) = zitadel().await;
        let invited = directory.invite_account(&invite(KEY)).await.unwrap();
        let id = &invited.external_organization_id;
        let derivation = directory.invitations.as_ref().unwrap();
        let other = "a".repeat(64);
        let write = |value| {
            state
                .lock()
                .unwrap()
                .metadata
                .get_mut(id)
                .unwrap()
                .insert(format!("{MARKER}zzz"), BASE64.encode(value));
        };
        write(derivation.marker(KEY, "different-org", &other));
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Ok(invited.clone())
        );
        write(derivation.marker(KEY, id, &other));
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Conflict)
        );
        assert!(directory.remove_account(KEY, false).await.unwrap().removed);
    }

    #[tokio::test]
    async fn missing_marker_requires_matching_organization_and_account() {
        let (state, _, directory) = zitadel().await;
        let invited = directory.invite_account(&invite(KEY)).await.unwrap();
        let id = &invited.external_organization_id;
        {
            let mut mock = state.lock().unwrap();
            mock.metadata.clear();
            mock.add_user("colleague", id, "other@example.test");
        }
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Uncertain)
        );
        state.lock().unwrap().users.remove("colleague");
        let mut changed = invite(KEY);
        changed.given_name = "Different".into();
        assert_eq!(
            directory.invite_account(&changed).await,
            Err(DirectoryError::Uncertain)
        );
        state
            .lock()
            .unwrap()
            .organizations
            .insert(id.clone(), "Renamed".into());
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Uncertain)
        );
        assert!(state.lock().unwrap().metadata.is_empty());
    }

    #[tokio::test]
    async fn lost_delete_response_is_uncertain_then_absent() {
        let (state, _, directory) = zitadel().await;
        directory.invite_account(&invite(KEY)).await.unwrap();
        state.lock().unwrap().fail("delete", Fault::Lose);
        assert_eq!(
            directory.remove_account(KEY, false).await,
            Err(DirectoryError::Uncertain)
        );
        assert!(!directory.remove_account(KEY, false).await.unwrap().removed);
    }

    #[tokio::test]
    async fn remove_after_refused_create_returns_absent() {
        let (state, origin, directory) = zitadel().await;
        state
            .lock()
            .unwrap()
            .fail("organization", Fault::Refuse(Status::SERVICE_UNAVAILABLE));
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Uncertain)
        );
        assert_eq!(
            directory.remove_account(KEY, false).await.unwrap(),
            OrganizationAccountRemoval {
                external_organization_id: derived(&origin, KEY).external_organization_id,
                removed: false,
            }
        );
    }

    #[tokio::test]
    async fn audit_reports_request_success_without_claiming_acceptance() {
        use provider::identity::Provider;
        use std::io::Write;
        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(buf)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let capture = Capture::default();
        let logs = capture.0.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || capture.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let (_, origin, directory) = zitadel().await;
        let service = crate::Zitadel::new(
            origin.as_str().trim_end_matches('/').into(),
            true,
            None,
            Some(directory),
        )
        .unwrap();
        let mut input = invite(KEY);
        input.context = Some(wire::provider_common::RequestContext {
            request_id: "audit-test".into(),
        });
        let context = input.context.clone();
        let invitation = service.invite_organization_account(input).await.unwrap();
        service
            .remove_organization_account(wire::identity::RemoveOrganizationAccountRequest {
                provisioning_key: KEY.into(),
                context,
                allow_verified_accounts: false,
            })
            .await
            .unwrap();
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains("external_organization_id=")
                && text.contains(&invitation.external_organization_id)
        );
        assert!(text.contains("succeeded=true") && text.contains("audit-test"));
        assert!(!text.contains("accepted=") && !text.contains(EMAIL) && !text.contains(KEY));
    }
}
