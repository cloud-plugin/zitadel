mod binding;

use std::{
    io::Read as _,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use binding::{Binding, Phase, Store};
use hmac::Mac;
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
    pub invitation_secret_file: Option<PathBuf>,
    pub invitation_state_dir: Option<PathBuf>,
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
const MARKER: &str = "spitzli.invitation.";
const USERS: &str = "/v2/users";

#[derive(Clone)]
pub struct Directory {
    origin: Url,
    token: HeaderValue,
    client: Client,
    provision: bool,
    invitation_application_name: Option<String>,
    invitation_url_template: Option<String>,
    invitations: Option<Arc<Store>>,
    #[cfg(test)]
    fixture: Option<Arc<tempfile::TempDir>>,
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
            config.invitation_state_dir,
        ) {
            (false, None, None) => None,
            (true, Some(secret), Some(root)) => Some(Arc::new(Store::open(&secret, root, &token)?)),
            _ => anyhow::bail!(
                "invitations require application name, invitation_secret_file and invitation_state_dir together"
            ),
        };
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
            invitations,
            #[cfg(test)]
            fixture: None,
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
    /// sharing the state directory are serialized, and every later call for
    /// the invitation repeats the search.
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
        let store = self.invitations.as_ref().ok_or(DirectoryError::Forbidden)?;
        let organization_id = store.organization(issuer, key);
        let inputs = store.inputs(issuer, key, [name, email, given, family]);
        let subject = store.subject(issuer, key, &inputs);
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
        let _serialized = store.lock().await?;
        let prior = store.read(&organization_id)?;
        if prior.as_ref().is_some_and(|b| b.inputs != inputs) {
            return Err(DirectoryError::Conflict);
        }
        let unconfirmed = prior.as_ref().is_some_and(|b| b.phase == Phase::Reserved);
        let mut binding = prior
            .filter(|b| b.phase != Phase::Removed)
            .unwrap_or_else(|| Binding::reserve(inputs));
        let path = format!("{USERS}/{subject}");
        let mut account = match self.request(Method::GET, &path, None, false).await {
            Ok(found) => Some(found),
            Err(DirectoryError::NotFound) => None,
            Err(error) => return Err(error),
        };
        let mut organization = self.get(&organization_id).await;
        if binding.phase != Phase::Reserved {
            for delay in [100, 250, 500] {
                if organization != Err(DirectoryError::NotFound) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(delay)).await;
                organization = self.get(&organization_id).await;
            }
        }
        match organization {
            Ok(org) => {
                if unconfirmed {
                    return Err(DirectoryError::Uncertain);
                }
                if binding.phase == Phase::Reserved || !org.active {
                    return Err(DirectoryError::Conflict);
                }
                if !self
                    .has_marker(store, key, &organization_id, &binding)
                    .await?
                {
                    // Only a recorded successful create can finish a missing
                    // write. Never repair a marker lost after account setup.
                    if binding.phase != Phase::Created
                        || org.name != name
                        || account.is_some()
                        || self.others(members_query(&organization_id), "").await?
                    {
                        return Err(DirectoryError::Conflict);
                    }
                    self.mark(store, key, &organization_id, &binding).await?;
                }
            }
            Err(DirectoryError::NotFound) => {
                if binding.phase != Phase::Reserved || account.is_some() {
                    return Err(DirectoryError::Uncertain);
                }
                if self.others(email_query(), &subject).await? {
                    return Err(DirectoryError::Conflict);
                }
                store.save(&organization_id, &binding)?;
                let response = self
                    .request(
                        Method::POST,
                        "/v2/organizations",
                        Some(&json!({"organizationId":&organization_id,"name":name})),
                        true,
                    )
                    .await?;
                if response["organizationId"] != organization_id {
                    return Err(DirectoryError::Uncertain);
                }
                binding.phase = Phase::Created;
                store.save(&organization_id, &binding)?;
                self.mark(store, key, &organization_id, &binding).await?;
            }
            Err(error) => return Err(error),
        }
        if binding.phase != Phase::Marked {
            binding.phase = Phase::Marked;
            store.save(&organization_id, &binding)?;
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
            account = Some(read?);
        }
        // Existing, newly created and recovered accounts share one decision.
        let verified = accepted(account.as_ref().ok_or(DirectoryError::Uncertain)?)?;
        let duplicate = self.others(email_query(), &subject).await?;
        if !verified && (duplicate || input.send_invitation) {
            if duplicate
                && !self
                    .has_marker(store, key, &organization_id, &binding)
                    .await?
            {
                return Err(DirectoryError::Uncertain);
            }
            // Search may have raced acceptance. Re-read immediately before
            // the first mutation and never treat a missing account as pending.
            let latest = self
                .request(Method::GET, &path, None, false)
                .await
                .map_err(|_| DirectoryError::Uncertain)?;
            if !accepted(&latest)? {
                if duplicate {
                    self.request(Method::DELETE, &path, None, true).await?;
                    if !self.others(members_query(&organization_id), "").await? {
                        self.delete_organization(store, &organization_id, &mut binding)
                            .await?;
                    }
                } else {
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
            }
        }
        if duplicate {
            return Err(DirectoryError::Conflict);
        }
        Ok(invitation)
    }

    async fn has_marker(
        &self,
        store: &Store,
        key: &str,
        id: &str,
        binding: &Binding,
    ) -> Result<bool, DirectoryError> {
        for delay in [0, 100, 250, 500] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            if self.marker_pages(store, key, id, binding).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn marker_pages(
        &self,
        store: &Store,
        key: &str,
        id: &str,
        binding: &Binding,
    ) -> Result<bool, DirectoryError> {
        let path = format!("/v2/organizations/{id}/metadata/search");
        let mut offset = 0u64;
        let mut total = None;
        let mut seen = std::collections::HashSet::new();
        loop {
            let query = json!({
                "pagination": {"offset": offset.to_string(), "limit": 100, "asc": true},
                "filters": [{"keyFilter": {"key": MARKER, "method": "TEXT_FILTER_METHOD_STARTS_WITH"}}]
            });
            let page = self
                .request(Method::POST, &path, Some(&query), false)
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
                    return Err(DirectoryError::Conflict);
                };
                if !seen.insert(metadata_key.to_owned()) {
                    return Err(DirectoryError::Uncertain);
                }
                let tag = entry["value"]
                    .as_str()
                    .and_then(|v| BASE64.decode(v).ok())
                    .ok_or(DirectoryError::Conflict)?;
                store
                    .marker(key, id, binding)
                    .verify_slice(&tag)
                    .map_err(|_| DirectoryError::Conflict)?;
            }
            offset += entries.len() as u64;
            if offset == count {
                return Ok(offset > 0);
            }
            if entries.is_empty() || offset > count {
                return Err(DirectoryError::Uncertain);
            }
        }
    }

    async fn mark(
        &self,
        store: &Store,
        key: &str,
        id: &str,
        binding: &Binding,
    ) -> Result<(), DirectoryError> {
        // Zitadel can hide reused metadata keys after deletion.
        self.request(
            Method::POST,
            &format!("/v2/organizations/{id}/metadata"),
            Some(&json!({"metadata":[{
                "key":format!("{MARKER}{}",uuid::Uuid::new_v4()),
                "value":BASE64.encode(store.marker(key,id,binding).finalize().into_bytes()),
            }]})),
            true,
        )
        .await
        .map_err(|error| match error {
            DirectoryError::NotFound => DirectoryError::Uncertain,
            error => error,
        })?;
        Ok(())
    }

    pub async fn remove_account(
        &self,
        provisioning_key: &str,
    ) -> Result<OrganizationAccountRemoval, DirectoryError> {
        let store = self.invitations.as_ref().ok_or(DirectoryError::Forbidden)?;
        if !invitation_key(provisioning_key) {
            return Err(DirectoryError::Invalid);
        }
        let id = store.organization(self.origin.as_str(), provisioning_key);
        let _serialized = store.lock().await?;
        let prior = store.read(&id)?;
        for delay in [0, 100, 250, 500] {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            match self.get(&id).await {
                Ok(_) => {
                    let mut binding = prior.ok_or(DirectoryError::Conflict)?;
                    if !matches!(binding.phase, Phase::Marked | Phase::Created)
                        || !self
                            .has_marker(store, provisioning_key, &id, &binding)
                            .await?
                    {
                        return Err(DirectoryError::Conflict);
                    }
                    self.delete_organization(store, &id, &mut binding).await?;
                    return Ok(OrganizationAccountRemoval {
                        external_organization_id: id,
                        removed: true,
                    });
                }
                Err(DirectoryError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        // A negative projection alone cannot establish prior deletion.
        if prior.is_some_and(|b| b.phase == Phase::Removed) {
            return Ok(OrganizationAccountRemoval {
                external_organization_id: id,
                removed: false,
            });
        }
        Err(DirectoryError::Uncertain)
    }

    async fn delete_organization(
        &self,
        store: &Store,
        id: &str,
        binding: &mut Binding,
    ) -> Result<(), DirectoryError> {
        self.request(
            Method::DELETE,
            &format!("/v2/organizations/{id}"),
            None,
            true,
        )
        .await
        .map_err(|error| match error {
            DirectoryError::NotFound => DirectoryError::Uncertain,
            error => error,
        })?;
        binding.phase = Phase::Removed;
        store.save(id, binding)?;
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
    let secret = private_secret(path)?;
    let mut token = HeaderValue::from_str(&format!("Bearer {secret}"))?;
    token.set_sensitive(true);
    Ok(token)
}

fn private_secret(path: &Path) -> anyhow::Result<String> {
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
    Ok(secret.to_owned())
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
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let mut directory = open_at(origin, name, template, root.path())?;
        directory.fixture = Some(Arc::new(root));
        Ok(directory)
    }

    fn open_at(
        origin: &Url,
        name: Option<&str>,
        template: Option<&str>,
        root: &Path,
    ) -> anyhow::Result<Directory> {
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
                invitation_state_dir: name.map(|_| root.into()),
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
        let store = directory.invitations.unwrap();
        let inputs = store.inputs(
            origin.as_str(),
            key,
            [&invite(key).organization_name, EMAIL, "Anna", "Muster"],
        );
        OrganizationAccountInvitation {
            external_organization_id: store.organization(origin.as_str(), key),
            subject: store.subject(origin.as_str(), key, &inputs),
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

    async fn search_users(State(mock): Shared, Json(body): Json<Value>) -> Json<Value> {
        let query = &body["queries"][0];
        let mut mock = mock.lock().unwrap();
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
        // The same key through two provider instances, sharing a durable state directory.
        let (state, origin, directory) = zitadel().await;
        let other = open_at(
            &origin,
            Some("Spitzli Cloud"),
            None,
            directory.fixture.as_ref().unwrap().path(),
        )
        .unwrap();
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

        // A reservation does not prove that this provider won the create.
        let (state, _, directory) = zitadel().await;
        state.lock().unwrap().fail("organization", Fault::Lose);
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
            Err(DirectoryError::Uncertain)
        );
        assert!(state.lock().unwrap().metadata.is_empty());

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
        let store = directory.invitations.as_ref().unwrap();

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
        let unmarked = store.organization(origin.as_str(), KEY);
        let foreign = "customer-invite-foreign";
        let mismarked = store.organization(origin.as_str(), foreign);
        {
            let mut mock = state.lock().unwrap();
            mock.organizations
                .insert(unmarked.clone(), invite(KEY).organization_name);
            mock.organizations
                .insert(mismarked.clone(), "Mismarked".into());
            mock.metadata
                .entry(mismarked.clone())
                .or_default()
                .insert(format!("{MARKER}1"), BASE64.encode([0; 32]));
        }
        assert_eq!(
            directory.invite_account(&invite(KEY)).await,
            Err(DirectoryError::Conflict)
        );
        assert!(!state.lock().unwrap().marked(&unmarked));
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

    #[test]
    fn invitation_credentials_are_required_private_and_separate_from_the_pat() {
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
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
                    invitation_state_dir: Some(root.path().into()),
                },
            )
        };
        assert!(load(None).is_err());
        assert!(load(Some(token.path().into())).is_err());
        let configured = || load(Some(secret.path().into()));
        std::fs::write(secret.path(), "b".repeat(31)).unwrap();
        assert!(configured().is_err());
        std::fs::write(secret.path(), "b".repeat(32)).unwrap();
        let first = configured().unwrap().invitations.unwrap();
        std::fs::write(secret.path(), "c".repeat(32)).unwrap();
        let second = configured().unwrap().invitations.unwrap();
        assert_ne!(
            first.organization("issuer", KEY),
            second.organization("issuer", KEY)
        );
        assert_ne!(
            first.subject("issuer", KEY, "inputs"),
            second.subject("issuer", KEY, "inputs")
        );
        assert_ne!(
            first.subject("issuer", KEY, "inputs"),
            first.subject("issuer", KEY, "other")
        );
        std::fs::set_permissions(secret.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(configured().is_err());
    }

    #[tokio::test]
    async fn reservations_survive_restart_and_invisible_markers() {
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
            let restarted = open_at(
                &origin,
                Some("App"),
                None,
                directory.fixture.as_ref().unwrap().path(),
            )
            .unwrap();
            for changed in [
                InviteOrganizationAccountRequest {
                    given_name: "Other".into(),
                    ..invite(KEY)
                },
                InviteOrganizationAccountRequest {
                    email: "other@example.test".into(),
                    ..invite(KEY)
                },
            ] {
                assert_eq!(
                    restarted.invite_account(&changed).await,
                    Err(DirectoryError::Conflict)
                );
            }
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
    async fn every_page_must_authenticate_even_after_recreation() {
        let (state, _, directory) = zitadel().await;
        let id = directory
            .invite_account(&invite(KEY))
            .await
            .unwrap()
            .external_organization_id;
        let old = state.lock().unwrap().metadata[&id]
            .values()
            .next()
            .unwrap()
            .clone();
        directory.remove_account(KEY).await.unwrap();
        directory.invite_account(&invite(KEY)).await.unwrap();
        for invalid in [old, BASE64.encode([0; 32]), "invalid!".into()] {
            state
                .lock()
                .unwrap()
                .metadata
                .get_mut(&id)
                .unwrap()
                .insert(format!("{MARKER}zzz"), invalid);
            assert_eq!(
                directory.invite_account(&invite(KEY)).await,
                Err(DirectoryError::Conflict)
            );
            assert_eq!(
                directory.remove_account(KEY).await,
                Err(DirectoryError::Conflict)
            );
        }
        let mock = state.lock().unwrap();
        assert_eq!(mock.codes.len(), 2);
        assert!(mock.organizations.contains_key(&id));
    }

    #[tokio::test]
    async fn negative_projection_without_a_delete_receipt_is_uncertain() {
        let (state, _, directory) = zitadel().await;
        let id = directory
            .invite_account(&invite(KEY))
            .await
            .unwrap()
            .external_organization_id;
        state.lock().unwrap().hidden.insert(id.clone(), 100);
        assert_eq!(
            directory.remove_account(KEY).await,
            Err(DirectoryError::Uncertain)
        );
        assert!(state.lock().unwrap().organizations.contains_key(&id));
        assert_eq!(
            directory.remove_account("customer-invite-never-seen").await,
            Err(DirectoryError::Uncertain)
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
        service.invite_organization_account(input).await.unwrap();
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(text.contains("succeeded=true") && text.contains("audit-test"));
        assert!(!text.contains("accepted=") && !text.contains(EMAIL) && !text.contains(KEY));
    }
}
