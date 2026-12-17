use std::{
    io::Read as _,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    time::Duration,
};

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
    /// HTTPS link in the invitation email, e.g. a Login V2 verify page. Zitadel
    /// fills in {{.UserID}}, {{.Code}} and {{.OrgID}}.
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

#[derive(Clone)]
pub struct Directory {
    origin: Url,
    token: HeaderValue,
    client: Client,
    provision: bool,
    invitation_application_name: Option<String>,
    invitation_url_template: Option<String>,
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
                        && template.len() <= 500
                        && template.contains("{{.Code}}")
                        && Url::parse(template).is_ok_and(|url| url.scheme() == "https")
                }),
            "the invitation URL template must be an HTTPS URL with {{{{.Code}}}}"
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
        let response = self
            .request(
                Method::POST,
                "/v2/organizations/_search",
                Some(&json!({"query":{"limit":2},"queries":[{"idQuery":{"id":external_id}}]})),
                false,
            )
            .await
            // A missing search endpoint is not evidence that the organization is absent.
            .map_err(|error| match error {
                DirectoryError::NotFound => DirectoryError::Protocol,
                error => error,
            })?;
        if response.get("result").is_none() && !response["details"].is_object() {
            return Err(DirectoryError::Protocol);
        }
        match result_items(&response)? {
            [] => Err(DirectoryError::NotFound),
            [item] if item["id"] == external_id => organization(item),
            _ => Err(DirectoryError::Protocol),
        }
    }

    pub async fn ensure(
        &self,
        provisioning_key: &str,
        name: &str,
    ) -> Result<ExternalOrganization, DirectoryError> {
        if !self.provision {
            return Err(DirectoryError::Forbidden);
        }
        let name = name.trim();
        if !safe_id(provisioning_key)
            || name.is_empty()
            || name.chars().count() > 200
            || name.chars().any(char::is_control)
        {
            return Err(DirectoryError::Invalid);
        }
        let external_id = provisioned_id(self.origin.as_str(), provisioning_key);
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

    pub async fn invite_account(
        &self,
        input: &InviteOrganizationAccountRequest,
    ) -> Result<OrganizationAccountInvitation, DirectoryError> {
        let application_name = self
            .invitation_application_name
            .as_ref()
            .ok_or(DirectoryError::Forbidden)?;
        let text = |value: &str, max: usize| {
            (1..=max).contains(&value.chars().count())
                && value.trim() == value
                && !value.chars().any(char::is_control)
        };
        if !text(&input.given_name, 200)
            || !text(&input.family_name, 200)
            || !text(&input.email, 254)
            || !input.email.contains('@')
        {
            return Err(DirectoryError::Invalid);
        }
        let key = &input.provisioning_key;
        // The prefix separates these account IDs from provisioned organization IDs.
        let subject = format!("85{}", provisioned_id(self.origin.as_str(), key));
        let organization = self.ensure(key, &input.organization_name).await?;
        let organization_id = organization.external_id;
        let path = format!("/v2/users/{subject}");
        let mut existing = self.request(Method::GET, &path, None, false).await;
        if existing == Err(DirectoryError::NotFound) {
            let created = self
                .request(
                    Method::POST,
                    "/v2/users/new",
                    Some(&json!({
                        "organizationId": &organization_id,
                        "userId": &subject,
                        "human": {
                            "profile": {"givenName": &input.given_name, "familyName": &input.family_name},
                            "email": {"email": &input.email, "returnCode": {}},
                        },
                    })),
                    true,
                )
                .await;
            let ambiguous = match created {
                Ok(response) if response["id"] == subject => DirectoryError::Uncertain,
                Ok(_) => return Err(DirectoryError::Uncertain),
                // A conflict can also be this email or username in use elsewhere.
                Err(error @ (DirectoryError::Conflict | DirectoryError::Uncertain)) => error,
                Err(error) => return Err(error),
            };
            // Read only the pinned subject after an ambiguous create response.
            for delay in [0, 100, 250] {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                existing = self.request(Method::GET, &path, None, false).await;
                if existing.is_ok() {
                    break;
                }
            }
            if existing == Err(DirectoryError::NotFound) {
                return Err(ambiguous);
            }
        }
        let existing = existing?;
        let user = &existing["user"];
        let email = &user["human"]["email"];
        if user["userId"] != subject
            || user["details"]["resourceOwner"] != organization_id
            || email["email"] != input.email
            || user["human"]["profile"]["givenName"] != input.given_name
            || user["human"]["profile"]["familyName"] != input.family_name
            || user["state"] != "USER_STATE_ACTIVE"
        {
            return Err(DirectoryError::Conflict);
        }
        // A verified email means the invitation was already accepted, so a
        // retry with the same key succeeds without issuing a new code.
        if input.send_invitation && email["isVerified"] != true {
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
        Ok(OrganizationAccountInvitation {
            external_organization_id: organization_id,
            subject,
        })
    }

    /// Removes only the organization derived from this provisioning key.
    /// Zitadel deletes the organization's accounts with it.
    pub async fn remove_account(
        &self,
        provisioning_key: &str,
    ) -> Result<OrganizationAccountRemoval, DirectoryError> {
        // Only organizations created by invitations can be removed.
        if !self.provision || !self.can_invite() {
            return Err(DirectoryError::Forbidden);
        }
        if !safe_id(provisioning_key) || !provisioning_key.starts_with("organization-invite-") {
            return Err(DirectoryError::Invalid);
        }
        let external_id = provisioned_id(self.origin.as_str(), provisioning_key);
        let removed = match self.get(&external_id).await {
            Err(DirectoryError::NotFound) => false,
            Err(error) => return Err(error),
            Ok(_) => {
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
                true
            }
        };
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

fn provisioned_id(issuer: &str, key: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"spitzli-zitadel-organization-v1\0");
    hash.update(issuer.as_bytes());
    hash.update(b"\0");
    hash.update(key.as_bytes());
    let digest = hash.finalize();
    let mut number = [0u8; 16];
    number[4..].copy_from_slice(&digest[..12]);
    format!("9{}", u128::from_be_bytes(number))
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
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

    fn token_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zitadel-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let token = dir.join("token");
        std::fs::write(&token, "fixture-token-fixture-token-fixture-token").unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        token
    }

    #[test]
    fn invitation_url_template_must_be_https_with_code() {
        let token = token_file("template");
        let open = |template: Option<&str>, name: Option<&str>| {
            Directory::open(
                Url::parse("https://zitadel.example").unwrap(),
                DirectoryConfig {
                    token_file: token.clone(),
                    allow_provisioning: true,
                    invitation_application_name: name.map(Into::into),
                    invitation_url_template: template.map(Into::into),
                },
            )
            .map(|directory| directory.invitation_url_template)
        };
        let good = "https://login.example/ui/v2/login/verify?userId={{.UserID}}&code={{.Code}}&invite=true";
        assert_eq!(
            open(Some(good), Some("App")).unwrap().as_deref(),
            Some(good)
        );
        assert!(open(None, Some("App")).unwrap().is_none());
        assert!(open(Some("http://login.example/?code={{.Code}}"), Some("App")).is_err());
        assert!(open(Some("https://login.example/verify"), Some("App")).is_err());
        assert!(open(Some(good), None).is_err());
    }

    /// In-memory stand-in for the Zitadel v2 endpoints the invitation uses.
    #[derive(Default)]
    struct Mock {
        organizations: HashMap<String, String>,
        users: HashMap<String, Value>,
        creates: usize,
        codes: Vec<Value>,
    }

    type Shared = State<Arc<Mutex<Mock>>>;

    async fn search(State(mock): Shared, Json(body): Json<Value>) -> Json<Value> {
        let id = body["queries"][0]["idQuery"]["id"].as_str().unwrap();
        let mock = mock.lock().unwrap();
        Json(match mock.organizations.get(id) {
            Some(name) => json!({"details":{},"result":[
                {"id":id,"name":name,"state":"ORGANIZATION_STATE_ACTIVE"}]}),
            None => json!({"details":{}}),
        })
    }

    async fn create_organization(State(mock): Shared, Json(body): Json<Value>) -> Json<Value> {
        let id = body["organizationId"].as_str().unwrap().to_owned();
        let name = body["name"].as_str().unwrap().to_owned();
        mock.lock().unwrap().organizations.insert(id.clone(), name);
        Json(json!({"organizationId": id}))
    }

    async fn user(State(mock): Shared, Route(id): Route<String>) -> Result<Json<Value>, Status> {
        let mock = mock.lock().unwrap();
        let user = mock.users.get(&id).ok_or(Status::NOT_FOUND)?;
        Ok(Json(json!({ "user": user })))
    }

    async fn create_user(
        State(mock): Shared,
        Json(body): Json<Value>,
    ) -> Result<Json<Value>, Status> {
        let mut mock = mock.lock().unwrap();
        let email = &body["human"]["email"]["email"];
        if body["human"]["email"]["returnCode"] != json!({})
            || mock
                .users
                .values()
                .any(|user| &user["human"]["email"]["email"] == email)
        {
            return Err(Status::CONFLICT);
        }
        let id = body["userId"].as_str().unwrap().to_owned();
        mock.creates += 1;
        mock.users.insert(
            id.clone(),
            json!({
                "userId": id,
                "state": "USER_STATE_ACTIVE",
                "details": {"resourceOwner": body["organizationId"]},
                "human": {
                    "profile": body["human"]["profile"],
                    "email": {"email": email, "isVerified": false},
                },
            }),
        );
        Ok(Json(json!({ "id": id })))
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

    #[tokio::test]
    async fn invitation_is_idempotent_per_key() {
        let state = Arc::new(Mutex::new(Mock::default()));
        let app = Router::new()
            .route("/v2/organizations/_search", post(search))
            .route("/v2/organizations", post(create_organization))
            .route("/v2/users/new", post(create_user))
            .route("/v2/users/{id}", get(user))
            .route("/v2/users/{id}/invite_code", post(invite_code))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let template = "https://login.example/ui/v2/login/verify?userId={{.UserID}}&code={{.Code}}&organization={{.OrgID}}&invite=true";
        let open = |name: Option<&str>| {
            Directory::open(
                origin.clone(),
                DirectoryConfig {
                    token_file: token_file("invite"),
                    allow_provisioning: true,
                    invitation_application_name: name.map(Into::into),
                    invitation_url_template: name.map(|_| template.into()),
                },
            )
            .unwrap()
        };
        let request = InviteOrganizationAccountRequest {
            provisioning_key: "organization-invite-0123456789abcdef0123456789abcdef".into(),
            organization_name: "Muster GmbH · muster".into(),
            email: "anna@example.test".into(),
            given_name: "Anna".into(),
            family_name: "Muster".into(),
            context: None,
            send_invitation: true,
        };

        let disabled = open(None);
        assert!(!disabled.can_invite());
        assert_eq!(
            disabled.invite_account(&request).await,
            Err(DirectoryError::Forbidden)
        );

        let directory = open(Some("Spitzli Cloud"));
        let first = directory.invite_account(&request).await.unwrap();
        assert_eq!(directory.invite_account(&request).await, Ok(first.clone()));
        {
            let mock = state.lock().unwrap();
            assert_eq!(mock.organizations.len(), 1);
            assert_eq!(
                mock.organizations[&first.external_organization_id],
                "Muster GmbH · muster"
            );
            assert_eq!(mock.creates, 1);
            assert_eq!(mock.codes.len(), 2, "a retry replaces the code");
            assert_eq!(
                mock.codes[0],
                json!({"sendCode":{"applicationName":"Spitzli Cloud","urlTemplate":template}})
            );
        }

        // Same key, other inputs: never silently relinked.
        let changed = InviteOrganizationAccountRequest {
            email: "other@example.test".into(),
            ..request.clone()
        };
        assert_eq!(
            directory.invite_account(&changed).await,
            Err(DirectoryError::Conflict)
        );
        // Another key whose email is already used elsewhere.
        let taken = InviteOrganizationAccountRequest {
            provisioning_key: "organization-invite-ffffffffffffffffffffffffffffffff".into(),
            ..request.clone()
        };
        assert_eq!(
            directory.invite_account(&taken).await,
            Err(DirectoryError::Conflict)
        );
        let invalid = InviteOrganizationAccountRequest {
            given_name: " ".into(),
            ..request.clone()
        };
        assert_eq!(
            directory.invite_account(&invalid).await,
            Err(DirectoryError::Invalid)
        );

        // After acceptance a retry succeeds without a new code.
        state.lock().unwrap().users.get_mut(&first.subject).unwrap()["human"]["email"]["isVerified"] =
            json!(true);
        assert_eq!(directory.invite_account(&request).await, Ok(first));
        assert_eq!(state.lock().unwrap().codes.len(), 2);
        server.abort();
    }
}
