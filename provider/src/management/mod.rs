mod catalog;
mod zitadel;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

use reqwest::{Client, Method, StatusCode, header::HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use catalog::{Field, GROUPS, Group, Kind, Variant, fields};

#[derive(Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagementConfig {
    ZitadelStaff {
        origin: Url,
        subjects: BTreeSet<String>,
        organization_ids: Option<Vec<String>>,
        #[serde(default)]
        allow_instance_settings: bool,
        #[serde(default)]
        login_redirect_origins: Vec<Url>,
    },
    Zitadel {
        origin: Url,
        token_file: PathBuf,
        #[serde(default)]
        subjects: BTreeSet<String>,
        organization_ids: Option<Vec<String>>,
        #[serde(default)]
        allow_instance_settings: bool,
        #[serde(default)]
        login_redirect_origins: Vec<Url>,
    },
}

impl ManagementConfig {
    pub fn resolve_paths(&mut self, directory: &Path) {
        let Self::Zitadel { token_file, .. } = self else {
            return;
        };
        *token_file = directory.join(&*token_file);
    }
}

#[derive(Clone)]
pub struct IdentityManagement {
    origin: Url,
    token: Option<HeaderValue>,
    client: Client,
    subjects: BTreeSet<String>,
    organization_ids: Option<Vec<String>>,
    allow_instance_settings: bool,
    login_redirect_origins: Vec<Url>,
}

#[derive(Clone, Copy, Debug)]
pub enum ManagementError {
    Invalid,
    NotFound,
    Provider,
    Rejected,
    Uncertain,
}

pub type Result<T> = std::result::Result<T, ManagementError>;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub locale: Option<String>,
    pub variant: Option<String>,
}

pub struct Setting<'a> {
    scope: &'a str,
    group: &'static Group,
    locale: Option<&'a str>,
    variant: Option<&'static Variant>,
}

#[derive(Serialize)]
pub struct SettingsSnapshot {
    pub revision: String,
    pub settings: Map<String, Value>,
    pub inherited: bool,
    pub can_reset: bool,
    fields: &'static [Field],
    label: &'static str,
    #[serde(skip)]
    provider_reference: Value,
}

impl<'a> Setting<'a> {
    pub fn scope(&self) -> &'a str {
        self.scope
    }

    pub fn key(&self) -> String {
        [Some(self.group.id), self.variant.map(|v| v.id), self.locale]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("/")
    }

    fn org(&self) -> Option<&str> {
        (self.scope != "instance").then_some(self.scope)
    }

    fn fields(&self) -> &'static [Field] {
        fields(self.group, self.variant)
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('0')
        && id.len() <= 32
        && id.bytes().all(|b| b.is_ascii_digit())
}

fn valid_locale(locale: &str) -> bool {
    (2..=35).contains(&locale.len())
        && locale
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
}

impl IdentityManagement {
    pub fn open(config: ManagementConfig) -> anyhow::Result<Self> {
        Self::open_config(config, true)
    }

    pub(crate) fn for_plugin(config: ManagementConfig) -> anyhow::Result<Self> {
        Self::open_config(config, false)
    }

    fn open_config(config: ManagementConfig, legacy: bool) -> anyhow::Result<Self> {
        let (
            origin,
            token_file,
            subjects,
            organization_ids,
            allow_instance_settings,
            login_redirect_origins,
        ) = match config {
            ManagementConfig::Zitadel {
                origin,
                token_file,
                subjects,
                organization_ids,
                allow_instance_settings,
                login_redirect_origins,
            } => (
                origin,
                Some(token_file),
                subjects,
                organization_ids,
                allow_instance_settings,
                login_redirect_origins,
            ),
            ManagementConfig::ZitadelStaff {
                origin,
                subjects,
                organization_ids,
                allow_instance_settings,
                login_redirect_origins,
            } => {
                anyhow::ensure!(
                    legacy && origin.scheme() == "https",
                    "staff delegation requires the embedded HTTPS adapter"
                );
                (
                    origin,
                    None,
                    subjects,
                    organization_ids,
                    allow_instance_settings,
                    login_redirect_origins,
                )
            }
        };
        crate::check_zitadel_origin(&origin)?;
        anyhow::ensure!(
            legacy || organization_ids.is_some(),
            "remote Zitadel administration requires an explicit organization_ids list"
        );
        anyhow::ensure!(
            organization_ids
                .as_ref()
                .is_none_or(|ids| ids.iter().all(|id| valid_id(id))),
            "invalid identity management organization ID"
        );
        anyhow::ensure!(
            (legacy != subjects.is_empty())
                && subjects
                    .iter()
                    .all(|subject| (1..=256).contains(&subject.len())
                        && !subject.chars().any(char::is_control)),
            "identity management subjects belong in Core when using a remote plugin"
        );
        anyhow::ensure!(
            login_redirect_origins
                .iter()
                .all(|value| value.scheme() == "https"
                    && value.host().is_some()
                    && value.path() == "/"
                    && value.query().is_none()
                    && value.fragment().is_none()
                    && value.username().is_empty()
                    && value.password().is_none()),
            "identity management redirect origins must be bare HTTPS origins"
        );
        let token = token_file
            .as_deref()
            .map(crate::directory::private_token)
            .transpose()?;
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()?;
        Ok(Self {
            origin,
            token,
            client,
            subjects,
            organization_ids,
            allow_instance_settings,
            login_redirect_origins,
        })
    }

    pub fn needs_staff(&self) -> bool {
        self.token.is_none()
    }

    /// The caller has authenticated this staff subject for this request.
    pub fn for_staff(&self, issuer: &str, authorization: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(
            self.needs_staff()
                && self.origin.as_str().trim_end_matches('/') == issuer
                && authorization
                    .strip_prefix("Bearer ")
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())),
            "staff authorization does not match the identity origin"
        );
        let mut token = HeaderValue::from_str(authorization)?;
        token.set_sensitive(true);
        let mut scoped = self.clone();
        scoped.token = Some(token);
        Ok(scoped)
    }

    pub fn subjects(&self) -> &BTreeSet<String> {
        &self.subjects
    }

    pub fn origin(&self) -> &Url {
        &self.origin
    }

    pub fn provider_key(&self) -> &str {
        self.origin.as_str()
    }

    pub fn setting<'a>(
        &self,
        scope: &'a str,
        group: &str,
        choice: &'a Selection,
    ) -> Result<Setting<'a>> {
        if scope == "instance" && !self.allow_instance_settings {
            return Err(ManagementError::NotFound);
        }
        if scope != "instance" && (!valid_id(scope) || !self.organization_allowed(scope)) {
            return Err(ManagementError::NotFound);
        }
        let group = GROUPS
            .iter()
            .find(|item| item.id == group)
            .ok_or(ManagementError::NotFound)?;
        if group.instance_only && scope != "instance" {
            return Err(ManagementError::NotFound);
        }
        let locale = choice.locale.as_deref();
        if locale.is_some() != group.locale || locale.is_some_and(|value| !valid_locale(value)) {
            return Err(ManagementError::Invalid);
        }
        let variant = match (choice.variant.as_deref(), group.variants.is_empty()) {
            (None, true) => None,
            (Some(id), false) => Some(
                group
                    .variants
                    .iter()
                    .find(|item| item.id == id)
                    .ok_or(ManagementError::Invalid)?,
            ),
            _ => return Err(ManagementError::Invalid),
        };
        Ok(Setting {
            scope,
            group,
            locale,
            variant,
        })
    }

    fn organization_allowed(&self, id: &str) -> bool {
        self.organization_ids
            .as_ref()
            .is_none_or(|ids| ids.iter().any(|allowed| allowed == id))
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        org: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value> {
        let url = self
            .origin
            .join(path)
            .map_err(|_| ManagementError::Provider)?;
        let mutation = method != Method::GET;
        let failed = || {
            if mutation {
                ManagementError::Uncertain
            } else {
                ManagementError::Provider
            }
        };
        let mut request = self
            .client
            .request(method, url)
            .header(
                reqwest::header::AUTHORIZATION,
                self.token.clone().ok_or(ManagementError::Provider)?,
            )
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(org) = org {
            request = request.header("x-zitadel-orgid", org);
        }
        if path.starts_with("/zitadel.") {
            request = request.header("Connect-Protocol-Version", "1");
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let mut response = request.send().await.map_err(|_| failed())?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(ManagementError::NotFound);
        }
        if !status.is_success() {
            return Err(if matches!(status.as_u16(), 400 | 409 | 412 | 422) {
                ManagementError::Rejected
            } else if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT {
                failed()
            } else {
                ManagementError::Provider
            });
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| failed())? {
            if bytes.len() + chunk.len() > 256 * 1024 {
                return Err(failed());
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&bytes).map_err(|_| failed())
    }

    pub fn validate(&self, setting: &Setting<'_>, patch: &Value) -> Result<Map<String, Value>> {
        let source = patch.as_object().ok_or(ManagementError::Invalid)?;
        if source.is_empty() {
            return Err(ManagementError::Invalid);
        }
        let mut result = Map::new();
        for (key, value) in source {
            let field = setting
                .fields()
                .iter()
                .find(|f| f.key == key)
                .ok_or(ManagementError::Invalid)?;
            result.insert(key.clone(), valid_value(field, value)?);
        }
        for key in ["defaultRedirectUri", "loginV2BaseUri"] {
            if let Some(value) = result
                .get(key)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                let origin = Url::parse(value)
                    .map_err(|_| ManagementError::Invalid)?
                    .origin();
                if origin != self.origin.origin()
                    && !self
                        .login_redirect_origins
                        .iter()
                        .any(|allowed| origin == allowed.origin())
                {
                    return Err(ManagementError::Invalid);
                }
            }
        }
        if setting.group.api == catalog::Api::DefaultOrganization
            && !result["organization"]
                .as_str()
                .is_some_and(|id| valid_id(id) && self.organization_allowed(id))
        {
            return Err(ManagementError::Invalid);
        }
        if setting.group.api == catalog::Api::DefaultLanguage
            && !result["language"].as_str().is_some_and(valid_locale)
        {
            return Err(ManagementError::Invalid);
        }
        Ok(result)
    }
}

fn valid_value(field: &Field, value: &Value) -> Result<Value> {
    let invalid = || ManagementError::Invalid;
    match field.kind {
        Kind::Boolean if value.is_boolean() => Ok(value.clone()),
        Kind::Number => {
            let number = value
                .as_u64()
                .or_else(|| value.as_str().and_then(|v| v.parse().ok()))
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(invalid)?;
            Ok(json!(number))
        }
        Kind::Translations
            if value
                .as_object()
                .is_some_and(|v| v.iter().all(|(k, v)| translation(k, v, 0))) =>
        {
            Ok(value.clone())
        }
        Kind::List => {
            let list = value.as_array().ok_or_else(invalid)?;
            if list.len() > 100
                || !list.iter().all(|v| {
                    v.as_str()
                        .is_some_and(|s| !s.trim().is_empty() && s.len() <= 512)
                })
            {
                return Err(invalid());
            }
            let mut list = list.clone();
            list.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            list.dedup();
            Ok(json!(list))
        }
        Kind::Text if value.as_str().is_some_and(|s| s.len() <= 40_000) => Ok(value.clone()),
        Kind::Choices if value.as_str().is_some_and(|s| field.choices.contains(&s)) => {
            Ok(value.clone())
        }
        Kind::Color
            if value.as_str().is_some_and(|s| {
                s.is_empty()
                    || (s.starts_with('#')
                        && matches!(s.len(), 4 | 7 | 9)
                        && s[1..].bytes().all(|b| b.is_ascii_hexdigit()))
            }) =>
        {
            Ok(value.clone())
        }
        Kind::Url
            if value.as_str().is_some_and(|s| {
                s.is_empty()
                    || (s.len() <= 2048
                        && Url::parse(s).is_ok_and(|url| {
                            matches!(url.scheme(), "http" | "https")
                                && url.host().is_some()
                                && url.username().is_empty()
                                && url.password().is_none()
                        }))
            }) =>
        {
            Ok(value.clone())
        }
        Kind::Duration if value.as_str().is_some_and(valid_duration) => Ok(value.clone()),
        _ => Err(invalid()),
    }
}

fn valid_duration(value: &str) -> bool {
    let Some(value) = value.strip_suffix('s') else {
        return false;
    };
    let (whole, fraction) = value.split_once('.').unwrap_or((value, "0"));
    !whole.is_empty()
        && whole.len() <= 10
        && whole.bytes().all(|b| b.is_ascii_digit())
        && (1..=9).contains(&fraction.len())
        && fraction.bytes().all(|b| b.is_ascii_digit())
}

fn translation(key: &str, value: &Value, depth: u8) -> bool {
    !matches!(key, "__proto__" | "prototype" | "constructor")
        && key.len() <= 100
        && depth < 8
        && (value.as_str().is_some_and(|s| s.len() <= 4000)
            || value.as_object().is_some_and(|v| {
                v.iter()
                    .all(|(key, value)| translation(key, value, depth + 1))
            }))
}

fn default_value(field: &Field) -> Value {
    match field.kind {
        Kind::Boolean => json!(false),
        Kind::Number => json!(0),
        Kind::Duration => json!("0s"),
        Kind::List => json!([]),
        Kind::Choices => json!(field.choices[0]),
        Kind::Translations => json!({}),
        Kind::Text | Kind::Url | Kind::Color => json!(""),
    }
}

fn snapshot(
    setting: &Setting<'_>,
    values: &Value,
    inherited: bool,
    can_reset: bool,
    version: &Value,
) -> SettingsSnapshot {
    let settings = setting
        .fields()
        .iter()
        .map(|field| {
            let value = values
                .get(field.key)
                .and_then(|value| valid_value(field, value).ok())
                .unwrap_or_else(|| default_value(field));
            (field.key.to_owned(), value)
        })
        .collect();
    let revision = hex::encode(Sha256::digest(
        serde_json::to_vec(&json!([
            setting.scope,
            setting.key(),
            settings,
            inherited,
            version
        ]))
        .expect("JSON is serializable"),
    ));
    SettingsSnapshot {
        revision,
        settings,
        inherited,
        can_reset,
        fields: setting.fields(),
        label: setting.group.title,
        provider_reference: Value::Null,
    }
}

#[cfg(test)]
mod staff_tests {
    use super::*;

    #[test]
    fn delegated_management_is_request_scoped_and_pinned_to_the_issuer() -> anyhow::Result<()> {
        let adapter = IdentityManagement::open(ManagementConfig::ZitadelStaff {
            origin: Url::parse("https://id.example.eu")?,
            subjects: BTreeSet::from(["staff".into()]),
            organization_ids: None,
            allow_instance_settings: true,
            login_redirect_origins: Vec::new(),
        })?;
        assert!(adapter.needs_staff());
        assert!(
            adapter
                .for_staff("https://other.example.eu", "Bearer fixture")
                .is_err()
        );
        assert!(
            adapter
                .for_staff("https://id.example.eu", "Basic fixture")
                .is_err()
        );
        let scoped = adapter.for_staff("https://id.example.eu", "Bearer fixture")?;
        assert!(scoped.token.as_ref().is_some_and(HeaderValue::is_sensitive));
        assert!(!scoped.needs_staff());
        assert!(adapter.needs_staff());
        Ok(())
    }
}
