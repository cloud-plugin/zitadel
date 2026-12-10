use std::collections::BTreeSet;

use reqwest::Method;
use serde_json::{Map, Value, json};

use super::{
    GROUPS, IdentityManagement, ManagementError, Result, Setting, SettingsSnapshot, catalog::Api,
    snapshot, valid_id, valid_locale,
};

const SECOND: &[&str] = &[
    "SECOND_FACTOR_TYPE_OTP",
    "SECOND_FACTOR_TYPE_U2F",
    "SECOND_FACTOR_TYPE_OTP_EMAIL",
    "SECOND_FACTOR_TYPE_OTP_SMS",
    "SECOND_FACTOR_TYPE_RECOVERY_CODES",
];
const MULTI: &[&str] = &["MULTI_FACTOR_TYPE_U2F_WITH_VERIFICATION"];
const TRANSLATION_SERVICE: &str = "/zitadel.settings.v2.SettingsService";

impl Setting<'_> {
    fn prefix(&self) -> &'static str {
        if self.org().is_some() {
            "/management/v1"
        } else {
            "/admin/v1"
        }
    }

    fn translation_context(&self) -> Value {
        if let Some(org) = self.org() {
            json!({"organizationId":org,"locale":self.locale})
        } else {
            json!({"instance":true,"locale":self.locale})
        }
    }

    fn policy_route(&self) -> Option<String> {
        let path = match self.group.api {
            Api::Policy(path) => format!("/policies/{path}"),
            Api::Branding => "/policies/label".into(),
            Api::Domain => {
                if let Some(org) = self.org() {
                    return Some(format!("/admin/v1/orgs/{org}/policies/domain"));
                }
                "/policies/domain".into()
            }
            Api::Factors | Api::IdpLinks => "/policies/login".into(),
            _ => return None,
        };
        Some(format!("{}{path}", self.prefix()))
    }

    fn message_route(&self) -> String {
        format!(
            "{}/text/message/{}/{}",
            self.prefix(),
            self.variant.expect("message variant").upstream,
            self.locale.expect("message locale")
        )
    }

    fn code_route(&self) -> String {
        format!(
            "/admin/v1/secretgenerators/{}",
            self.variant.expect("code variant").upstream
        )
    }
}

fn object(value: &Value, key: &str) -> Result<Value> {
    value
        .get(key)
        .filter(|v| v.is_object())
        .cloned()
        .ok_or(ManagementError::Provider)
}

fn factor_set(value: &Value, key: &str) -> BTreeSet<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect()
}

fn merge(current: &SettingsSnapshot, patch: &Map<String, Value>) -> Map<String, Value> {
    let mut desired = current.settings.clone();
    desired.extend(patch.clone());
    desired
}

impl IdentityManagement {
    pub async fn catalog(&self) -> Result<Value> {
        let raw = self
            .request(Method::GET, "/.well-known/openid-configuration", None, None)
            .await?;
        let languages = raw
            .get("ui_locales_supported")
            .and_then(Value::as_array)
            .ok_or(ManagementError::Provider)?;
        let languages: Vec<_> = languages
            .iter()
            .filter_map(Value::as_str)
            .filter(|locale| valid_locale(locale))
            .collect();

        let mut organizations = Vec::new();
        let mut offset = 0u64;
        loop {
            let response = self
                .request(
                    Method::POST,
                    "/v2/organizations/_search",
                    None,
                    Some(&json!({"query":{"offset":offset.to_string(),"limit":100}})),
                )
                .await?;
            let Some(items) = response.get("result").and_then(Value::as_array) else {
                break;
            };
            for org in items {
                if let (Some(id), Some(name)) = (org["id"].as_str(), org["name"].as_str())
                    && valid_id(id)
                    && self.organization_allowed(id)
                {
                    organizations.push(json!({"id":id,"name":name}));
                }
            }
            if items.len() < 100 {
                break;
            }
            offset += items.len() as u64;
            if offset >= 10_000 {
                return Err(ManagementError::Provider);
            }
        }
        Ok(
            json!({"provider":"zitadel","providerConsole":self.origin.join("/ui/console/").ok(),"instanceSettings":self.allow_instance_settings,"groups":GROUPS,"organizations":organizations,"languages":languages}),
        )
    }

    async fn policy(&self, setting: &Setting<'_>) -> Result<Value> {
        let path = setting.policy_route().ok_or(ManagementError::Invalid)?;
        object(
            &self
                .request(Method::GET, &path, setting.org(), None)
                .await?,
            "policy",
        )
    }

    pub async fn read(&self, setting: &Setting<'_>) -> Result<SettingsSnapshot> {
        let mut can_reset = false;
        let mut inherited = false;
        let mut reference = Value::Null;
        let output = match setting.group.api {
            Api::Policy(_) | Api::Domain | Api::Factors => {
                let policy = self.policy(setting).await?;
                inherited =
                    setting.org().is_some() && policy["isDefault"].as_bool().unwrap_or_default();
                can_reset = setting.org().is_some() && setting.group.api != Api::Factors;
                policy
            }
            Api::IdpLinks => {
                let raw = self.policy(setting).await?;
                inherited =
                    setting.org().is_some() && raw["isDefault"].as_bool().unwrap_or_default();
                let links: Vec<_> = raw["idps"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|item| {
                        let id = item["idpId"].as_str().filter(|id| valid_id(id))?;
                        match item["ownerType"].as_str()? {
                            "IDP_OWNER_TYPE_SYSTEM" => Some(format!("instance:{id}")),
                            "IDP_OWNER_TYPE_ORG" => Some(format!("organization:{id}")),
                            _ => None,
                        }
                    })
                    .collect();
                json!({"identityProviders":links,"details":raw["details"]})
            }
            Api::Branding => {
                let mut active = self.policy(setting).await?;
                let path = format!("{}/policies/label/_preview", setting.prefix());
                let preview = match self.request(Method::GET, &path, setting.org(), None).await {
                    Ok(value) => object(&value, "policy")?,
                    Err(ManagementError::NotFound) => active.clone(),
                    Err(error) => return Err(error),
                };
                inherited = setting.org().is_some()
                    && active["isDefault"].as_bool().unwrap_or_default()
                    && preview["isDefault"].as_bool().unwrap_or_default();
                can_reset = setting.org().is_some();
                active["activeVersion"] = preview["details"].clone();
                active
            }
            Api::Direct(path, key) => {
                let path = format!("/admin/v1/{path}");
                object(&self.request(Method::GET, &path, None, None).await?, key)?
            }
            Api::Oidc => {
                match self
                    .request(Method::GET, "/admin/v1/settings/oidc", None, None)
                    .await
                {
                    Ok(value) => object(&value, "settings")?,
                    Err(ManagementError::NotFound) => {
                        inherited = true;
                        json!({})
                    }
                    Err(error) => return Err(error),
                }
            }
            Api::Restrictions => {
                self.request(Method::GET, "/admin/v1/restrictions", None, None)
                    .await?
            }
            Api::Features => {
                let features = self
                    .request(Method::GET, "/v2/features/instance", None, None)
                    .await?;
                let mut values = Map::new();
                for f in setting.fields() {
                    let value = match f.key {
                        "loginV2Required" => &features["loginV2"]["required"],
                        "loginV2BaseUri" => &features["loginV2"]["baseUri"],
                        key => &features[key]["enabled"],
                    };
                    if !value.is_null() {
                        values.insert(f.key.to_owned(), value.clone());
                    }
                }
                values.insert("providerState".into(), features);
                Value::Object(values)
            }
            Api::Message => {
                let message = object(
                    &self
                        .request(Method::GET, &setting.message_route(), setting.org(), None)
                        .await?,
                    "customText",
                )?;
                inherited = message["isDefault"].as_bool().unwrap_or_default();
                can_reset = true;
                message
            }
            Api::LoginTranslation => {
                let mut payload = setting.translation_context();
                payload["ignoreInheritance"] = json!(true);
                let path = format!("{TRANSLATION_SERVICE}/GetHostedLoginTranslation");
                let raw = self
                    .request(Method::POST, &path, None, Some(&payload))
                    .await?;
                let translations = raw["translations"].as_object().cloned().unwrap_or_default();
                inherited = translations.is_empty();
                can_reset = true;
                json!({"translations":translations,"etag":raw["etag"]})
            }
            Api::Codes => object(
                &self
                    .request(Method::GET, &setting.code_route(), None, None)
                    .await?,
                "secretGenerator",
            )?,
            Api::DefaultLanguage => {
                self.request(Method::GET, "/admin/v1/languages/default", None, None)
                    .await?
            }
            Api::DefaultOrganization => {
                let org = object(
                    &self
                        .request(Method::GET, "/admin/v1/orgs/default", None, None)
                        .await?,
                    "org",
                )?;
                json!({"organization":org["id"]})
            }
            Api::Smtp => {
                let raw = self
                    .request(Method::GET, "/admin/v1/email", None, None)
                    .await?;
                let config = object(&raw, "config")?;
                let mut values = object(&config, "smtp").map_err(|_| ManagementError::NotFound)?;
                reference = json!({"id":config["id"],"host":values["host"],"tls":values["tls"],"user":values["user"]});
                values["description"] = config["description"].clone();
                values["details"] = config["details"].clone();
                values
            }
        };
        let version = json!([
            output["details"],
            output["activeVersion"],
            output["providerState"],
            output["etag"],
            reference
        ]);
        let mut current = snapshot(setting, &output, inherited, can_reset, &version);
        current.provider_reference = reference;
        Ok(current)
    }

    pub async fn write(
        &self,
        setting: &Setting<'_>,
        current: &SettingsSnapshot,
        patch: &Map<String, Value>,
    ) -> Result<()> {
        let desired = Value::Object(merge(current, patch));
        match setting.group.api {
            Api::Policy(_) | Api::Domain | Api::Branding => {
                let path = setting.policy_route().ok_or(ManagementError::Invalid)?;
                let body = if setting.group.api == Api::Policy("login") && current.inherited {
                    let before = self.policy(setting).await?;
                    clone_login(desired, &before)
                } else {
                    desired
                };
                self.request(
                    if current.inherited && setting.org().is_some() {
                        Method::POST
                    } else {
                        Method::PUT
                    },
                    &path,
                    setting.org(),
                    Some(&body),
                )
                .await?;
                if setting.group.api == Api::Branding {
                    self.request(
                        Method::POST,
                        &format!("{path}/_activate"),
                        setting.org(),
                        Some(&json!({})),
                    )
                    .await
                    .map_err(|_| ManagementError::Uncertain)?;
                }
            }
            Api::Direct(path, _) => {
                self.request(
                    Method::PUT,
                    &format!("/admin/v1/{path}"),
                    None,
                    Some(&desired),
                )
                .await?;
            }
            Api::Oidc => {
                self.request(
                    if current.inherited {
                        Method::POST
                    } else {
                        Method::PUT
                    },
                    "/admin/v1/settings/oidc",
                    None,
                    Some(&desired),
                )
                .await?;
            }
            Api::Restrictions => {
                let mut patch = patch.clone();
                if let Some(languages) = patch.remove("allowedLanguages") {
                    if languages.as_array().is_some_and(|items| {
                        items
                            .iter()
                            .any(|locale| !locale.as_str().is_some_and(valid_locale))
                    }) {
                        return Err(ManagementError::Invalid);
                    }
                    patch.insert("allowedLanguages".into(), json!({"list":languages}));
                }
                self.request(
                    Method::PUT,
                    "/admin/v1/restrictions",
                    None,
                    Some(&Value::Object(patch)),
                )
                .await?;
            }
            Api::Features => {
                let mut body = patch.clone();
                if body.contains_key("loginV2Required") || body.contains_key("loginV2BaseUri") {
                    body.remove("loginV2Required");
                    body.remove("loginV2BaseUri");
                    body.insert("loginV2".into(),json!({"required":desired["loginV2Required"],"baseUri":desired["loginV2BaseUri"]}));
                }
                self.request(
                    Method::PUT,
                    "/v2/features/instance",
                    None,
                    Some(&Value::Object(body)),
                )
                .await?;
            }
            Api::Factors => self.write_factors(setting, current, &desired).await?,
            Api::IdpLinks => self.write_idp_links(setting, current, &desired).await?,
            Api::Message => {
                self.request(
                    Method::PUT,
                    &setting.message_route(),
                    setting.org(),
                    Some(&desired),
                )
                .await?;
            }
            Api::LoginTranslation => {
                let mut payload = setting.translation_context();
                payload["translations"] = desired["translations"].clone();
                self.request(
                    Method::POST,
                    &format!("{TRANSLATION_SERVICE}/SetHostedLoginTranslation"),
                    None,
                    Some(&payload),
                )
                .await?;
            }
            Api::Codes => {
                self.request(Method::PUT, &setting.code_route(), None, Some(&desired))
                    .await?;
            }
            Api::DefaultLanguage => {
                let locale = desired["language"]
                    .as_str()
                    .filter(|value| valid_locale(value))
                    .ok_or(ManagementError::Invalid)?;
                self.request(
                    Method::PUT,
                    &format!("/admin/v1/languages/default/{locale}"),
                    None,
                    None,
                )
                .await?;
            }
            Api::DefaultOrganization => {
                let id = desired["organization"]
                    .as_str()
                    .filter(|id| valid_id(id))
                    .ok_or(ManagementError::Invalid)?;
                self.request(
                    Method::PUT,
                    &format!("/admin/v1/orgs/default/{id}"),
                    None,
                    None,
                )
                .await?;
            }
            Api::Smtp => {
                let id = current.provider_reference["id"]
                    .as_str()
                    .filter(|id| valid_id(id))
                    .ok_or(ManagementError::Provider)?;
                let host = current.provider_reference["host"]
                    .as_str()
                    .filter(|host| !host.is_empty())
                    .ok_or(ManagementError::Provider)?;
                let mut body = desired;
                body["host"] = json!(host);
                body["tls"] = json!(
                    current.provider_reference["tls"]
                        .as_bool()
                        .unwrap_or_default()
                );
                body["user"] = json!(
                    current.provider_reference["user"]
                        .as_str()
                        .unwrap_or_default()
                );
                // In Zitadel 4.21 only supplied credential changes are applied.
                // The explicit empty auth case also disables its legacy password conversion.
                body["none"] = json!({});
                self.request(
                    Method::PUT,
                    &format!("/admin/v1/email/smtp/{id}"),
                    None,
                    Some(&body),
                )
                .await?;
            }
        }
        Ok(())
    }

    pub async fn reset(&self, setting: &Setting<'_>) -> Result<()> {
        match setting.group.api {
            Api::Policy(_) | Api::Domain | Api::Branding if setting.org().is_some() => {
                let path = setting.policy_route().ok_or(ManagementError::Invalid)?;
                self.request(Method::DELETE, &path, setting.org(), None)
                    .await?;
            }
            Api::Message => {
                self.request(
                    Method::DELETE,
                    &setting.message_route(),
                    setting.org(),
                    None,
                )
                .await?;
            }
            Api::LoginTranslation => {
                let mut payload = setting.translation_context();
                payload["translations"] = json!({});
                self.request(
                    Method::POST,
                    &format!("{TRANSLATION_SERVICE}/SetHostedLoginTranslation"),
                    None,
                    Some(&payload),
                )
                .await?;
            }
            _ => return Err(ManagementError::Invalid),
        }
        Ok(())
    }

    async fn write_factors(
        &self,
        setting: &Setting<'_>,
        current: &SettingsSnapshot,
        values: &Value,
    ) -> Result<()> {
        let lists = [
            ("secondFactors", "second_factors", SECOND),
            ("multiFactors", "multi_factors", MULTI),
        ];
        for (key, _, allowed) in lists {
            if factor_set(values, key)
                .iter()
                .any(|item| !allowed.contains(&item.as_str()))
            {
                return Err(ManagementError::Invalid);
            }
        }
        if current.inherited && setting.org().is_some() {
            let before = self.policy(setting).await?;
            let desired = super::catalog::LOGIN
                .iter()
                .filter_map(|field| {
                    before
                        .get(field.key)
                        .map(|value| (field.key.to_owned(), value.clone()))
                })
                .collect::<Map<_, _>>();
            let mut initial = clone_login(Value::Object(desired), &before);
            initial["secondFactors"] = values["secondFactors"].clone();
            initial["multiFactors"] = values["multiFactors"].clone();
            self.request(
                Method::POST,
                "/management/v1/policies/login",
                setting.org(),
                Some(&initial),
            )
            .await?;
            return Ok(());
        }
        if setting.org().is_some() && current.settings.get("secondFactors").is_none() {
            return Err(ManagementError::Invalid);
        }
        for (key, endpoint, _) in lists {
            let old = factor_set(&Value::Object(current.settings.clone()), key);
            let new = factor_set(values, key);
            let route = format!("{}/policies/login/{endpoint}", setting.prefix());
            // Install replacement factors before removing old methods.
            for factor in new.difference(&old) {
                self.request(
                    Method::POST,
                    &route,
                    setting.org(),
                    Some(&json!({"type":factor})),
                )
                .await
                .map_err(|_| ManagementError::Uncertain)?;
            }
            for factor in old.difference(&new) {
                self.request(
                    Method::DELETE,
                    &format!("{route}/{factor}"),
                    setting.org(),
                    None,
                )
                .await
                .map_err(|_| ManagementError::Uncertain)?;
            }
        }
        Ok(())
    }

    async fn write_idp_links(
        &self,
        setting: &Setting<'_>,
        current: &SettingsSnapshot,
        desired: &Value,
    ) -> Result<()> {
        let links = factor_set(desired, "identityProviders");
        let validated = links
            .iter()
            .map(|value| idp_link(value))
            .collect::<Result<Vec<_>>>()?;
        if current.inherited {
            let before = self.policy(setting).await?;
            let fields = super::catalog::LOGIN
                .iter()
                .filter_map(|field| {
                    before
                        .get(field.key)
                        .map(|value| (field.key.to_owned(), value.clone()))
                })
                .collect::<Map<_, _>>();
            let mut initial = clone_login(Value::Object(fields), &before);
            initial["idps"] = json!(validated);
            self.request(
                Method::POST,
                "/management/v1/policies/login",
                setting.org(),
                Some(&initial),
            )
            .await?;
            return Ok(());
        }
        let old = factor_set(
            &Value::Object(current.settings.clone()),
            "identityProviders",
        );
        let endpoint = format!("{}/policies/login/idps", setting.prefix());
        for value in links.difference(&old) {
            self.request(
                Method::POST,
                &endpoint,
                setting.org(),
                Some(&idp_link(value)?),
            )
            .await
            .map_err(|_| ManagementError::Uncertain)?;
        }
        for value in old.difference(&links) {
            let link = idp_link(value)?;
            let id = link["idpId"].as_str().ok_or(ManagementError::Invalid)?;
            self.request(
                Method::DELETE,
                &format!("{endpoint}/{id}"),
                setting.org(),
                None,
            )
            .await
            .map_err(|_| ManagementError::Uncertain)?;
        }
        Ok(())
    }
}

fn idp_link(value: &str) -> Result<Value> {
    let (owner, id) = value.split_once(':').ok_or(ManagementError::Invalid)?;
    if !valid_id(id) {
        return Err(ManagementError::Invalid);
    }
    let kind = match owner {
        "instance" => "IDP_OWNER_TYPE_SYSTEM",
        "organization" => "IDP_OWNER_TYPE_ORG",
        _ => return Err(ManagementError::Invalid),
    };
    Ok(json!({"idpId":id,"ownerType":kind}))
}

fn clone_login(mut settings: Value, previous: &Value) -> Value {
    for key in ["secondFactors", "multiFactors"] {
        if let Some(value) = previous.get(key) {
            settings[key] = value.clone();
        }
    }
    settings["idps"] = json!(previous["idps"].as_array().into_iter().flatten().filter_map(|link| {
        Some(json!({"idpId":link["idpId"].as_str()?,"ownerType":link["ownerType"].as_str()?}))
    }).collect::<Vec<_>>());
    settings
}

#[cfg(test)]
mod tests {
    use super::super::{ManagementConfig, Selection};
    use super::*;
    use std::{collections::BTreeSet, path::PathBuf};
    use url::Url;

    #[tokio::test]
    #[ignore = "requires a disposable loopback Zitadel with an active SMTP provider"]
    async fn catalog_reads_the_pinned_zitadel_api() -> anyhow::Result<()> {
        let origin = Url::parse(&std::env::var("SPITZLI_IDENTITY_FIXTURE_ORIGIN")?)?;
        assert_eq!(origin.host_str(), Some("127.0.0.1"));
        let backend = IdentityManagement::open(ManagementConfig::Zitadel {
            origin,
            token_file: PathBuf::from(
                std::env::var_os("SPITZLI_IDENTITY_FIXTURE_TOKEN_FILE")
                    .ok_or_else(|| anyhow::anyhow!("missing fixture token"))?,
            ),
            subjects: BTreeSet::from(["staff-fixture".into()]),
            organization_ids: None,
            allow_instance_settings: true,
            login_redirect_origins: Vec::new(),
        })?;
        let catalog = backend
            .catalog()
            .await
            .map_err(|error| anyhow::anyhow!("catalog: {error:?}"))?;
        let organization = catalog["organizations"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["name"] == "Cloud Demo"))
            .and_then(|item| item["id"].as_str())
            .ok_or_else(|| anyhow::anyhow!("Cloud Demo organization missing"))?;
        for group in GROUPS {
            for scope in ["instance", organization] {
                if scope != "instance" && group.instance_only {
                    continue;
                }
                let selection = Selection {
                    locale: group.locale.then(|| "de".to_owned()),
                    variant: group.variants.first().map(|variant| variant.id.to_owned()),
                };
                let setting = backend
                    .setting(scope, group.id, &selection)
                    .map_err(|error| anyhow::anyhow!("{scope}/{} selector: {error:?}", group.id))?;
                let document = backend
                    .read(&setting)
                    .await
                    .map_err(|error| anyhow::anyhow!("{scope}/{}: {error:?}", group.id))?;
                assert_eq!(document.revision.len(), 64);
                println!(
                    "{}: {}",
                    if scope == "instance" {
                        "instance"
                    } else {
                        "organization"
                    },
                    group.id
                );
            }
        }
        Ok(())
    }
}
