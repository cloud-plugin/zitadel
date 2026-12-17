use std::time::Duration;

use provider::identity::{CONTRACT, Call, Error, Provider};
use tokio::sync::Mutex;
use url::Url;
use wire::identity::{
    AccountRef, Capabilities, Catalog, ChangeSettingRequest, Description, DirectoryMember,
    EnsureOrganizationRequest, ExternalOrganization, ListMembersRequest, ListOrganizationsRequest,
    MemberPage, OrganizationPage, OrganizationRef, SettingKey, SettingSnapshot,
};

use crate::{
    directory::{Directory, DirectoryError},
    management::{IdentityManagement, ManagementError, Selection, Setting, SettingsSnapshot},
};

pub struct Zitadel {
    issuer: String,
    authentication: bool,
    management: Option<IdentityManagement>,
    directory: Option<Directory>,
    changes: Mutex<()>,
}

impl Zitadel {
    pub fn new(
        issuer: String,
        authentication: bool,
        management: Option<IdentityManagement>,
        directory: Option<Directory>,
    ) -> anyhow::Result<Self> {
        let origin = Url::parse(&issuer)?;
        crate::check_zitadel_origin(&origin)?;
        anyhow::ensure!(
            origin.as_str().trim_end_matches('/') == issuer,
            "Zitadel issuer must use the canonical origin without a trailing slash"
        );
        anyhow::ensure!(
            management
                .as_ref()
                .is_none_or(|admin| admin.origin() == &origin),
            "Zitadel management and provider issuer must match"
        );
        anyhow::ensure!(
            authentication || management.is_some() || directory.is_some(),
            "at least one Zitadel provider capability must be enabled"
        );
        Ok(Self {
            issuer,
            authentication,
            management,
            directory,
            changes: Mutex::new(()),
        })
    }

    fn management(&self) -> Result<&IdentityManagement, Error> {
        self.management.as_ref().ok_or(Error::Unsupported)
    }

    fn directory(&self) -> Result<&Directory, Error> {
        self.directory.as_ref().ok_or(Error::Unsupported)
    }
}

impl From<ManagementError> for Error {
    fn from(error: ManagementError) -> Self {
        match error {
            ManagementError::Invalid => Self::Invalid,
            ManagementError::Rejected => Self::Rejected,
            ManagementError::NotFound => Self::NotFound,
            ManagementError::Uncertain => Self::Uncertain,
            ManagementError::Provider => Self::Unavailable,
        }
    }
}

impl From<DirectoryError> for Error {
    fn from(error: DirectoryError) -> Self {
        match error {
            DirectoryError::Invalid => Self::Invalid,
            DirectoryError::NotFound => Self::NotFound,
            DirectoryError::Forbidden => Self::Forbidden,
            DirectoryError::Conflict => Self::Conflict,
            DirectoryError::VerifiedAccount => Self::VerifiedAccount,
            DirectoryError::ForeignAccount => Self::ForeignAccount,
            DirectoryError::Unavailable | DirectoryError::Protocol => Self::Unavailable,
            DirectoryError::Uncertain => Self::Uncertain,
        }
    }
}

fn selector<'a>(
    management: &IdentityManagement,
    key: &'a SettingKey,
    choice: &'a Selection,
) -> Result<Setting<'a>, Error> {
    Ok(management.setting(&key.scope, &key.group, choice)?)
}

fn selection(key: &SettingKey) -> Selection {
    Selection {
        locale: (!key.locale.is_empty()).then(|| key.locale.clone()),
        variant: (!key.variant.is_empty()).then(|| key.variant.clone()),
    }
}

fn snapshot(value: SettingsSnapshot) -> Result<SettingSnapshot, Error> {
    Ok(SettingSnapshot {
        json: serde_json::to_vec(&value).map_err(|_| Error::Unavailable)?,
    })
}

impl Provider for Zitadel {
    fn describe(&self) -> Call<'_, Description> {
        Box::pin(async {
            Ok(Description {
                contract: CONTRACT.into(),
                name: "zitadel".into(),
                oidc_issuer: self.issuer.clone(),
                capabilities: Some(Capabilities {
                    authentication: self.authentication,
                    administration: self.management.is_some(),
                    organizations: self.directory.is_some(),
                    organization_provisioning: self
                        .directory
                        .as_ref()
                        .is_some_and(Directory::can_provision),
                    directory_accounts: self.directory.is_some(),
                    directory_members: self.directory.is_some(),
                    directory_groups: false,
                    directory_group_members: false,
                }),
            })
        })
    }

    fn catalog(&self) -> Call<'_, Catalog> {
        Box::pin(async {
            let value = self.management()?.catalog().await?;
            Ok(Catalog {
                json: serde_json::to_vec(&value).map_err(|_| Error::Unavailable)?,
            })
        })
    }

    fn read_setting(&self, key: SettingKey) -> Call<'_, SettingSnapshot> {
        Box::pin(async move {
            let management = self.management()?;
            let choice = selection(&key);
            let setting = selector(management, &key, &choice)?;
            snapshot(management.read(&setting).await?)
        })
    }

    fn change_setting(&self, request: ChangeSettingRequest) -> Call<'_, SettingSnapshot> {
        Box::pin(async move {
            let management = self.management()?;
            let key = request.key.ok_or(Error::Invalid)?;
            let context = request.context.ok_or(Error::Invalid)?;
            let choice = selection(&key);
            let setting = selector(management, &key, &choice)?;
            let patch = if request.reset {
                if !request.patch_json.is_empty() {
                    return Err(Error::Invalid);
                }
                None
            } else {
                let input =
                    serde_json::from_slice(&request.patch_json).map_err(|_| Error::Invalid)?;
                Some(management.validate(&setting, &input)?)
            };
            let _guard = self.changes.lock().await;
            let current = management.read(&setting).await?;
            if request.expected_revision != current.revision {
                return Err(Error::Stale);
            }
            if patch.is_none() && !current.can_reset {
                return Err(Error::Invalid);
            }
            let matches = |value: &SettingsSnapshot| match &patch {
                Some(patch) => patch
                    .iter()
                    .all(|(key, item)| value.settings.get(key) == Some(item)),
                None => value.inherited,
            };
            if matches(&current) {
                return snapshot(current);
            }
            let result = match &patch {
                Some(patch) => management.write(&setting, &current, patch).await,
                None => management.reset(&setting).await,
            };
            if let Err(
                ManagementError::Invalid | ManagementError::Rejected | ManagementError::NotFound,
            ) = result
            {
                result?;
            }
            for delay in [0, 100, 300] {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                if let Ok(updated) = management.read(&setting).await
                    && matches(&updated)
                {
                    tracing::info!(
                        request_id = context.request_id,
                        scope = key.scope,
                        group = key.group,
                        "Zitadel setting confirmed"
                    );
                    return snapshot(updated);
                }
            }
            tracing::warn!(
                request_id = context.request_id,
                scope = key.scope,
                group = key.group,
                "Zitadel setting outcome unconfirmed"
            );
            Err(Error::Uncertain)
        })
    }

    fn list_organizations(&self, input: ListOrganizationsRequest) -> Call<'_, OrganizationPage> {
        Box::pin(async move {
            let page = input.page.unwrap_or_default();
            Ok(self.directory()?.list(&page.cursor, page.limit).await?)
        })
    }

    fn get_organization(&self, input: OrganizationRef) -> Call<'_, ExternalOrganization> {
        Box::pin(async move { Ok(self.directory()?.get(&input.external_id).await?) })
    }

    fn ensure_organization(
        &self,
        input: EnsureOrganizationRequest,
    ) -> Call<'_, ExternalOrganization> {
        Box::pin(async move {
            let context = input.context.ok_or(Error::Invalid)?;
            let outcome = self
                .directory()?
                .ensure(&input.provisioning_key, &input.name)
                .await;
            tracing::info!(
                request_id = context.request_id,
                confirmed = outcome.is_ok(),
                "Zitadel organization provisioning checked"
            );
            Ok(outcome?)
        })
    }

    fn check_organization_account_invitations(
        &self,
        _: wire::identity::DescribeRequest,
    ) -> Call<'_, wire::identity::OrganizationAccountInvitationSupport> {
        Box::pin(async move {
            if !self.directory()?.can_invite() {
                return Err(Error::Unsupported);
            }
            Ok(wire::identity::OrganizationAccountInvitationSupport {
                removal_guard: true,
            })
        })
    }

    fn invite_organization_account(
        &self,
        input: wire::identity::InviteOrganizationAccountRequest,
    ) -> Call<'_, wire::identity::OrganizationAccountInvitation> {
        Box::pin(async move {
            let context = input.context.as_ref().ok_or(Error::Invalid)?;
            let result = self.directory()?.invite_account(&input).await;
            // The error kind carries no account data.
            tracing::info!(
                request_id = context.request_id,
                succeeded = result.is_ok(),
                error = ?result.as_ref().err(),
                "Zitadel tenant invitation requested"
            );
            Ok(result?)
        })
    }

    fn remove_organization_account(
        &self,
        input: wire::identity::RemoveOrganizationAccountRequest,
    ) -> Call<'_, wire::identity::OrganizationAccountRemoval> {
        Box::pin(async move {
            let context = input.context.as_ref().ok_or(Error::Invalid)?;
            let directory = self.directory()?;
            let organization_id = directory
                .removal_organization_id(&input.provisioning_key)
                .ok();
            let result = directory
                .remove_account(&input.provisioning_key, input.allow_verified_accounts)
                .await;
            tracing::info!(
                request_id = context.request_id,
                external_organization_id = organization_id.as_deref(),
                allow_verified_accounts = input.allow_verified_accounts,
                outcome = match &result {
                    Ok(removal) if removal.removed => "removed",
                    Ok(_) => "absent",
                    Err(_) => "failed",
                },
                error = ?result.as_ref().err(),
                "Zitadel tenant organization removal requested"
            );
            Ok(result?)
        })
    }

    fn get_account(&self, input: AccountRef) -> Call<'_, DirectoryMember> {
        Box::pin(async move { Ok(self.directory()?.account(&input.subject).await?) })
    }

    fn list_organization_members(&self, input: ListMembersRequest) -> Call<'_, MemberPage> {
        Box::pin(async move {
            let page = input.page.unwrap_or_default();
            Ok(self
                .directory()?
                .members(&input.organization_id, &page.cursor, page.limit)
                .await?)
        })
    }
}
