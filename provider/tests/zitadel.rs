use std::{collections::BTreeSet, path::PathBuf};

use anyhow::Context as _;
use provider::identity::{Error, Grpc, Provider, Remote};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use wire::{
    identity::{
        AccountRef, ChangeSettingRequest, EnsureOrganizationRequest, ListMembersRequest,
        ListOrganizationsRequest, OrganizationRef, SettingKey,
    },
    provider_common::{PageRequest, RequestContext},
};
use zitadel_identity_provider::{
    Zitadel,
    directory::{Directory, DirectoryConfig},
    management::{IdentityManagement, ManagementConfig},
};

fn context() -> RequestContext {
    RequestContext {
        request_id: "72aabbe0a4b64d8ebef2048b3530539b".into(),
    }
}

#[tokio::test]
#[ignore = "run via just test-identity-zitadel against disposable Zitadel"]
async fn remote_provider_round_trip() -> anyhow::Result<()> {
    let issuer = std::env::var("SPITZLI_IDENTITY_FIXTURE_ORIGIN")?;
    let origin = url::Url::parse(&issuer)?;
    assert_eq!(origin.host_str(), Some("127.0.0.1"));
    let token_file = PathBuf::from(std::env::var("SPITZLI_IDENTITY_FIXTURE_TOKEN_FILE")?);
    let account = std::env::var("SPITZLI_IDENTITY_FIXTURE_ACCOUNT")?;
    let home = std::env::var("SPITZLI_IDENTITY_FIXTURE_HOME")?;

    let directory = Directory::open(
        origin.clone(),
        DirectoryConfig {
            token_file: token_file.clone(),
            allow_provisioning: true,
        },
    )?;
    let management = IdentityManagement::open(ManagementConfig::Zitadel {
        origin,
        token_file,
        subjects: BTreeSet::from(["local-fixture".into()]),
        organization_ids: Some(vec![home.clone()]),
        allow_instance_settings: false,
        login_redirect_origins: Vec::new(),
    })?;
    let handler = Zitadel::new(issuer.clone(), true, Some(management), Some(directory))?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let credential = "local-only-spitzli-zitadel-grpc-fixture";
    let service = Grpc::new(handler, credential)?.into_service();
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
    });
    let plugin = Remote::new(endpoint, credential)?;
    let result = async {
        let description = plugin.describe().await.context("describe instance")?;
        assert_eq!(description.oidc_issuer, issuer);
        assert!(description.capabilities.unwrap().organization_provisioning);
        let page = plugin
            .list_organizations(ListOrganizationsRequest {
                page: Some(PageRequest {
                    limit: 1,
                    cursor: String::new(),
                }),
            })
            .await
            .context("list organizations")?;
        assert_eq!(page.organizations.len(), 1);
        assert!(!page.next_cursor.is_empty());
        let human = plugin
            .get_account(AccountRef {
                subject: account.clone(),
            })
            .await
            .context("get account")?;
        assert_eq!(human.subject, account);
        assert!(human.email_verified && human.active);
        let members = plugin
            .list_organization_members(ListMembersRequest {
                organization_id: home.clone(),
                page: Some(PageRequest {
                    limit: 50,
                    cursor: String::new(),
                }),
            })
            .await
            .context("list members in home directory")?;
        assert!(
            members
                .members
                .iter()
                .any(|member| member.subject == account)
        );
        let input = EnsureOrganizationRequest {
            provisioning_key: "spitzli-local-test-org".into(),
            name: "Spitzli plugin round-trip".into(),
            context: Some(context()),
        };
        let created = plugin
            .ensure_organization(input.clone())
            .await
            .context("create organization")?;
        assert!(created.active);
        assert_eq!(plugin.ensure_organization(input.clone()).await?, created);
        assert_eq!(
            plugin
                .ensure_organization(EnsureOrganizationRequest {
                    name: "Different name".into(),
                    ..input
                })
                .await,
            Err(Error::Conflict)
        );
        assert_eq!(
            plugin
                .get_organization(OrganizationRef {
                    external_id: created.external_id.clone()
                })
                .await?,
            created
        );
        assert!(
            plugin
                .list_organization_members(ListMembersRequest {
                    organization_id: created.external_id,
                    page: Some(PageRequest {
                        limit: 50,
                        cursor: String::new()
                    }),
                })
                .await?
                .members
                .is_empty()
        );

        let key = SettingKey {
            scope: home,
            group: "login".into(),
            ..SettingKey::default()
        };
        let before: Value = serde_json::from_slice(
            &plugin
                .read_setting(key.clone())
                .await
                .context("read Zitadel login settings")?
                .json,
        )?;
        assert_eq!(before["inherited"], true);
        let revision = before["revision"].as_str().expect("settings revision");
        let patch = ChangeSettingRequest {
            key: Some(key.clone()),
            context: Some(context()),
            expected_revision: revision.into(),
            patch_json: br#"{"forceMfa":true}"#.to_vec(),
            reset: false,
        };
        let updated: Value = serde_json::from_slice(
            &plugin
                .change_setting(patch.clone())
                .await
                .context("write Zitadel login settings")?
                .json,
        )?;
        assert_eq!(updated["settings"]["forceMfa"], true);
        assert_ne!(updated["revision"], before["revision"]);
        assert_eq!(plugin.change_setting(patch).await, Err(Error::Stale));
        let reset: Value = serde_json::from_slice(
            &plugin
                .change_setting(ChangeSettingRequest {
                    key: Some(key),
                    context: Some(context()),
                    expected_revision: updated["revision"]
                        .as_str()
                        .expect("updated revision")
                        .into(),
                    patch_json: Vec::new(),
                    reset: true,
                })
                .await?
                .json,
        )?;
        assert_eq!(reset["inherited"], true);
        Ok(())
    }
    .await;
    task.abort();
    result
}
