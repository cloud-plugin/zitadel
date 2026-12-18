use std::{collections::BTreeSet, path::PathBuf};

use anyhow::Context as _;
use provider::identity::{Error, Grpc, Provider, Remote};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use wire::{
    identity::{
        AccountRef, ChangeSettingRequest, DescribeRequest, EnsureOrganizationRequest,
        InviteOrganizationAccountRequest, ListMembersRequest, ListOrganizationsRequest,
        OrganizationRef, RemoveOrganizationAccountRequest, SettingKey,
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
    let pat = std::fs::read_to_string(&token_file)?;
    let account = std::env::var("SPITZLI_IDENTITY_FIXTURE_ACCOUNT")?;
    let home = std::env::var("SPITZLI_IDENTITY_FIXTURE_HOME")?;

    let secret = tempfile::NamedTempFile::new()?;
    std::fs::write(secret.path(), uuid::Uuid::new_v4().simple().to_string())?;
    let directory = Directory::open(
        origin.clone(),
        DirectoryConfig {
            token_file: token_file.clone(),
            allow_provisioning: true,
            invitation_application_name: Some("Spitzli test".into()),
            invitation_url_template: None,
            invitation_secret_file: Some(secret.path().into()),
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

        plugin
            .check_organization_account_invitations(DescribeRequest {})
            .await
            .context("invitation capability")?;
        let remove = async |request| {
            let support = plugin
                .check_organization_account_invitations(DescribeRequest {})
                .await?;
            assert!(support.removal_guard);
            plugin.remove_organization_account(request).await
        };
        let invite = InviteOrganizationAccountRequest {
            provisioning_key: "organization-invite-1234567890abcdef1234567890abcdef".into(),
            organization_name: "Spitzli invitation acceptance".into(),
            email: "invitation@example.test".into(),
            given_name: "Lea".into(),
            family_name: "Test".into(),
            context: Some(context()),
            send_invitation: false,
        };
        let prepared = plugin
            .invite_organization_account(invite.clone())
            .await
            .context("prepare tenant invite")?;
        assert_ne!(prepared.external_organization_id, home);
        let invitee = plugin
            .get_account(AccountRef {
                subject: prepared.subject.clone(),
            })
            .await?;
        assert_eq!(invitee.subject, prepared.subject);
        assert_eq!(invitee.email, invite.email);
        assert!(!invitee.email_verified);
        assert_eq!(
            plugin
                .invite_organization_account(InviteOrganizationAccountRequest {
                    email: invite.email.to_ascii_uppercase(),
                    ..invite.clone()
                })
                .await
                .context("retry tenant invite with different email casing")?,
            prepared
        );
        assert_eq!(
            plugin
                .invite_organization_account(InviteOrganizationAccountRequest {
                    email: "different@example.test".into(),
                    ..invite.clone()
                })
                .await,
            Err(Error::Conflict)
        );
        // Zitadel would accept the same email in a second organization. The
        // provider must not: the pending account above already owns it, also
        // under the other key prefix and with different casing.
        let rival = InviteOrganizationAccountRequest {
            provisioning_key: "customer-invite-2026.12:fedcba9876543210".into(),
            organization_name: "Spitzli invitation rival".into(),
            email: "Invitation@Example.test".into(),
            ..invite.clone()
        };
        assert_eq!(
            plugin.invite_organization_account(rival.clone()).await,
            Err(Error::Conflict)
        );
        assert!(
            !remove(RemoveOrganizationAccountRequest {
                allow_verified_accounts: false,
                provisioning_key: rival.provisioning_key.clone(),
                context: Some(context()),
            })
            .await?
            .removed
        );
        let names = || async {
            let page = plugin
                .list_organizations(ListOrganizationsRequest {
                    page: Some(PageRequest {
                        limit: 100,
                        cursor: String::new(),
                    }),
                })
                .await?;
            anyhow::Ok(
                page.organizations
                    .into_iter()
                    .map(|organization| organization.name)
                    .collect::<Vec<_>>(),
            )
        };
        assert!(!names().await?.contains(&rival.organization_name));

        let mailbox = url::Url::parse(&std::env::var("SPITZLI_IDENTITY_FIXTURE_MAILBOX")?)?;
        assert_eq!(mailbox.host_str(), Some("127.0.0.1"));
        assert_eq!(
            plugin
                .invite_organization_account(InviteOrganizationAccountRequest {
                    send_invitation: true,
                    ..invite.clone()
                })
                .await
                .context("send tenant invite")?,
            prepared
        );
        let client = reqwest::Client::builder().no_proxy().build()?;
        let mut delivered = false;
        for _ in 0..50 {
            let messages: Value = client
                .get(mailbox.join("/api/v1/messages")?)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if let Some(message) = messages["messages"].as_array().and_then(|messages| {
                messages
                    .iter()
                    .find(|mail| mail["To"][0]["Address"] == "invitation@example.test")
            }) {
                let id = message["ID"].as_str().context("missing message ID")?;
                let mail: Value = client
                    .get(mailbox.join(&format!("/api/v1/message/{id}"))?)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                let body = mail["Text"]
                    .as_str()
                    .filter(|body| !body.is_empty())
                    .or_else(|| mail["HTML"].as_str())
                    .context("invite mail body missing")?;
                let body = body.replace("&amp;", "&");
                let (link, code) = body
                    .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '(' | ')'))
                    .filter_map(|part| url::Url::parse(part).ok())
                    .filter(|url| url.origin().ascii_serialization() == issuer)
                    .find_map(|url| {
                        url.query_pairs()
                            .find(|(key, _)| key == "code")
                            .map(|(_, code)| code.into_owned())
                            .map(|code| (url, code))
                    })
                    .context("missing local invitation link")?;
                assert!(link.path().starts_with("/ui/login/"));
                let response = client
                    .post(format!(
                        "{issuer}/v2/users/{}/invite_code/verify",
                        prepared.subject
                    ))
                    .bearer_auth(pat.trim())
                    .json(&serde_json::json!({"verificationCode": code}))
                    .send()
                    .await?;
                assert!(
                    response.status().is_success(),
                    "verify invitation returned {}",
                    response.status()
                );

                delivered = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(
            delivered,
            "Zitadel did not deliver the organization invitation"
        );
        assert!(
            plugin
                .get_account(AccountRef {
                    subject: prepared.subject.clone()
                })
                .await?
                .email_verified
        );
        // A retry after acceptance is idempotent and issues no new code.
        assert_eq!(
            plugin
                .invite_organization_account(InviteOrganizationAccountRequest {
                    send_invitation: true,
                    ..invite.clone()
                })
                .await
                .context("retry after acceptance")?,
            prepared
        );

        let removal = RemoveOrganizationAccountRequest {
            allow_verified_accounts: false,
            provisioning_key: invite.provisioning_key.clone(),
            context: Some(context()),
        };
        assert_eq!(
            remove(removal.clone()).await,
            Err(Error::VerifiedAccount)
        );
        assert!(names().await?.contains(&invite.organization_name));
        assert!(
            plugin
                .get_account(AccountRef {
                    subject: prepared.subject.clone()
                })
                .await?
                .email_verified
        );
        let removal = RemoveOrganizationAccountRequest {
            allow_verified_accounts: true,
            ..removal
        };
        // Tenant-writable metadata must not veto an explicit removal.
        let metadata_url = format!(
            "{issuer}/v2/organizations/{}/metadata",
            prepared.external_organization_id
        );
        client
            .post(metadata_url)
            .bearer_auth(pat.trim())
            .json(&serde_json::json!({"metadata":[{
                "key":"spitzli.invitation.foreign", "value":"dGVzdA=="
            }]}))
            .send()
            .await?
            .error_for_status()?;
        let removed = remove(removal.clone())
            .await
            .context("remove tenant invitee")?;
        assert!(removed.removed);
        assert_eq!(
            removed.external_organization_id,
            prepared.external_organization_id
        );
        assert_eq!(
            plugin
                .get_account(AccountRef {
                    subject: prepared.subject.clone()
                })
                .await,
            Err(Error::NotFound)
        );
        // Idempotent; the home organization is untouched.
        assert!(!remove(removal).await?.removed);
        plugin
            .get_organization(OrganizationRef {
                external_id: home.clone(),
            })
            .await
            .context("home organization survives removal")?;
        // Only invitation keys remove anything. The organization provisioned
        // above is out of reach, and so is a key that was never invited.
        assert_eq!(
            remove(RemoveOrganizationAccountRequest {
                allow_verified_accounts: false,
                provisioning_key: "spitzli-local-test-org".into(),
                context: Some(context()),
            })
            .await,
            Err(Error::Invalid)
        );
        assert!(
            names()
                .await?
                .contains(&"Spitzli plugin round-trip".to_owned())
        );
        // With the first account gone its email is free for the other key.
        let second = plugin
            .invite_organization_account(rival.clone())
            .await
            .context("invite under the customer prefix")?;
        assert_ne!(
            second.external_organization_id,
            prepared.external_organization_id
        );
        assert!(names().await?.contains(&rival.organization_name));
        let removal = RemoveOrganizationAccountRequest {
            allow_verified_accounts: false,
            provisioning_key: rival.provisioning_key.clone(),
            context: Some(context()),
        };
        assert!(remove(removal.clone()).await?.removed);
        assert!(!remove(removal).await?.removed);
        assert!(names().await?.contains(&rival.organization_name));
        assert_eq!(plugin.invite_organization_account(invite.clone()).await, Err(Error::Uncertain));
        let next = InviteOrganizationAccountRequest {
            provisioning_key: "organization-invite-new-machine-test".into(),
            organization_name: "Spitzli machine guard".into(),
            ..invite.clone()
        };
        let again = plugin.invite_organization_account(next.clone()).await?;
        // A machine created after the invitation must survive even staff approval.
        let machine: Value = client
            .post(format!("{issuer}/v2/users/new"))
            .bearer_auth(pat.trim())
            .json(&serde_json::json!({
                "organizationId": again.external_organization_id,
                "username": "guard-machine", "machine": {"name": "Guard machine"}
            }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let machine_id = machine["id"].as_str().context("missing machine ID")?;
        let machine_url = format!("{issuer}/v2/users/{machine_id}");
        let wait_for_machine = async |expected: bool| -> anyhow::Result<()> {
            let query = serde_json::json!({
                "queries":[{"organizationIdQuery":{"organizationId":again.external_organization_id}}]
            });
            for _ in 0..30 {
                let users: Value = client
                    .post(format!("{issuer}/v2/users"))
                    .bearer_auth(pat.trim())
                    .json(&query)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                if let Some(users) = users["result"].as_array()
                    && users.iter().any(|u| u["userId"] == again.subject)
                    && users.iter().any(|u| u["userId"] == machine_id) == expected
                {
                    return Ok(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            anyhow::bail!("machine visibility did not converge");
        };
        wait_for_machine(true).await?;
        for allow_verified_accounts in [false, true] {
            assert_eq!(
                remove(RemoveOrganizationAccountRequest {
                    allow_verified_accounts,
                    provisioning_key: next.provisioning_key.clone(),
                    context: Some(context()),
                })
                .await,
                Err(Error::ForeignAccount)
            );
        }
        client
            .get(&machine_url)
            .bearer_auth(pat.trim())
            .send()
            .await?
            .error_for_status()?;
        // Simulate manual resolution in the disposable directory.
        client
            .delete(machine_url)
            .bearer_auth(pat.trim())
            .send()
            .await?
            .error_for_status()?;
        wait_for_machine(false).await?;
        assert!(
            remove(RemoveOrganizationAccountRequest {
                allow_verified_accounts: false,
                provisioning_key: next.provisioning_key.clone(),
                context: Some(context()),
            })
            .await?
            .removed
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

#[tokio::test]
#[ignore = "requires disposable local Zitadel 4.21 with an instance admin PAT"]
async fn invitee_only_removal() -> anyhow::Result<()> {
    use std::time::Duration;
    use zitadel_identity_provider::directory::DirectoryError;

    let origin = url::Url::parse(&std::env::var("SPITZLI_IDENTITY_FIXTURE_ORIGIN")?)?;
    assert_eq!(origin.host_str(), Some("127.0.0.1"));
    let token_file = PathBuf::from(std::env::var("SPITZLI_IDENTITY_FIXTURE_TOKEN_FILE")?);
    let pat = zeroize::Zeroizing::new(std::fs::read_to_string(&token_file)?);
    let secret = tempfile::NamedTempFile::new()?;
    std::fs::write(secret.path(), uuid::Uuid::new_v4().simple().to_string())?;
    let directory = Directory::open(
        origin.clone(),
        DirectoryConfig {
            token_file,
            allow_provisioning: true,
            invitation_application_name: Some("Removal test".into()),
            invitation_url_template: None,
            invitation_secret_file: Some(secret.path().into()),
        },
    )?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;
    let invite = async || {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let key = format!("organization-invite-{nonce}");
        let account = directory
            .invite_account(&InviteOrganizationAccountRequest {
                provisioning_key: key.clone(),
                organization_name: format!("Removal {nonce}"),
                email: format!("{nonce}@example.test"),
                given_name: "Removal".into(),
                family_name: "Test".into(),
                context: Some(context()),
                send_invitation: false,
            })
            .await
            .unwrap();
        (key, account.external_organization_id, account.subject)
    };
    let wait_for_state = async |id: &str, active: bool| -> anyhow::Result<()> {
        for _ in 0..100 {
            if directory
                .get(id)
                .await
                .is_ok_and(|org| org.active == active)
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        anyhow::bail!("organization state did not converge");
    };

    for already_inactive in [false, true] {
        let (key, id, subject) = invite().await;
        wait_for_state(&id, true).await?;
        if already_inactive {
            client
                .post(origin.join(&format!("/v2/organizations/{id}/deactivate"))?)
                .bearer_auth(pat.trim())
                .send()
                .await?
                .error_for_status()?;
            wait_for_state(&id, false).await?;
        }
        let result = directory.remove_account(&key, false).await.unwrap();
        assert!(result.removed);
        assert_eq!(result.external_organization_id, id);
        wait_for_state(&id, false).await?;
        assert_eq!(
            directory.account(&subject).await,
            Err(DirectoryError::NotFound)
        );
        let absent = directory.remove_account(&key, false).await.unwrap();
        assert!(!absent.removed);
        assert_eq!(absent.external_organization_id, id);
        assert!(!directory.get(&id).await.unwrap().active);
    }

    let (key, id, subject) = invite().await;
    wait_for_state(&id, true).await?;
    directory.account(&subject).await.unwrap();
    // Join just after the user DELETE, during the post-delete projection wait.
    let add_machine = async {
        tokio::time::timeout(Duration::from_secs(5), async {
            while directory.account(&subject).await != Err(DirectoryError::NotFound) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        let created: Value = client
            .post(origin.join("/v2/users/new")?)
            .bearer_auth(pat.trim())
            .json(&serde_json::json!({
                "organizationId": id, "username": format!("late-{id}"),
                "machine": {"name": "Late machine"}
            }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok::<_, anyhow::Error>(
            created["id"]
                .as_str()
                .context("missing machine ID")?
                .to_owned(),
        )
    };
    let (result, machine) = tokio::join!(directory.remove_account(&key, true), add_machine);
    let machine_url = origin.join(&format!("/v2/users/{}", machine?))?;
    let result = result.unwrap();
    assert!(result.removed);
    assert_eq!(result.external_organization_id, id);
    assert_eq!(
        directory.account(&subject).await,
        Err(DirectoryError::NotFound)
    );
    assert_eq!(
        directory.remove_account(&key, true).await,
        Err(DirectoryError::ForeignAccount)
    );
    assert!(directory.get(&id).await.unwrap().active);
    client
        .get(machine_url)
        .bearer_auth(pat.trim())
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}
