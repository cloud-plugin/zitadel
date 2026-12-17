pub mod directory;
pub mod management;

pub(crate) fn check_zitadel_origin(origin: &url::Url) -> anyhow::Result<()> {
    anyhow::ensure!(
        (origin.scheme() == "https"
            || (origin.scheme() == "http"
                && matches!(origin.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))))
            && origin.path() == "/"
            && origin.host().is_some()
            && origin.username().is_empty()
            && origin.password().is_none()
            && origin.query().is_none()
            && origin.fragment().is_none(),
        "Zitadel requires a bare HTTPS origin or a loopback test origin"
    );
    Ok(())
}

mod plugin;
pub use plugin::Zitadel;

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::Context as _;
use provider::identity::Grpc;
use serde::Deserialize;
use tonic::transport::{Identity, Server, ServerTlsConfig};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceConfig {
    listen: SocketAddr,
    issuer: String,
    token_file: PathBuf,
    #[serde(default = "authentication_default")]
    authentication: bool,
    tls: Option<TlsConfig>,
    management: Option<management::ManagementConfig>,
    directory: Option<directory::DirectoryConfig>,
}

fn authentication_default() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsConfig {
    certificate_file: PathBuf,
    key_file: PathBuf,
}

pub async fn serve(path: &Path) -> anyhow::Result<()> {
    let mut config: ServiceConfig =
        yaml_serde::from_slice(&std::fs::read(path)?).map_err(|error| {
            anyhow::anyhow!("invalid Zitadel provider YAML at {:?}", error.location())
        })?;
    let root = path.parent().unwrap_or_else(|| Path::new("."));
    let origin = url::Url::parse(&config.issuer)?;
    let management = config
        .management
        .take()
        .map(|mut settings| {
            settings.resolve_paths(root);
            management::IdentityManagement::for_plugin(settings)
        })
        .transpose()?;
    let directory = config
        .directory
        .map(|mut settings| {
            settings.token_file = root.join(settings.token_file);
            settings.invitation_secret_file = settings.invitation_secret_file.map(|p| root.join(p));
            settings.invitation_state_dir = settings.invitation_state_dir.map(|p| root.join(p));
            directory::Directory::open(origin, settings)
        })
        .transpose()?;
    let provider = Zitadel::new(config.issuer, config.authentication, management, directory)?;
    let token = directory::private_token(&root.join(config.token_file))
        .context("read Core-to-provider credential")?;
    let token = token
        .to_str()?
        .strip_prefix("Bearer ")
        .expect("credential is a bearer token");
    let service = Grpc::new(provider, token)?.into_service();
    let mut server = Server::builder();
    if let Some(tls) = config.tls {
        server = server.tls_config(ServerTlsConfig::new().identity(Identity::from_pem(
            std::fs::read(root.join(tls.certificate_file))?,
            std::fs::read(root.join(tls.key_file))?,
        )))?;
    } else {
        anyhow::ensure!(
            config.listen.ip().is_loopback(),
            "Zitadel provider requires TLS outside loopback"
        );
    }
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    server
        .add_service(service)
        .serve_with_shutdown(config.listen, async {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
        })
        .await?;
    Ok(())
}
