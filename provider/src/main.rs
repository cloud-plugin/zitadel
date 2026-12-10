use std::path::PathBuf;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let [flag, file] = arguments.as_slice() else {
        anyhow::bail!("usage: zitadel-identity-provider --config PATH");
    };
    anyhow::ensure!(flag == "--config", "expected --config PATH");
    zitadel_identity_provider::serve(&PathBuf::from(file)).await
}
