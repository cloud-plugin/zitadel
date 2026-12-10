# Zitadel identity provider for Spitzli Cloud

This repository contains the standalone provider source for Spitzli Cloud Greenfield. The workspace pins the shared Provider SDK to a Git revision.

```sh
cargo build --locked --workspace
```

See the [Spitzli Cloud documentation](https://docs.spitzli.cloud/) for the Core runtime and plugin configuration.

The provider runs with `zitadel-identity-provider --config PATH`. See [the configuration example](provider/config.example.yml).
