# Zitadel identity provider for Spitzli Cloud

![Plugin icon](assets/icon.svg)

This source release supplies the private Greenfield identity provider. Core selects a named installation for login, administration or organization management.

This repository contains the standalone provider source for Spitzli Cloud Greenfield. The workspace pins the shared Provider SDK to a Git revision.

```sh
cargo build --locked --workspace
```

See the [Spitzli Cloud documentation](https://docs.spitzli.cloud/) for the Core runtime and plugin configuration.

The provider runs with `zitadel-identity-provider --config PATH`. See [the configuration example](provider/config.example.yml).

Start the separately configured provider and bind its endpoint, bearer credential and issuer in Core. Core verifies the selected identity contract, provider name and issuer. Use the [provider configuration example](provider/config.example.yml) for TLS, optional administrative access and directory permissions.
