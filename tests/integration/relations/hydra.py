# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Deploy the identity platform one charm at a time."""

from asyncio import gather

from pytest_operator.plugin import OpsTest

JAMMY_BASE = "ubuntu@22.04"
RESOLUTE_BASE = "ubuntu@26.04"


async def juju_cli_deploy(
    ops: OpsTest,
    charm: str,
    app: str,
    channel: str,
    base: str | None = None,
    revision: int | None = None,
    trust: bool = True,
    resources: dict[str, str] | None = None,
    config: dict[str, str] | None = None,
):
    """Run `juju deploy` through the CLI, in the model of `$ops`"""
    args = ["deploy", charm, app, "--channel", channel]
    if base is not None:
        args += ["--base", base]
    if revision is not None:
        args += ["--revision", str(revision)]
    if trust:
        args.append("--trust")
    for name, image in (resources or {}).items():
        args += ["--resource", f"{name}={image}"]
    for key, value in (config or {}).items():
        args += ["--config", f"{key}={value}"]
    # Use the juju CLI instead of `model.deploy`: libjuju can't pass OCI image resources for Charmhub charms.
    await ops.juju(*args, check=True, fail_msg=f"Failed to deploy {app}")


async def deploy_hydra(ops: OpsTest):
    """Deploy Hydra, the OAuth 2.0 and OpenID Connect server."""
    await juju_cli_deploy(
        ops,
        "hydra",
        "hydra",
        channel="latest/edge",
        revision=339,
        base=JAMMY_BASE,
        resources={"oci-image": "ghcr.io/canonical/hydra:2.3.0-canonical"},
    )


async def deploy_kratos(ops: OpsTest):
    """Deploy Kratos, the identity and user management service."""
    await juju_cli_deploy(
        ops,
        "kratos",
        "kratos",
        channel="latest/edge",
        revision=500,
        base=JAMMY_BASE,
        resources={"oci-image": "ghcr.io/canonical/kratos:1.3.1"},
    )


async def deploy_kratos_external_idp_integrator(ops: OpsTest):
    """Deploy the integrator for an external identity provider."""
    await juju_cli_deploy(
        ops,
        "kratos-external-idp-integrator",
        "kratos-external-idp-integrator",
        channel="latest/stable",
        base=JAMMY_BASE,
        trust=False,
    )


async def deploy_login_ui(ops: OpsTest):
    """Deploy the identity platform login UI."""
    await juju_cli_deploy(
        ops,
        "identity-platform-login-ui-operator",
        "identity-platform-login-ui-operator",
        channel="latest/edge",
        revision=146,
        base=JAMMY_BASE,
        resources={"oci-image": "ghcr.io/canonical/identity-platform-login-ui:v0.21.2"},
    )


async def deploy_postgresql(ops: OpsTest):
    """Deploy PostgreSQL, the database for Hydra and Kratos."""
    await juju_cli_deploy(
        ops,
        "postgresql-k8s",
        "postgresql-k8s",
        channel="14/stable",
        base=JAMMY_BASE,
        config={"plugin_pg_trgm_enable": "true", "plugin_btree_gin_enable": "true"},
        resources={
            "postgresql-image": "ghcr.io/canonical/charmed-postgresql@sha256:e2283194f7f8d9997fb06f0fd1ab0ec3938ce73ac001133bd8fd393ebe83acc7"
        },
    )


async def deploy_self_signed_certificates(ops: OpsTest):
    """Deploy the self-signed certificates provider."""
    await juju_cli_deploy(
        ops,
        "self-signed-certificates",
        "self-signed-certificates",
        channel="1/stable",
        trust=False,
    )


async def deploy_traefik_admin(ops: OpsTest):
    """Deploy the Traefik ingress for admin endpoints."""
    await juju_cli_deploy(
        ops,
        "traefik-k8s",
        "traefik-admin",
        channel="latest/stable",
        base=RESOLUTE_BASE,
        resources={"traefik-image": "docker.io/ubuntu/traefik:2-22.04"},
    )


async def deploy_traefik_public(ops: OpsTest):
    """Deploy the Traefik ingress for public endpoints."""
    await juju_cli_deploy(
        ops,
        "traefik-k8s",
        "traefik-public",
        channel="latest/stable",
        base=RESOLUTE_BASE,
        resources={"traefik-image": "docker.io/ubuntu/traefik:2-22.04"},
    )


async def deploy_identity_platform(ops: OpsTest):
    """Deploy the 8 identity bundle apps, relate them, and wait for them to settle.

    `ops` must be the OpsTest of the Kubernetes model.
    """
    await gather(
        deploy_hydra(ops),
        deploy_kratos(ops),
        deploy_kratos_external_idp_integrator(ops),
        deploy_login_ui(ops),
        deploy_postgresql(ops),
        deploy_self_signed_certificates(ops),
        deploy_traefik_admin(ops),
        deploy_traefik_public(ops),
    )

    await gather(
        ops.model.integrate("hydra:pg-database", "postgresql-k8s:database"),
        ops.model.integrate("kratos:pg-database", "postgresql-k8s:database"),
        ops.model.integrate("kratos:hydra-endpoint-info", "hydra:hydra-endpoint-info"),
        ops.model.integrate(
            "kratos-external-idp-integrator:kratos-external-idp", "kratos:kratos-external-idp"
        ),
        ops.model.integrate("hydra:admin-ingress", "traefik-admin:ingress"),
        ops.model.integrate("hydra:public-ingress", "traefik-public:ingress"),
        ops.model.integrate("kratos:admin-ingress", "traefik-admin:ingress"),
        ops.model.integrate("kratos:public-ingress", "traefik-public:ingress"),
        ops.model.integrate(
            "identity-platform-login-ui-operator:ingress", "traefik-public:ingress"
        ),
        ops.model.integrate(
            "identity-platform-login-ui-operator:hydra-endpoint-info", "hydra:hydra-endpoint-info"
        ),
        ops.model.integrate(
            "identity-platform-login-ui-operator:ui-endpoint-info", "hydra:ui-endpoint-info"
        ),
        ops.model.integrate(
            "identity-platform-login-ui-operator:ui-endpoint-info", "kratos:ui-endpoint-info"
        ),
        ops.model.integrate(
            "identity-platform-login-ui-operator:kratos-info", "kratos:kratos-info"
        ),
        ops.model.integrate("traefik-admin:certificates", "self-signed-certificates:certificates"),
        ops.model.integrate(
            "traefik-public:certificates", "self-signed-certificates:certificates"
        ),
    )

    # kratos-external-idp-integrator stays blocked (no client_secret), same as with the bundle
    await ops.model.wait_for_idle(
        apps=[
            "hydra",
            "kratos",
            "identity-platform-login-ui-operator",
            "postgresql-k8s",
            "self-signed-certificates",
            "traefik-admin",
            "traefik-public",
        ],
        raise_on_blocked=False,
        status="active",
        timeout=1000,
    )
