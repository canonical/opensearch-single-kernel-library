# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Unit test for opensearch tls manager."""

import itertools
import re
import uuid
from datetime import datetime, timedelta
from unittest import mock
from unittest.mock import MagicMock, PropertyMock, call

import pytest
import responses
from cryptography import x509
from cryptography.x509.oid import NameOID
from ops import MaintenanceStatus, ModelError

from opensearch_single_kernel.common.constants import (
    CERTS_EXPIRATION_DATE_FORMAT,
    CLIENT_RELATION,
    STATUS_PEERS_RELATION,
    CertType,
    DeploymentType,
    Scope,
    StartMode,
    State,
    StoreType,
)
from opensearch_single_kernel.common.exceptions import OpenSearchCmdError
from opensearch_single_kernel.common.statuses import TlsStatuses
from opensearch_single_kernel.core.models import (
    App,
    DeploymentDescription,
    DeploymentState,
    PeerClusterConfig,
)
from opensearch_single_kernel.utils.certificates import remove_ca, store_ca_chain
from tests.unit.constants import (
    CHAIN_INTERMEDIATE_CA_PEM,
    CHAIN_ROOT_CA_PEM,
    CHAIN_UNIT_CERT_PEM,
    NEW_CA_PEM,
    OLD_CA_PEM,
)
from tests.unit.helpers import (
    create_certificate_with_subject,
    create_utf8_encoded_private_key,
    deployment_descriptions,
    mock_response_health_green,
    mock_response_lock_not_requested,
    mock_response_nodes,
    mock_response_put_http_cert,
    mock_response_put_transport_cert,
    mock_response_root,
)


def _workload_class_name(substrate: str) -> str:
    """Return workload class name for the given substrate.

    Keep class naming consistent with implementation:
    - VM: VMWorkload
    - K8s: K8sWorkload
    """
    return "VMWorkload" if substrate == "vm" else "K8sWorkload"


def single_space(input: str) -> str:
    """Replace multiple spaces with one."""
    return " ".join(input.split())


def run_cmd_args(run_cmd: MagicMock) -> list[str]:
    """Return workload command strings passed to run_cmd."""
    return [call.args[0] for call in run_cmd.call_args_list]


def assert_run_cmd_matches(run_cmd: MagicMock, pattern: str) -> None:
    """Assert that at least one run_cmd call matches the regex pattern."""
    commands = run_cmd_args(run_cmd)
    assert any(re.search(pattern, command) for command in commands), commands


def assert_key_pair_stored(run_cmd: MagicMock, certs_dir: str, cert_type: str) -> None:
    """Assert that a PKCS12 key pair was exported and made readable."""
    store_path = re.escape(f"{certs_dir}/{cert_type}.p12")
    name = re.escape(cert_type)
    assert_run_cmd_matches(
        run_cmd,
        rf"openssl pkcs12 -export .*-out {store_path} .*-name {name}",
    )
    assert_run_cmd_matches(run_cmd, rf"chmod \+r {store_path}")


def assert_temp_file_used_dir(tempfile: MagicMock, expected_dir: str) -> None:
    """Assert that at least one temp_file call used the expected directory."""
    assert any(expected_dir in str(call.kwargs.get("dir")) for call in tempfile.call_args_list)


def assert_tls_ca_rotation_status(harness) -> None:
    """Assert that TLS manager reports CA rotation in its computed statuses."""
    assert TlsStatuses.TLS_CA_ROTATION.value in harness.charm.tls_manager.get_statuses("unit")


def test_certificate_status_recovers_after_secret_read_failure(
    harness, mocker, patch_deployment_desc, caplog
):
    """A failed certificate secret read must not crash status recomputation."""
    charm = harness.charm
    manager = charm.tls_manager
    mocker.stop(manager.check_certs_expiration)
    mocker.patch.object(
        type(charm.state), "implements_secrets", new_callable=PropertyMock, return_value=True
    )
    with harness.hooks_disabled():
        harness.add_relation(STATUS_PEERS_RELATION, charm.app.name)
        charm.state.server.tls_configured = True
        charm.state.server.certs_exp_checked_at = (datetime.now() - timedelta(hours=7)).strftime(
            CERTS_EXPIRATION_DATE_FORMAT
        )
    secrets = charm.state.secrets
    secrets.put_object(Scope.UNIT, CertType.UNIT_TRANSPORT, {"cert": "transport certificate"})
    secrets.cached_secrets.delete(Scope.UNIT, secrets.label(Scope.UNIT, CertType.UNIT_TRANSPORT))
    failed_read = mocker.patch.object(
        harness.model, "get_secret", side_effect=ModelError("Secret backend timed out")
    )
    charm.status_handler.components = (manager,)

    charm.status_handler._on_update_status(mocker.Mock())

    statuses = charm.state.statuses.get("unit", manager.name).root
    assert len(statuses) == 1
    assert statuses[0].status == "active"
    assert "Cannot read TLS secrets to check certificate expiry" in caplog.text
    failed_read.assert_called_once_with(label=f"{charm.app.name}:unit:0:unit-transport")

    # Operational callers still receive the error instead of treating the secret as missing.
    with pytest.raises(ModelError, match="Secret backend timed out"):
        manager.get_unit_certificates()

    mocker.stop(failed_read)
    expiry = mocker.patch(
        "opensearch_single_kernel.managers.tls.cert_expiration_remaining_hours", return_value=200
    )
    charm.status_handler._on_update_status(mocker.Mock())
    assert all(s.status == "active" for s in charm.state.statuses.get("unit", manager.name).root)

    expiry.return_value = 1
    charm.status_handler._on_update_status(mocker.Mock())
    statuses = charm.state.statuses.get("unit", manager.name).root
    assert len(statuses) == 1
    assert statuses[0].status == "blocked"
    assert "unit-transport" in statuses[0].message


@pytest.mark.parametrize("elapsed_hours", [5, 6, 25, 48])
def test_certificate_expiry_check_includes_elapsed_days(harness, mocker, elapsed_hours):
    manager = harness.charm.tls_manager
    mocker.stop(manager.check_certs_expiration)
    now = datetime(2026, 11, 12, 12)
    clock = mocker.patch("opensearch_single_kernel.managers.tls.datetime", wraps=datetime)
    clock.now.return_value = now
    harness.charm.state.server.certs_exp_checked_at = (
        now - timedelta(hours=elapsed_hours)
    ).strftime(CERTS_EXPIRATION_DATE_FORMAT)
    mocker.patch.object(
        manager, "get_unit_certificates", return_value={CertType.UNIT_TRANSPORT: "certificate"}
    )
    mocker.patch(
        "opensearch_single_kernel.managers.tls.cert_expiration_remaining_hours", return_value=1
    )

    result = manager.check_certs_expiration()

    assert result == ({CertType.UNIT_TRANSPORT: "certificate"} if elapsed_hours >= 6 else None)


def test_remove_ca_deletes_exact_alias(mocker):
    """Test CA removal deletes the exact alias returned by the truststore."""
    workload = MagicMock()
    workload.keytool_cmd = "keytool"
    workload.exists.return_value = True
    store_path = MagicMock()
    store_path.__str__.return_value = "/certs/ca.p12"
    workload.run_cmd.side_effect = [
        mocker.Mock(out=""),
        mocker.Mock(out=""),
        mocker.Mock(out="Alias name: old-ca-0\n"),
        mocker.Mock(out=""),
    ]

    remove_ca(
        workload=workload,
        alias="old-ca-0",
        store_pwd="truststore-password",
        store_path=store_path,
    )

    assert any(
        "-delete" in call.args[0] and "-alias old-ca-0" in call.args[0]
        for call in workload.run_cmd.call_args_list
    )


def test_store_ca_chain_recovers_from_stale_old_alias(mocker):
    """A new CA can be stored even if a stale old-<alias>-i is left from a prior rotation.

    Reproduces the CA-rotation deadlock: keytool refuses to rename ca-0 -> old-ca-0 with
    "Destination alias <old-ca-0> already exists" when an earlier rotation never finalized.
    The store must drop the stale old alias and retry the rename instead of giving up.
    """
    workload = MagicMock()
    workload.keytool_cmd = "keytool"
    store_path = MagicMock()
    store_path.__str__.return_value = "/certs/ca.p12"
    store_path.exists.return_value = True

    # temp_file is a context manager yielding the path used in the import command
    tmp_ctx = MagicMock()
    tmp_ctx.__enter__.return_value = "/certs/tmp.pem"
    workload.temp_file.return_value = tmp_ctx

    changealias_calls = []

    def run_cmd(cmd, *args, **kwargs):
        if "-changealias" in cmd:
            changealias_calls.append(cmd)
            # First rename attempt fails: destination alias already exists
            if len(changealias_calls) == 1:
                raise OpenSearchCmdError(
                    cmd,
                    out="keytool error: java.lang.Exception: "
                    "Destination alias <old-ca-0> already exists\n",
                )
        return mocker.Mock(out="")

    workload.run_cmd.side_effect = run_cmd

    result = store_ca_chain(
        workload=workload,
        alias="ca",
        store_pwd="truststore-password",
        store_path=store_path,
        ca="-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----",
        keep_previous=True,
        use_sudo=False,
    )

    assert result is True
    issued = [call.args[0] for call in workload.run_cmd.call_args_list]
    # the stale old alias was deleted...
    assert any("-delete" in cmd and "-alias old-ca-0" in cmd for cmd in issued), issued
    # ...and the rename was retried
    assert len(changealias_calls) == 2, issued
    # ...and the new cert was imported under ca-0
    assert any("-importcert" in cmd and "-alias ca-0" in cmd for cmd in issued), issued


def test_store_ca_chain_overwrites_existing_alias_on_import(mocker):
    """store_ca_chain(keep_previous=False) must overwrite an already-present alias.

    Recovery from secrets uses keep_previous=False (no rename), so when the keystore already
    holds ca-0, keytool -importcert fails "alias <ca-0> already exists". The store must drop the
    existing alias and re-import instead of giving up, otherwise the K8s restore path deadlocks.
    """
    workload = MagicMock()
    workload.keytool_cmd = "keytool"
    store_path = MagicMock()
    store_path.__str__.return_value = "/certs/ca.p12"
    store_path.exists.return_value = True

    tmp_ctx = MagicMock()
    tmp_ctx.__enter__.return_value = "/certs/tmp.pem"
    workload.temp_file.return_value = tmp_ctx

    import_calls = []

    def run_cmd(cmd, *args, **kwargs):
        if "-importcert" in cmd:
            import_calls.append(cmd)
            # First import fails: alias already exists
            if len(import_calls) == 1:
                raise OpenSearchCmdError(
                    cmd,
                    out="keytool error: java.lang.Exception: "
                    "Certificate not imported, alias <ca-0> already exists\n",
                )
        return mocker.Mock(out="")

    workload.run_cmd.side_effect = run_cmd

    result = store_ca_chain(
        workload=workload,
        alias="ca",
        store_pwd="truststore-password",
        store_path=store_path,
        ca="-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----",
        keep_previous=False,
        use_sudo=False,
    )

    assert result is True
    issued = [call.args[0] for call in workload.run_cmd.call_args_list]
    # the conflicting alias was deleted...
    assert any("-delete" in cmd and "-alias ca-0" in cmd for cmd in issued), issued
    # ...and the import was retried
    assert len(import_calls) == 2, issued


def test_k8s_runtime_tls_ready_does_not_require_cacerts_p12(harness, mocker):
    """Readiness must not require cacerts.p12 (the snapshot-gateway truststore).

    Regression: requiring cacerts.p12 (which only exists when an S3/GCS/Azure backend CA is
    related) made the K8s readiness fast-path always False, so restore_tls_files_from_secrets ran
    on every hook. OpenSearch's own truststore is ca.p12, not cacerts.p12.
    """
    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {"ca-cert": "ca", "truststore-password": "tspwd"},
    )

    # Everything OpenSearch actually needs exists; only cacerts.p12 is absent.
    def exists(path):
        return "cacerts.p12" not in str(path)

    mocker.patch.object(harness.charm.tls_manager.workload, "exists", side_effect=exists)

    assert harness.charm.tls_manager._k8s_runtime_tls_artifacts_ready() is True


def test_get_sans(harness, mocker, substrate):
    """Test the SANs returned depending on the cert type."""
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    deployment_desc.return_value = deployment_descriptions["ok"]

    assert harness.charm.tls_manager._get_sans(CertType.APP_ADMIN) == {"sans_oid": ["1.2.3.4.5.5"]}

    if substrate != "vm":
        mocker.patch(
            "opensearch_single_kernel.core.state.ClusterState.fqdn",
            return_value="opensearch-0.opensearch-endpoints.namespace.svc.cluster.local",
            new_callable=PropertyMock,
        )
    getfqdn = mocker.patch("socket.getfqdn")
    gethostname = mocker.patch("socket.gethostname")
    gethostbyaddr = mocker.patch("socket.gethostbyaddr")

    gethostbyaddr.return_value = (
        harness.charm.state.unit_name,
        ["alias"],
        ["address1", "address2"],
    )
    gethostname.return_value = "nebula"
    getfqdn.return_value = "nebula"
    base_ips = ["1.1.1.1", "address1", "address2"]
    base_dns_entries = [harness.charm.state.unit_name, "nebula", "alias"]
    unit_http_sans = harness.charm.tls_manager._get_sans(CertType.UNIT_HTTP)

    # expected results differ by substrate
    if substrate == "vm":
        expected_sans = {
            "sans_oid": ["1.2.3.4.5.5"],
            "sans_ip": sorted(base_ips),
            "sans_dns": sorted(base_dns_entries),
        }
    else:  # k8s
        expected_sans = {
            "sans_oid": ["1.2.3.4.5.5"],
            "sans_ip": [],
            "sans_dns": sorted(
                [harness.charm.state.unit_name, "nebula"]
                + ["opensearch-0.opensearch-endpoints.namespace.svc.cluster.local"]
            ),
        }

    assert dict((key, sorted(val)) for key, val in unit_http_sans.items()) == expected_sans

    unit_transport_sans = harness.charm.tls_manager._get_sans(CertType.UNIT_TRANSPORT)
    expected_transport_sans = (
        {
            "sans_oid": ["1.2.3.4.5.5"],
            "sans_ip": sorted(base_ips),
            "sans_dns": sorted(base_dns_entries),
        }
        if substrate == "vm"
        else {
            "sans_oid": ["1.2.3.4.5.5"],
            "sans_ip": [],
            "sans_dns": sorted(
                [
                    harness.charm.state.unit_name,
                    "nebula",
                    "opensearch-0.opensearch-endpoints.namespace.svc.cluster.local",
                ]
            ),
        }
    )
    assert (
        dict((key, sorted(val)) for key, val in unit_transport_sans.items())
        == expected_transport_sans
    )


def test_get_certificate_subject_uses_short_unit_identity_on_k8s(harness, mocker, substrate):
    """K8s CSR common name should stay within X.509 limits."""
    if substrate == "vm":
        pytest.skip("K8s-only certificate subject behavior")

    mocker.patch(
        "opensearch_single_kernel.core.state.ClusterState.unit_name",
        new_callable=PropertyMock,
        return_value="opensearch-k8s-0.a03",
    )
    mocker.patch(
        "opensearch_single_kernel.core.state.ClusterState.fqdn",
        new_callable=PropertyMock,
        return_value="opensearch-k8s-0.opensearch-k8s-endpoints.ktest1.svc.cluster.local",
    )

    assert harness.charm.tls_manager._get_certificate_subject(CertType.UNIT_TRANSPORT) == (
        "opensearch-k8s-0.a03"
    )
    assert len(harness.charm.tls_manager._get_certificate_subject(CertType.UNIT_HTTP)) <= 64


def test_find_secret(harness):
    """Test the secrets lookup depending on the event data."""
    event_data_cert = "cert_abcd12345"
    event_data_csr = "csr_abcd12345"

    assert harness.charm.tls_manager.find_secret(event_data_cert, "cert") is None
    assert harness.charm.tls_manager.find_secret(event_data_csr, "csr") is None

    harness.charm.state.secrets.put_object(
        Scope.UNIT, CertType.UNIT_TRANSPORT.val, {"cert": event_data_cert}
    )
    harness.charm.state.secrets.put_object(
        Scope.APP, CertType.APP_ADMIN.val, {"csr": event_data_csr}
    )

    scope, certtype, secret = harness.charm.tls_manager.find_secret(event_data_cert, "cert")
    assert scope == Scope.UNIT
    assert certtype == CertType.UNIT_TRANSPORT
    assert secret["cert"] == event_data_cert

    scope, certtype, secret = harness.charm.tls_manager.find_secret(event_data_csr, "csr")
    assert scope == Scope.APP
    assert certtype == CertType.APP_ADMIN
    assert secret["csr"] == event_data_csr


@pytest.mark.parametrize(
    "issued_subject,expected_dn",
    [
        # issuer kept the subject of the CSR (e.g. self-signed-certificates)
        (
            [(NameOID.COMMON_NAME, "admin"), (NameOID.ORGANIZATION_NAME, "opensearch-abcd")],
            "O=opensearch-abcd,CN=admin",
        ),
        # issuer dropped the organization (e.g. Vault PKI role without `organization`)
        ([(NameOID.COMMON_NAME, "admin")], "CN=admin"),
        # issuer set its own organization, ordered before the CN (e.g. Vault PKI role)
        (
            [(NameOID.ORGANIZATION_NAME, "acme"), (NameOID.COMMON_NAME, "admin")],
            "CN=admin,O=acme",
        ),
    ],
)
def test_tls_subject_follows_issued_admin_certificate(harness, issued_subject, expected_dn):
    """The admin DN must be the subject of the issued certificate, not the requested one."""
    cert = create_certificate_with_subject(
        x509.Name([x509.NameAttribute(oid, value) for oid, value in issued_subject])
    )
    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {"subject": "/O=opensearch-abcd/CN=admin", "cert": cert},
    )

    assert harness.charm.state.application.tls_subject == expected_dn
    assert harness.charm.config_manager._opensearch_admin_tls_config() == {
        "plugins.security.authcz.admin_dn": [expected_dn]
    }


@pytest.mark.parametrize("cert", [None, "not_a_certificate"])
def test_tls_subject_falls_back_to_requested_subject(harness, cert):
    """Without a readable admin certificate, the requested subject is used."""
    assert harness.charm.state.application.tls_subject is None

    secret = {"subject": "/O=opensearch-abcd/CN=admin"}
    if cert:
        secret["cert"] = cert
    harness.charm.state.secrets.put_object(Scope.APP, CertType.APP_ADMIN.val, secret)

    assert harness.charm.state.application.tls_subject == "O=opensearch-abcd,CN=admin"


def test_on_relation_created_admin(harness, mocker):
    """Test on certificate relation created event."""
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=DeploymentType.MAIN_ORCHESTRATOR,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    create_certificate_signing_request = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_certificate_signing_request"
    )
    mocker.patch(
        "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates.TLSCertificatesRequiresV3.request_certificate_creation"
    )
    event_mock = MagicMock()

    harness.set_leader(is_leader=True)
    harness.charm.tls_events._on_tls_relation_created(event_mock)

    assert create_certificate_signing_request.mock_calls == [
        mock.call(Scope.APP, CertType.APP_ADMIN),
        mock.call(Scope.UNIT, CertType.UNIT_TRANSPORT),
        mock.call(Scope.UNIT, CertType.UNIT_HTTP),
    ]


def test_on_relation_created_only_main_orchestrator_requests_application_cert(harness, mocker):
    """Test on certificate relation created event."""
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=DeploymentType.OTHER,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )
    # Truststore password is required
    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {"truststore-password": "abc"},
    )

    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    create_certificate_signing_request = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_certificate_signing_request"
    )
    mocker.patch(
        "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates.TLSCertificatesRequiresV3.request_certificate_creation"
    )
    event_mock = MagicMock()

    harness.set_leader(is_leader=True)
    harness.charm.tls_events._on_tls_relation_created(event_mock)

    assert create_certificate_signing_request.mock_calls == [
        mock.call(Scope.UNIT, CertType.UNIT_TRANSPORT),
        mock.call(Scope.UNIT, CertType.UNIT_HTTP),
    ]


def test_on_relation_created_non_admin(harness, mocker):
    """Test on certificate relation created event."""
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=DeploymentType.MAIN_ORCHESTRATOR,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    create_certificate_signing_request = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_certificate_signing_request"
    )
    mocker.patch(
        "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates.TLSCertificatesRequiresV3.request_certificate_creation"
    )
    event_mock = MagicMock()

    truststore_password = "12345"
    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {"truststore-password": truststore_password},
    )

    harness.set_leader(is_leader=False)
    harness.charm.tls_events._on_tls_relation_created(event_mock)
    assert create_certificate_signing_request.mock_calls == [
        mock.call(Scope.UNIT, CertType.UNIT_TRANSPORT),
        mock.call(Scope.UNIT, CertType.UNIT_HTTP),
    ]


@pytest.fixture
def bootstrap_admin_secret(harness, mocker, patch_deployment_desc):
    """Provide an existing app secret through the real secret store, without a cached read."""
    mocker.patch(
        "opensearch_single_kernel.core.state.ClusterState.implements_secrets",
        new_callable=PropertyMock,
        return_value=True,
    )
    secrets = harness.charm.state.secrets
    with harness.hooks_disabled():
        harness.set_leader(True)
        secrets.put_object(
            Scope.APP, CertType.APP_ADMIN.val, {"truststore-password": "existing-password"}
        )
        harness.set_leader(False)
    secrets.cached_secrets.delete(Scope.APP, secrets.label(Scope.APP, CertType.APP_ADMIN.val))
    return secrets.get_secret_id(Scope.APP, CertType.APP_ADMIN.val)


@pytest.mark.parametrize("role", ["follower", "secondary-leader", "main-leader"])
@pytest.mark.parametrize(
    "cert_type", [CertType.APP_ADMIN, CertType.UNIT_TRANSPORT, CertType.UNIT_HTTP]
)
def test_tls_bootstrap_retries_failed_secret_read(
    harness, mocker, bootstrap_admin_secret, role, cert_type, caplog
):
    """Wait without replacing credentials, then request unit certificates when readable."""
    if role == "secondary-leader":
        harness.charm.state.application.deployment_desc.typ = DeploymentType.OTHER
    if role != "follower":
        with harness.hooks_disabled():
            harness.set_leader(True)

    events = harness.charm.tls_events
    secrets = harness.charm.state.secrets
    scope = Scope.APP if cert_type == CertType.APP_ADMIN else Scope.UNIT
    label = secrets.label(scope, cert_type.val)
    if scope == Scope.UNIT:
        secrets.put_object(scope, cert_type.val, {"keystore-password": "existing-unit-password"})
        secrets.cached_secrets.delete(scope, label)
    secret_id = secrets.get_secret_id(scope, cert_type.val)
    get_secret = harness.model.get_secret

    def deny_admin_read(*args, **kwargs):
        if kwargs.get("label") == label:
            raise ModelError("ERROR permission denied")
        return get_secret(*args, **kwargs)

    denied = mocker.patch.object(harness.model, "get_secret", side_effect=deny_admin_read)
    for _ in range(2):
        event = MagicMock()
        events._on_tls_relation_created(event)
        event.defer.assert_called_once()
    harness.evaluate_status()
    assert "ERROR permission denied" in caplog.text
    assert secrets.get_secret_id(scope, cert_type.val) == secret_id
    assert not harness.model.get_secret(id=secret_id).get_content().get("csr")
    assert secrets.get_secret_id(Scope.APP, CertType.APP_ADMIN.val) == bootstrap_admin_secret

    mocker.stop(denied)
    event = MagicMock()
    events._on_tls_relation_created(event)
    event.defer.assert_not_called()
    assert len(events.certs.get_certificate_signing_requests()) == (
        3 if role == "main-leader" else 2
    )
    assert harness.charm.state.server.transport_secrets["csr"]
    assert harness.charm.state.server.http_secrets["csr"]
    assert (
        harness.model.get_secret(id=bootstrap_admin_secret).get_content()["truststore-password"]
        == "existing-password"
    )
    if scope == Scope.UNIT:
        assert (
            harness.model.get_secret(id=secret_id).get_content()["keystore-password"]
            == "existing-unit-password"
        )


def test_on_set_tls_private_key(harness, mocker, substrate):
    """Test _on_set_tls private key event."""
    event_mock = MagicMock(params={"category": "app-admin"})
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    if substrate != "vm":
        mocker.patch(
            "opensearch_single_kernel.core.state.ClusterState.fqdn",
            return_value="opensearch-0.opensearch-endpoints.namespace.svc.cluster.local",
            new_callable=PropertyMock,
        )
    request_certificate_creation = mocker.patch(
        "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates.TLSCertificatesRequiresV3.request_certificate_creation"
    )
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )

    harness.set_leader(is_leader=False)
    deployment_desc.return_value = deployment_descriptions["ko"]
    harness.charm.tls_events._on_set_private_key(event_mock)
    request_certificate_creation.assert_not_called()

    harness.set_leader(is_leader=True)
    deployment_desc.return_value = deployment_descriptions["ok"]
    harness.charm.tls_events._on_set_private_key(event_mock)
    request_certificate_creation.assert_called_once()

    event_mock = MagicMock(params={"category": "unit-transport"})
    harness.set_leader(is_leader=False)
    harness.charm.tls_events._on_set_private_key(event_mock)
    request_certificate_creation.assert_called()


TLS_REQUIRES = (
    "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates"
    ".TLSCertificatesRequiresV3"
)


@pytest.mark.parametrize(
    "requested,expect_creation",
    [(False, True), (True, False)],
    ids=["not-requested", "already-requested"],
)
def test_on_set_tls_private_key_same_csr(harness, mocker, requested, expect_creation):
    """Test _on_set_tls_private_key only re-requests a same CSR unknown to the provider."""
    csr = "csr_12345"
    cert_type = CertType.UNIT_TRANSPORT
    event_mock = MagicMock(params={"category": cert_type.val, "key": "key_12345"})
    request_certificate_creation = mocker.patch(f"{TLS_REQUIRES}.request_certificate_creation")
    request_certificate_renewal = mocker.patch(f"{TLS_REQUIRES}.request_certificate_renewal")
    mocker.patch(
        f"{TLS_REQUIRES}.get_certificate_signing_requests",
        return_value=[MagicMock(csr=csr)] if requested else [],
    )
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    deployment_desc.return_value = deployment_descriptions["ok"]
    mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_certificate_signing_request",
        return_value=f"{csr}\n".encode("utf-8"),
    )
    harness.charm.state.secrets.put_object(Scope.UNIT, cert_type.val, {"csr": csr})

    harness.charm.tls_events._on_set_private_key(event_mock)

    request_certificate_renewal.assert_not_called()
    event_mock.fail.assert_not_called()
    if expect_creation:
        request_certificate_creation.assert_called_once_with(
            certificate_signing_request=f"{csr}\n".encode("utf-8")
        )
        event_mock.set_results.assert_not_called()
    else:
        request_certificate_creation.assert_not_called()
        event_mock.set_results.assert_called_once()


def test_on_set_tls_private_key_reissue_pending(harness, mocker):
    """Test _on_set_tls_private_key is refused while a reissue of the same category is pending."""
    csr = "csr_12345"
    cert_type = CertType.UNIT_TRANSPORT
    event_mock = MagicMock(params={"category": cert_type.val, "key": "new_key_12345"})
    request_certificate_creation = mocker.patch(f"{TLS_REQUIRES}.request_certificate_creation")
    request_certificate_renewal = mocker.patch(f"{TLS_REQUIRES}.request_certificate_renewal")
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    deployment_desc.return_value = deployment_descriptions["ok"]
    create_csr = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_certificate_signing_request",
        return_value=b"new_csr_12345",
    )
    harness.charm.state.secrets.put_object(Scope.UNIT, cert_type.val, {"csr": csr})
    harness.charm.state.server.certs_reissue_pending = {cert_type.val}

    harness.charm.tls_events._on_set_private_key(event_mock)

    event_mock.fail.assert_called_once()
    create_csr.assert_not_called()
    request_certificate_creation.assert_not_called()
    request_certificate_renewal.assert_not_called()
    assert harness.charm.tls_manager.get_secrets_for_cert_type(cert_type)["csr"] == csr
    assert harness.charm.state.server.certs_reissue_pending == {cert_type.val}

    # A pending reissue of another category does not block this one
    harness.charm.state.server.certs_reissue_pending = {CertType.UNIT_HTTP.val}
    event_mock.reset_mock()

    harness.charm.tls_events._on_set_private_key(event_mock)

    event_mock.fail.assert_not_called()
    request_certificate_renewal.assert_called_once()


def test_on_certificate_available(harness, mocker):
    """Test _on_certificate_available event."""
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    deployment_desc.return_value = deployment_descriptions["ok"]
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_certificate_signing_request"
    )
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.create_store_pwd_if_not_exists")
    mocker.patch(
        "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates.TLSCertificatesRequiresV3.request_certificate_creation"
    )
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.store_new_ca")
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca",
        return_value="ca_12345",
    )
    on_tls_conf_set = mocker.patch(
        "opensearch_single_kernel.events.tls.TLSEventsHandler.on_tls_conf_set"
    )
    csr = "csr_12345"
    cert = "cert_12345"
    chain = ["chain_12345"]
    ca = "ca_12345"
    keystore_password = "keystore_12345"
    secret_key = CertType.UNIT_TRANSPORT.val

    harness.set_leader(is_leader=True)
    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {"truststore-password": "truststore_12345"},
    )
    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        secret_key,
        {"csr": csr, "keystore-password": keystore_password},
    )

    event_mock = MagicMock(certificate_signing_request=csr, chain=chain, certificate=cert, ca=ca)
    harness.charm.tls_events._on_certificate_available(event_mock)

    assert harness.charm.state.server.transport_secrets == {
        "csr": csr,
        "chain": chain[0],
        "cert": cert,
        "ca-cert": ca,
        "keystore-password": keystore_password,
    }
    on_tls_conf_set.assert_called()


def test_finalize_ca_certs_rotation_clears_rotation_flags(harness, mocker):
    """Test the rotation flags are cleared after a completed rotation."""
    mocker.patch(
        "opensearch_single_kernel.core.state.ClusterState.ca_and_certs_rotation_complete_in_cluster",
        new_callable=PropertyMock,
        return_value=True,
    )
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.remove_old_ca")
    mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.update_request_ca_bundle",
        return_value=True,
    )
    with harness.hooks_disabled():
        harness.charm.state.server.tls_ca_renewing = True
        harness.charm.state.server.tls_ca_renewed = True

    assert harness.charm.tls_manager.finalize_ca_certs_rotation()

    assert not harness.charm.state.server.tls_ca_renewing
    assert not harness.charm.state.server.tls_ca_renewed


def test_on_certificate_expiring(harness, mocker, substrate):
    """Test _on_certificate_expiring event."""
    request_certificate_creation = mocker.patch(
        "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates.TLSCertificatesRequiresV3.request_certificate_creation"
    )
    request_certificate_revocation = mocker.patch(
        "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates.TLSCertificatesRequiresV3.request_certificate_revocation"
    )
    csr = "csr_12345"
    cert = "cert_12345"
    secret_key = CertType.UNIT_TRANSPORT.val

    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        secret_key,
        {"csr": csr, "cert": cert},
    )

    event_mock = MagicMock(certificate=cert)
    harness.charm.tls_events._on_certificate_expiring(event_mock)

    # the certificate is revoked, and the reissue is deferred until the provider drops it
    request_certificate_revocation.assert_called_once_with(csr.encode("utf-8"))
    request_certificate_creation.assert_not_called()
    assert harness.charm.state.server.certs_reissue_pending == {CertType.UNIT_TRANSPORT.val}
    assert not harness.charm.state.server.tls_configured


def test_on_certificate_invalidated(harness, mocker, substrate):
    """Test _on_certificate_invalidated event."""
    request_certificate_creation = mocker.patch(
        "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates.TLSCertificatesRequiresV3.request_certificate_creation"
    )
    request_certificate_revocation = mocker.patch(
        "opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates.TLSCertificatesRequiresV3.request_certificate_revocation"
    )
    csr = "csr_12345"
    cert = "cert_12345"
    secret_key = CertType.UNIT_TRANSPORT.val

    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        secret_key,
        {"csr": csr, "cert": cert},
    )

    event_mock = MagicMock(certificate=cert, reason="revoked")
    harness.charm.tls_events._on_certificate_invalidated(event_mock)

    # invalidation delegates to the expiring flow: revoke and defer the reissue
    request_certificate_revocation.assert_called_once_with(csr.encode("utf-8"))
    request_certificate_creation.assert_not_called()
    assert harness.charm.state.server.certs_reissue_pending == {CertType.UNIT_TRANSPORT.val}
    assert not harness.charm.state.server.tls_configured


ADMIN_CSR = "admin_csr_12345"


def _set_admin_secrets(harness, admin_secrets: dict[str, str]) -> None:
    """Store the admin TLS secrets."""
    harness.charm.state.secrets.put_object(Scope.APP, CertType.APP_ADMIN.val, admin_secrets)


def _mock_leader_elected_prerequisites(mocker, requested_csrs: list[str], deployment: str = "ok"):
    """Mock the TLS relation, deployment description and the CSRs requested by this unit."""
    mocker.patch(
        "opensearch_single_kernel.core.state.ClusterState.tls_relation",
        new_callable=PropertyMock,
        return_value=MagicMock(),
    )
    mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
        return_value=deployment_descriptions[deployment],
    )
    mocker.patch(
        f"{TLS_REQUIRES}.get_requirer_csrs",
        return_value=[MagicMock(csr=f"{csr}\n") for csr in requested_csrs],
    )


def test_on_leader_elected_requests_new_admin_certificate(harness, mocker):
    """A new leader requests its own admin certificate to receive its expiry notifications."""
    harness.set_leader(is_leader=True)
    _mock_leader_elected_prerequisites(mocker, requested_csrs=[])
    request_certificate_creation = mocker.patch(f"{TLS_REQUIRES}.request_certificate_creation")
    create_csr = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_certificate_signing_request",
        return_value=b"new_admin_csr",
    )
    _set_admin_secrets(harness, {"csr": ADMIN_CSR, "cert": "admin_cert"})
    event_mock = MagicMock()

    harness.charm.tls_events._on_leader_elected(event_mock)

    # a new key is used: the provider would not issue a cert for the previous leader's CSR
    create_csr.assert_called_once_with(Scope.APP, CertType.APP_ADMIN)
    request_certificate_creation.assert_called_once_with(
        certificate_signing_request=b"new_admin_csr"
    )
    event_mock.defer.assert_not_called()


@pytest.mark.parametrize(
    "is_leader,deployment,admin_secrets,requested_csrs",
    [
        (False, "ok", {"csr": ADMIN_CSR}, []),
        (True, "ko", {"csr": ADMIN_CSR}, []),
        (True, "ok", {"truststore-password": "pwd"}, []),
        (True, "ok", {"csr": ADMIN_CSR}, [ADMIN_CSR]),
    ],
    ids=["non-leader", "not-main-orchestrator", "admin-csr-missing", "already-requested"],
)
def test_on_leader_elected_no_admin_certificate_request(
    harness, mocker, is_leader, deployment, admin_secrets, requested_csrs
):
    """No new admin certificate is requested when this unit doesn't need to take it over."""
    harness.set_leader(is_leader=is_leader)
    _mock_leader_elected_prerequisites(mocker, requested_csrs, deployment)
    request_certificate_creation = mocker.patch(f"{TLS_REQUIRES}.request_certificate_creation")
    create_csr = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_certificate_signing_request"
    )
    _set_admin_secrets(harness, admin_secrets)
    event_mock = MagicMock()

    harness.charm.tls_events._on_leader_elected(event_mock)

    create_csr.assert_not_called()
    request_certificate_creation.assert_not_called()
    event_mock.defer.assert_not_called()


def test_on_leader_elected_defers_during_upgrade(harness, mocker):
    """The admin certificate is not requested while an upgrade is in progress."""
    harness.set_leader(is_leader=True)
    _mock_leader_elected_prerequisites(mocker, requested_csrs=[])
    mocker.patch.object(
        type(harness.charm.upgrades_manager),
        "in_progress",
        new_callable=PropertyMock,
        return_value=True,
    )
    request_certificate_creation = mocker.patch(f"{TLS_REQUIRES}.request_certificate_creation")
    _set_admin_secrets(harness, {"csr": ADMIN_CSR})
    event_mock = MagicMock()

    harness.charm.tls_events._on_leader_elected(event_mock)

    request_certificate_creation.assert_not_called()
    event_mock.defer.assert_called_once()


@pytest.mark.parametrize(
    "is_leader,certificate",
    [(False, "admin_cert"), (True, "old_admin_cert")],
    ids=["admin-cert-on-non-leader", "unknown-cert"],
)
def test_on_certificate_expiring_ignored(harness, mocker, is_leader, certificate):
    """Expiry of a certificate this unit doesn't renew leaves the TLS configuration untouched."""
    request_certificate_revocation = mocker.patch(f"{TLS_REQUIRES}.request_certificate_revocation")
    _set_admin_secrets(harness, {"csr": ADMIN_CSR, "cert": "admin_cert"})
    harness.charm.state.server.tls_configured = True
    harness.set_leader(is_leader=is_leader)

    harness.charm.tls_events._on_certificate_expiring(MagicMock(certificate=certificate))

    request_certificate_revocation.assert_not_called()
    assert not harness.charm.state.server.certs_reissue_pending
    assert harness.charm.state.server.tls_configured


def test_on_tls_relation_changed_admin_reissue_skipped_on_non_leader(harness, mocker):
    """An ex-leader does not re-request the pending admin certificate; it leaves it to the leader."""
    request_certificate_creation = mocker.patch(f"{TLS_REQUIRES}.request_certificate_creation")
    mocker.patch(f"{TLS_REQUIRES}.get_provider_certificates", return_value=[])
    _set_admin_secrets(harness, {"csr": ADMIN_CSR, "cert": "admin_cert"})
    harness.set_leader(is_leader=False)
    harness.charm.state.server.certs_reissue_pending = {CertType.APP_ADMIN.val}

    harness.charm.tls_events._on_tls_relation_changed(MagicMock())

    request_certificate_creation.assert_not_called()
    assert not harness.charm.state.server.certs_reissue_pending


# Testing store_new_ca() function
def test_truststore_password_secret(harness, mocker, substrate):
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    mocker.patch("opensearch_single_kernel.utils.certificates.store_ca_chain")
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    deployment_desc.return_value = deployment_descriptions["ok"]
    create_store_pwd_if_not_exists = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_store_pwd_if_not_exists"
    )

    harness.set_leader(is_leader=False)
    harness.charm.tls_manager.store_new_ca(CertType.UNIT_HTTP, False)

    create_store_pwd_if_not_exists.assert_not_called()

    harness.set_leader(is_leader=True)
    harness.charm.tls_manager.store_new_ca(CertType.UNIT_HTTP, True)

    create_store_pwd_if_not_exists.assert_called_once()


def test_failed_lookup_does_not_replace_truststore_password(harness, mocker):
    """An unreadable existing password must not trigger password generation."""
    mocker.patch(
        "opensearch_single_kernel.core.state.ClusterState.implements_secrets",
        new_callable=PropertyMock,
        return_value=True,
    )
    with harness.hooks_disabled():
        harness.set_leader(True)
    secrets = harness.charm.state.secrets
    secrets.put_object(
        Scope.APP, CertType.APP_ADMIN.val, {"truststore-password": "existing-password"}
    )
    secrets.cached_secrets.delete(Scope.APP, secrets.label(Scope.APP, CertType.APP_ADMIN.val))
    lookup = harness.model.get_secret
    unavailable = True

    def fail_once(*args, **kwargs):
        nonlocal unavailable
        if unavailable:
            unavailable = False
            raise ModelError("permission denied")
        return lookup(*args, **kwargs)

    denied = mocker.patch.object(harness.model, "get_secret", side_effect=fail_once)

    with pytest.raises(ModelError, match="permission denied"):
        harness.charm.tls_manager.create_store_pwd_if_not_exists(
            Scope.APP, CertType.APP_ADMIN, StoreType.TRUSTSTORE
        )

    mocker.stop(denied)
    assert lookup(id=secrets.get_secret_id(Scope.APP, CertType.APP_ADMIN.val)).get_content() == {
        "truststore-password": "existing-password"
    }


def test_store_new_ca_creates_truststore_password(harness, mocker, patch_deployment_desc):
    """Creating a CA store supplies its missing password, rather than a keystore password."""
    secrets = harness.charm.state.secrets
    secrets.put_object(
        Scope.APP, CertType.APP_ADMIN.val, {"ca-cert": "ca-certificate", "chain": "ca-chain"}
    )
    mocker.patch("opensearch_single_kernel.managers.tls.store_ca_chain", return_value=True)
    mocker.patch.object(harness.charm.tls_manager, "update_request_ca_bundle", return_value=True)

    assert harness.charm.tls_manager.store_new_ca(CertType.APP_ADMIN, create_store_pwd=True)

    admin = harness.charm.state.application.admin_secrets
    assert admin["truststore-password"]
    assert admin["ca-cert"] == "ca-certificate"
    assert "keystore-password" not in admin


def test_store_new_ca_threads_keep_previous(harness, mocker):
    """store_new_ca must forward keep_previous to store_ca_chain.

    The K8s restore-from-secrets path relies on keep_previous=False so that rebuilding the
    keystore does not masquerade as a CA rotation (which would create a spurious old-ca-0).
    """
    store_ca_chain = mocker.patch(
        "opensearch_single_kernel.managers.tls.store_ca_chain", return_value=True
    )
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.update_request_ca_bundle")
    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {"ca-cert": "ca", "truststore-password": "tspwd", "chain": "ca"},
    )

    harness.charm.tls_manager.store_new_ca(
        CertType.APP_ADMIN, create_store_pwd=False, keep_previous=False
    )
    assert store_ca_chain.call_args.kwargs["keep_previous"] is False

    harness.charm.tls_manager.store_new_ca(CertType.APP_ADMIN, create_store_pwd=False)
    assert store_ca_chain.call_args.kwargs["keep_previous"] is True


@pytest.mark.skip_if_substrate("vm")
def test_restore_tls_files_from_secrets_does_not_rotate_ca(harness, mocker):
    """Restoring the keystore from secrets on K8s must not trigger CA-rotation semantics.

    Regression: restore_tls_files_from_secrets used keep_previous=True, which renamed the
    current ca-0 to old-ca-0 on every reconcile, spuriously driving the rotation state
    machine into a restart/renew loop.
    """
    store_ca_chain = mocker.patch(
        "opensearch_single_kernel.managers.tls.store_ca_chain", return_value=True
    )
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.update_request_ca_bundle")
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.store_key_pair")
    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {"ca-cert": "ca", "truststore-password": "tspwd", "chain": "ca"},
    )

    harness.charm.tls_manager.restore_tls_files_from_secrets()

    store_ca_chain.assert_called_once()
    assert store_ca_chain.call_args.kwargs["keep_previous"] is False


@pytest.mark.parametrize(
    ("deployment_type"),
    (
        (DeploymentType.MAIN_ORCHESTRATOR),
        (DeploymentType.OTHER),
        (DeploymentType.FAILOVER_ORCHESTRATOR),
    ),
)
def test_on_certificate_available_leader_app_cert_full_workflow(
    deployment_type, harness, mocker, substrate, mock_fs_interactions
):
    """New certificate received.

    The charm leader unit should save the new certificate both to
    Juju secrets and to the keystore.

    Applies to:
        - all deployments
        - leader ONLY
    """
    csr = "csr"
    key = "key"
    ca = "ca"

    new_cert = "new_cert"
    new_chain = ["new_chain"]

    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {
            "csr": csr,
            "key": key,
            "ca-cert": ca,
            "cert": "old_cert",
            "keystore-password": "keystore_12345",
            "truststore-password": "truststore_12345",
        },
    )
    # Purposefully not adding unit certificates, to also trigger corner-case checks
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    read_stored_ca = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca"
    )
    workload_class = _workload_class_name(substrate)
    run_cmd = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.run_cmd"
    )
    tempfile = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.temp_file"
    )
    event_mock = MagicMock(
        certificate_signing_request=csr, chain=new_chain, certificate=new_cert, ca=ca
    )

    # There was no change of the CA (certificate), the event matches the one on disk
    read_stored_ca.return_value = ca

    # Applies to ANY deployment type
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=deployment_type,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )

    # this unit already requested the admin certificate, no takeover on leader election
    mocker.patch(f"{TLS_REQUIRES}.get_requirer_csrs", return_value=[MagicMock(csr=csr)])
    harness.set_leader(is_leader=True)

    original_status_app = harness.model.app.status
    original_status_unit = harness.model.unit.status
    harness.charm.restart_opensearch_event = MagicMock()

    harness.charm.tls_events._on_certificate_available(event_mock)

    certs_dir = str(harness.charm.workload.paths.certs)
    assert_key_pair_stored(run_cmd, certs_dir, CertType.APP_ADMIN.val)
    assert_temp_file_used_dir(tempfile, certs_dir)

    assert harness.model.app.status == original_status_app
    assert harness.model.unit.status == original_status_unit

    # The new certificate is now replacing the old one in Peer Relation secrets
    assert harness.charm.state.secrets.get_object(Scope.APP, CertType.APP_ADMIN.val) == {
        "csr": csr,
        "key": key,
        "ca-cert": ca,
        "cert": new_cert,
        "chain": new_chain[0],
        "truststore-password": "truststore_12345",
        "keystore-password": "keystore_12345",
    }


# NOTE: Syntax: parametrized has to be the outermost decorator
@pytest.mark.parametrize(
    ("deployment_type", "leader", "cert_type"),
    itertools.product(
        [
            (DeploymentType.MAIN_ORCHESTRATOR),
            (DeploymentType.OTHER),
            (DeploymentType.FAILOVER_ORCHESTRATOR),
        ],
        [True, False],
        [CertType.UNIT_HTTP.val, CertType.UNIT_TRANSPORT.val],
    ),
)
def test_on_certificate_available_any_node_unit_cert_full_workflow(
    deployment_type, leader, cert_type, harness, mocker, substrate, mock_fs_interactions
):
    """New *unit* certificate received.

    At this point the charm leader unit should save the new certificate both to
    Juju secrets and to the keystore.

    Applies to:
        - all deployments
        - all units
    """
    csr = "csr"
    key = "key"
    ca = "ca"
    keystore_password = "keystore_12345"

    new_cert = "new_cert"
    new_chain = ["new_chain"]

    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {
            "csr": csr,
            "key": key,
            "ca-cert": ca,
            "cert": "old_cert",
            "keystore-password": keystore_password,
            "truststore-password": "truststore_12345",
        },
    )
    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        CertType.UNIT_TRANSPORT,
        {
            "csr": f"{CertType.UNIT_TRANSPORT.val}-csr",
            "truststore-password": "truststore_12345",
            "keystore-password": keystore_password,
            "key": key,
            "ca-cert": ca,
            "cert": "old_cert",
        },
    )

    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        CertType.UNIT_HTTP,
        {
            "csr": f"{CertType.UNIT_HTTP.val}-csr",
            "truststore-password": "truststore_12345",
            "keystore-password": keystore_password,
            "key": key,
            "ca-cert": ca,
            "cert": "old_cert",
        },
    )

    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch("opensearch_single_kernel.managers.config.ConfigManager.update_opensearch_config")
    read_stored_ca = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca"
    )
    workload_class = _workload_class_name(substrate)
    run_cmd = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.run_cmd"
    )
    tempfile = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.temp_file"
    )
    event_mock = MagicMock(
        certificate_signing_request=f"{cert_type}-csr",
        chain=new_chain,
        certificate=new_cert,
        ca=ca,
    )

    # There was no change of the CA (certificate), the event matches the one on disk
    read_stored_ca.return_value = ca

    # Applies to ANY deployment type
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=deployment_type,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )

    harness.set_leader(is_leader=leader)

    original_status_unit = harness.model.unit.status
    harness.charm.restart_opensearch_event = MagicMock()

    harness.charm.tls_events._on_certificate_available(event_mock)

    certs_dir = str(harness.charm.workload.paths.certs)
    assert_key_pair_stored(run_cmd, certs_dir, cert_type)
    assert_temp_file_used_dir(tempfile, certs_dir)

    assert harness.model.unit.status == original_status_unit

    # The new certificate is now replacing the old one in Peer Relation secrets
    assert harness.charm.state.secrets.get_object(Scope.UNIT, cert_type) == {
        "csr": f"{cert_type}-csr",
        "key": key,
        "ca-cert": ca,
        "cert": new_cert,
        "chain": new_chain[0],
        "keystore-password": keystore_password,
        "truststore-password": "truststore_12345",
    }

    ##########################################################################
    # Tests below verify to the CA rotation cycle
    ##########################################################################


# NOTE: Syntax: parametrized has to be the outermost decorator
@pytest.mark.parametrize(
    ("deployment_type"),
    [
        (DeploymentType.MAIN_ORCHESTRATOR),
        (DeploymentType.OTHER),
        (DeploymentType.FAILOVER_ORCHESTRATOR),
    ],
)
def test_on_certificate_available_ca_rotation_first_stage_any_cluster_leader(
    deployment_type, harness, mocker, mock_fs_interactions, substrate
):
    """Test CA rotation 1st stage.

    At this point the charm already is receiving a new CA cert from the
    'self-signed-certificates' charm.
    Note: there is no preceding action on any of the involved parties to trigger that.
    The new CA cert may be received due to a CA change, CA cert expiration, etc.
    The 'self-signed-certificates' operator sends no signal/notification but simply adds
    the new CA certificate to a 'certificate-available' event.

    On this event, the Opensearch charm should:
        - save the new CA cert to truststore ALONGSIDE the old one that receives a new alias
        - set the 'tls_ca_renewing' flag in the peer databag
        - trigger a service restart
        - set the charm state to 'maintenance', indicating CA certificate rotation

    NOTE: The 'certificate-available' event also contains a new cert and chain. These are
    kind of "useless", as will need to request new ones matching the new CA cert.
    Not to modify existing workflows, they are saved to the secret but NOT to the disk.
    (The inconsistency is temporary, while the charm is in a maintenance mode anyway.)

    Applies to
        - any deployment types
        - leader ONLY
        - normal units are passive, see test later
    """
    old_csr = "old_csr"

    new_cert = "new_cert"
    new_chain = ["new_chain"]
    new_ca = NEW_CA_PEM

    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch("opensearch_single_kernel.managers.config.ConfigManager.update_opensearch_config")
    read_stored_ca = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca"
    )
    update_request_ca_bundle = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.update_request_ca_bundle"
    )
    split_ca_chain = mocker.patch("opensearch_single_kernel.utils.certificates.split_ca_chain")
    workload_class = _workload_class_name(substrate)
    run_cmd = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.run_cmd"
    )
    tempfile = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.temp_file"
    )
    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {
            "csr": old_csr,
            "keystore-password": "keystore_12345",
            "truststore-password": "truststore_12345",
            "ca-cert": "old_ca_cert",
            "cert": "old_cert",
        },
    )

    # NOTE: The event is issued with the old csr, i.e. the identifier of
    # the ongoing transaction. A new csr will be generated and saved in the second step
    event_mock = MagicMock(
        certificate_signing_request=old_csr,
        chain=new_chain,
        certificate=new_cert,
        ca=new_ca,
    )

    # The CA stored in the keystore is still the old one
    read_stored_ca.return_value = OLD_CA_PEM

    # Applies to ANY deployment type
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=deployment_type,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )

    harness.charm.restart_opensearch_event = MagicMock()

    # this unit already requested the admin certificate, no takeover on leader election
    mocker.patch(f"{TLS_REQUIRES}.get_requirer_csrs", return_value=[MagicMock(csr=old_csr)])
    harness.set_leader(is_leader=True)

    split_ca_chain.return_value = ["new_ca"]
    harness.charm.tls_events._on_certificate_available(event_mock)
    update_request_ca_bundle.assert_called_once()

    # Old CA cert is saved with corresponding alias, new CA cert added to keystore.
    assert_run_cmd_matches(run_cmd, r"keytool -changealias -alias ca-0 -destalias old-ca-0")
    assert_run_cmd_matches(run_cmd, r"keytool -importcert.* *-alias ca-0")
    assert_temp_file_used_dir(tempfile, str(harness.charm.workload.paths.conf))
    # NOTE: The new cert and chain are NOT saved into the keystore (disk)

    # Set flag, set status, restart
    assert harness.charm.state.server.tls_ca_renewing
    assert_tls_ca_rotation_status(harness)
    harness.charm.restart_opensearch_event.emit.assert_called_once()

    # The new certificate is now replacing the old one in Peer Relation secrets
    # NOTE: INCONSISTENCY: The new cert and chain ARE saved into the secret
    assert harness.charm.state.secrets.get_object(Scope.APP, CertType.APP_ADMIN.val) == {
        "csr": old_csr,
        "cert": new_cert,
        "chain": new_chain[0],
        "truststore-password": "truststore_12345",
        "keystore-password": "keystore_12345",
        "ca-cert": new_ca,
    }


@pytest.mark.parametrize(
    ("deployment_type"),
    [
        (DeploymentType.MAIN_ORCHESTRATOR),
        (DeploymentType.OTHER),
        (DeploymentType.FAILOVER_ORCHESTRATOR),
    ],
)
def test_on_certificate_available_ca_rotation_first_stage_any_cluster_non_leader(
    # NOTE: Syntax: parametrized parameter comes first
    deployment_type,
    mocker,
    harness,
    substrate,
    mock_fs_interactions,
):
    """'certificate-available' with an app cert and/or a CA cert.

    ONLY the leader takes action.
    """
    csr = "old_csr"
    cert = "new_cert"
    chain = ["new_chain"]
    ca = "new_ca"

    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {
            "csr": csr,
            "keystore-password": "keystore_12345",
            "truststore-password": "truststore_12345",
            "ca-cert": "old_ca_cert",
            "cert": "old_cert",
        },
    )

    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch("opensearch_single_kernel.managers.config.ConfigManager.update_opensearch_config")
    read_stored_ca = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca"
    )

    workload_class = _workload_class_name(substrate)
    run_cmd = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.run_cmd"
    )
    mocker.patch(f"opensearch_single_kernel.workload.{substrate}.{workload_class}.temp_file")
    event_mock = MagicMock(certificate_signing_request=csr, chain=chain, certificate=cert, ca=ca)

    read_stored_ca.return_value = "stored_ca"

    # Applies to ANY deployment type
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=deployment_type,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )

    harness.set_leader(is_leader=False)
    original_status = harness.model.unit.status
    harness.charm.restart_opensearch_event = MagicMock()

    harness.charm.tls_events._on_certificate_available(event_mock)

    # No action taken, no change on status or certificates
    assert run_cmd.call_count == 0
    assert harness.model.unit.status == original_status
    harness.charm.restart_opensearch_event.emit.assert_not_called()
    assert harness.charm.state.secrets.get_object(Scope.APP, CertType.APP_ADMIN.val) == {
        "csr": csr,
        "keystore-password": "keystore_12345",
        "truststore-password": "truststore_12345",
        "ca-cert": "old_ca_cert",
        "cert": "old_cert",
    }


# Mocks on functions we want to investigate
# NOTE: Syntax: parametrized has to be the outermost decorator
@pytest.mark.parametrize(
    ("deployment_type"),
    [
        (DeploymentType.MAIN_ORCHESTRATOR),
        (DeploymentType.OTHER),
        (DeploymentType.FAILOVER_ORCHESTRATOR),
    ],
)
@responses.activate
def test_on_certificate_available_ca_rotation_second_stage_any_cluster_leader(
    deployment_type, harness, mocker, substrate, mock_fs_interactions
):
    """Test CA rotation 2nd stage.

    At this point the charm already has the new CA cert stored locally
    (with the old CA cert also being kept around) and a service restart
    was supposed to take place.

    After the restart
        - old certificates have to be invalidated
        - unit certificates have to be renewed using the new CA cert
        - to signify the above being completed, the 'tls_ca_renewed' flag is set in the databag.

    Applies to
        - any deployment types
        - LEADER ONLY
    """
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    generate_csr = mocker.patch("opensearch_single_kernel.managers.tls.generate_csr")
    workload_class = _workload_class_name(substrate)
    mocker.patch(f"opensearch_single_kernel.workload.{substrate}.{workload_class}.run_cmd")
    request_certificate_reissue = mocker.patch(
        "opensearch_single_kernel.events.tls.TLSEventsHandler.request_certificate_reissue"
    )
    mocker.patch("opensearch_single_kernel.managers.cluster.ClusterManager.wait_for_opensearch_up")
    mocker.patch(
        "opensearch_single_kernel.managers.cluster.ClusterManager.assert_current_node_joined_cluster"
    )
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca")
    mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.all_tls_resources_stored",
        return_value=False,
    )
    mocker.patch(
        "opensearch_single_kernel.managers.exclusions.NodesExclusionsManager.delete_current"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.exclusions.NodesExclusionsManager.delete_current"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch("socket.socket.connect")
    add_status = mocker.patch(
        "opensearch_single_kernel.core.state.ClusterState.add_status_if_not_present"
    )

    generate_csr.return_value = uuid.uuid4().hex.encode()
    # Units had their certificates already
    old_csr = "old_csr"
    old_key = create_utf8_encoded_private_key()
    old_subject = "old_subject"
    keystore_password = "keystore_12345"

    new_ca = "new_ca"

    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {
            "csr": old_csr,
            "keystore-password": keystore_password,
            "truststore-password": "truststore_12345",
            "ca-cert": new_ca,
            "key": old_key,
            "subject": old_subject,
        },
    )
    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        CertType.UNIT_TRANSPORT.val,
        {
            "keystore-password": keystore_password,
            "csr": "csr-transport",
            "key": "key-transport",
        },
    )
    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        CertType.UNIT_HTTP.val,
        {"keystore-password": keystore_password, "csr": "csr-http", "key": "key-http"},
    )

    # Leader ONLY
    with harness.hooks_disabled():
        harness.set_leader(is_leader=True)
        harness.charm.state.application.is_security_index_initialised = True

        # We passed the 1st stage of the certificate renewalV
        harness.charm.state.server.tls_ca_renewing = True

    # Applies to ANY deployment type
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=deployment_type,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )
    # TODO: Re enable mock over upgrade
    # upgrade_mock = MagicMock(app_status=ActiveStatus())
    # upgrade_mock.get_unit_juju_status.return_value = ActiveStatus()
    # upgrade.return_value = upgrade_mock

    # OpenSearch reports its logical node identity, which now matches the formatted unit name.
    mock_response_root(harness.charm.state.unit_name, harness.charm.state.host_ip)
    mock_response_nodes(harness.charm.state.unit_name, harness.charm.state.host_ip)
    mock_response_lock_not_requested("1.1.1.1")
    mock_response_health_green("1.1.1.1")
    event = MagicMock(after_upgrade=False)

    harness.charm.opensearch_events._post_start_init(event)

    # 'tls_ca_renewed' flag is set, new unit certificates were requested
    assert harness.charm.state.server.tls_ca_renewed
    new_app_admin_secret = harness.charm.state.secrets.get_object(
        Scope.APP, CertType.APP_ADMIN.val
    )

    # only main orchestrator should request admin cert
    is_main = deployment_type == DeploymentType.MAIN_ORCHESTRATOR
    assert (new_app_admin_secret["csr"] != old_csr) is is_main
    assert new_app_admin_secret["ca-cert"] == new_ca
    assert new_app_admin_secret["key"] == old_key
    assert (new_app_admin_secret["subject"] != old_subject) is is_main
    # 1 for admin cert, 2 for unit certs
    assert generate_csr.call_count == (3 if is_main else 2)

    # new unit certs
    reissued = [
        call(CertType.UNIT_HTTP, "csr-http"),
        call(CertType.UNIT_TRANSPORT, "csr-transport"),
    ] + ([call(CertType.APP_ADMIN, "old_csr")] if is_main else [])
    assert request_certificate_reissue.call_args_list == reissued

    add_status.assert_not_called()


# Mocks on functions we want to investigate
# NOTE: Syntax: parametrized has to be the outermost decorator
@pytest.mark.parametrize(
    ("deployment_type"),
    [
        (DeploymentType.MAIN_ORCHESTRATOR),
        (DeploymentType.OTHER),
        (DeploymentType.FAILOVER_ORCHESTRATOR),
    ],
)
@responses.activate
def test_on_certificate_available_ca_rotation_second_stage_any_cluster_non_leader(
    deployment_type, harness, mocker, substrate, mock_fs_interactions
):
    """Test CA rotation 2nd stage.

    At this point the charm already has the new CA cert stored locally
    (with the old CA cert also being kept around) and a service restart
    was supposed to take place.

    After the restart, unit certificates have to be renewed,
    and the 'tls_ca_renewed' flag has to be set in the databag.

    Applies to
        - any deployment types
        - any units
    """
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    generate_csr = mocker.patch("opensearch_single_kernel.managers.tls.generate_csr")
    workload_class = _workload_class_name(substrate)
    mocker.patch(f"opensearch_single_kernel.workload.{substrate}.{workload_class}.run_cmd")
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca")
    mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.all_tls_resources_stored",
        return_value=False,
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    request_certificate_reissue = mocker.patch(
        "opensearch_single_kernel.events.tls.TLSEventsHandler.request_certificate_reissue"
    )
    mocker.patch("opensearch_single_kernel.managers.cluster.ClusterManager.wait_for_opensearch_up")
    mocker.patch(
        "opensearch_single_kernel.managers.cluster.ClusterManager.assert_current_node_joined_cluster"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.exclusions.NodesExclusionsManager.delete_current"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.exclusions.NodesExclusionsManager.delete_current"
    )
    mocker.patch("socket.socket.connect")
    add_status = mocker.patch(
        "opensearch_single_kernel.core.state.ClusterState.add_status_if_not_present"
    )

    generate_csr.return_value = uuid.uuid4().hex.encode()
    # Units had their certificates already
    csr = "old_csr"
    ca = "new_ca"
    keystore_password = "keystore_12345"

    csr_http_old = "csr-http-old"
    csr_transport_old = "csr-transport-old"

    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {
            "csr": csr,
            "truststore-password": "truststore_12345",
            "keystore-password": keystore_password,
            "ca-cert": ca,
        },
    )
    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        CertType.UNIT_TRANSPORT.val,
        {
            "keystore-password": keystore_password,
            "csr": csr_transport_old,
            "key": "key-transport",
        },
    )
    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        CertType.UNIT_HTTP.val,
        {
            "keystore-password": keystore_password,
            "csr": csr_http_old,
            "key": "key-http",
        },
    )

    # Emphasizing: NON-leader
    harness.set_leader(is_leader=False)
    with harness.hooks_disabled():
        harness.charm.state.application.is_security_index_initialised = True

        # We passed the 1st stage of the certificate renewalV
        harness.charm.state.server.tls_ca_renewing = True

    # Applies to ANY deployment type
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=deployment_type,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )
    # TODO: Re enable mock over upgrade
    # upgrade_mock = MagicMock(app_status=ActiveStatus())
    # upgrade_mock.get_unit_juju_status.return_value = ActiveStatus()
    # upgrade.return_value = upgrade_mock

    # OpenSearch reports its logical node identity, which now matches the formatted unit name.
    mock_response_root(harness.charm.state.unit_name, harness.charm.state.host_ip)
    mock_response_nodes(harness.charm.state.unit_name, harness.charm.state.host_ip)
    mock_response_lock_not_requested("1.1.1.1")
    mock_response_health_green("1.1.1.1")
    event = MagicMock(after_upgrade=False)

    harness.charm.opensearch_events._post_start_init(event)

    # 'tls_ca_renewed' flag is set, new unit certificates were requested
    assert harness.charm.state.server.tls_ca_renewed
    # Note that the old flag is left intact
    assert harness.charm.state.server.tls_ca_renewing

    assert request_certificate_reissue.call_args_list == [
        call(CertType.UNIT_HTTP, csr_http_old),
        call(CertType.UNIT_TRANSPORT, csr_transport_old),
    ]

    assert (
        harness.charm.state.secrets.get_object(Scope.UNIT, CertType.UNIT_HTTP.val)["csr"]
        != csr_http_old
    )
    assert (
        harness.charm.state.secrets.get_object(Scope.UNIT, CertType.UNIT_TRANSPORT.val)["csr"]
        != csr_transport_old
    )

    add_status.assert_not_called()


@pytest.mark.parametrize(
    ("deployment_type"),
    [
        (DeploymentType.MAIN_ORCHESTRATOR),
        (DeploymentType.OTHER),
        (DeploymentType.FAILOVER_ORCHESTRATOR),
    ],
)
def test_on_certificate_available_ca_rotation_third_stage_leader_cert_app(
    deployment_type, harness, mocker, substrate, mock_fs_interactions
):
    """Test CA rotation 3rd stage -- *app* certificate.

    At this point, the new CA has been already saved to the keystore.
    The charm receives the new app certificate. The leader unit has to save it.

    Applies to:

    """
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )

    read_stored_ca = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca"
    )
    workload_class = _workload_class_name(substrate)
    tempfile = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.temp_file"
    )
    run_cmd = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.run_cmd"
    )
    cert = "new_cert"
    chain = ["new_chain"]
    csr = "old_csr"
    ca = "new_ca"
    key = "key"
    keystore_password = "keystore_12345"

    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {
            "csr": csr,
            "truststore-password": "truststore_12345",
            "keystore-password": keystore_password,
            "ca-cert": ca,
            "key": key,
        },
    )

    event_mock = MagicMock(certificate_signing_request=csr, chain=chain, certificate=cert, ca=ca)

    # The new CA cert has been saved to the keystore earlier
    def mock_stored_ca(alias: str | None = None):
        if alias == "old-ca":
            return "old_ca_cert"
        return ca

    read_stored_ca.side_effect = mock_stored_ca

    # Applies to ANY deployment type
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=deployment_type,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )

    harness.charm.restart_opensearch_event = MagicMock()
    harness.model.unit.status = MaintenanceStatus()
    original_status = harness.model.unit.status

    with harness.hooks_disabled():
        harness.set_leader(is_leader=True)
        harness.charm.state.application.is_security_index_initialised = True

        # We passed the 1st stage of the certificate renewalV
        harness.charm.state.server.tls_ca_renewing = True
        harness.charm.state.server.tls_ca_renewed = True

    harness.charm.tls_events._on_certificate_available(event_mock)

    # NOTE: Currently store_new_tls_resources() is invoked twice for 'app-admin' cert.
    assert run_cmd.call_count == 4

    # Exporting new certs
    assert re.search(
        "openssl pkcs12 -export .* -out "
        rf"{str(harness.charm.workload.paths.certs)}/app-admin\.p12 -name app-admin",
        run_cmd.call_args_list[0].args[0],
    )
    assert (
        f"chmod +r {str(harness.charm.workload.paths.certs)}/app-admin.p12"
        in run_cmd.call_args_list[1].args[0]
    )
    assert str(harness.charm.workload.paths.certs) in str(tempfile.call_args_list[0][1]["dir"])
    assert harness.charm.state.server.tls_ca_renewed
    # Note that the old flag is left intact
    assert harness.charm.state.server.tls_ca_renewing

    assert harness.charm.state.secrets.get_object(Scope.APP, CertType.APP_ADMIN.val) == {
        "csr": csr,
        "cert": cert,
        "chain": chain[0],
        "truststore-password": "truststore_12345",
        "keystore-password": "keystore_12345",
        "key": key,
        "ca-cert": ca,
    }

    assert harness.model.unit.status.message == ""
    assert harness.model.unit.status == original_status


# Mocks to investigate/compare/alter
# NOTE: Syntax: parametrized has to be the outermost decorator
@pytest.mark.parametrize(
    ("deployment_type, leader, cert_type"),
    list(
        itertools.product(
            [
                (DeploymentType.MAIN_ORCHESTRATOR),
                (DeploymentType.OTHER),
                (DeploymentType.FAILOVER_ORCHESTRATOR),
            ],
            [True, False],
            [CertType.UNIT_HTTP.val, CertType.UNIT_TRANSPORT.val],
        )
    ),
)
@responses.activate
def test_on_certificate_available_ca_rotation_third_stage_any_unit_cert_unit(
    deployment_type, leader, cert_type, harness, substrate, mocker, mock_fs_interactions
):
    """Test CA rotation 3rd stage -- *unit* certificate.

    At this point, the new CA has been already saved to the keystore.
    The charm receives a new unit certificate in the 'certificate-available' event.
    The unit has to
        1. save the new certificate
        2. if it was the last one to be updated: remove CA renewal flags
        3. if it was the last one updated: remove CA from keystore

    Applies to:
        - all deployments
        - all units
    """
    cert = "new_cert"
    chain = ["new_chain"]
    ca = "new_ca"
    key = "key"
    keystore_password = "keystore_12345"

    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    exists = mocker.patch("charmlibs.pathops.LocalPath.exists")
    mocker.patch("socket.socket.connect")

    mocker.patch("opensearch_single_kernel.managers.config.ConfigManager.update_opensearch_config")
    read_stored_ca = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca"
    )
    reload_tls_certificates = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.reload_tls_certificates"
    )
    remove_ca_from_request_bundle = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager._remove_ca_from_request_bundle"
    )
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.update_request_ca_bundle")
    mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.all_tls_resources_stored",
        return_value=True,
    )
    workload_class = _workload_class_name(substrate)
    tempfile = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.temp_file"
    )
    run_cmd = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.run_cmd"
    )
    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {
            "csr": "new_csr",
            "keystore-password": keystore_password,
            "truststore-password": "truststore_12345",
            "ca-cert": ca,
            "cert": "cert",
            "key": "new_key",
            "subject": "new_subject",
            "chain": chain,
        },
    )

    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        CertType.UNIT_TRANSPORT,
        {
            "csr": f"{CertType.UNIT_TRANSPORT.val}-csr-new",
            "truststore-password": "truststore_12345",
            "keystore-password": keystore_password,
            "key": key,
            "ca-cert": ca,
            "cert": "old_cert",
        },
    )

    harness.charm.state.secrets.put_object(
        Scope.UNIT,
        CertType.UNIT_HTTP,
        {
            "csr": f"{CertType.UNIT_HTTP.val}-csr-new",
            "truststore-password": "truststore_12345",
            "keystore-password": keystore_password,
            "key": key,
            "ca-cert": ca,
            "cert": "old_cert",
        },
    )

    # The event is addressing the transaction identified by the new csr
    # for the corresponding cert type defined by the test parameter
    event_mock = MagicMock(
        certificate_signing_request=f"{cert_type}-csr-new",
        chain=chain,
        certificate=cert,
        ca=ca,
    )

    # The new CA cert has been saved to the keystore earlier
    read_stored_ca.return_value = ca

    # Applies to ANY deployment type
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=deployment_type,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )

    harness.charm.restart_opensearch_event = MagicMock()
    harness.model.unit.status = MaintenanceStatus()

    with harness.hooks_disabled():
        harness.set_leader(True)
        harness.charm.state.application.is_security_index_initialised = True
        harness.charm.state.application.is_admin_user_initialized = True
        harness.set_leader(leader)

        # We passed the 1st stage of the certificate renewalV
        harness.charm.state.server.tls_ca_renewing = True
        harness.charm.state.server.tls_ca_renewed = True

    reload_tls_certificates.side_effect = None
    mock_response_put_transport_cert("1.1.1.1")
    mock_response_put_http_cert("1.1.1.1")
    original_status = harness.model.unit.status

    exists.return_value = True

    harness.charm.tls_events._on_certificate_available(event_mock)

    certs_dir = str(harness.charm.workload.paths.certs)
    assert re.search(
        "openssl pkcs12 -export .* -out "
        rf"{certs_dir}/{cert_type}\.p12 -name {cert_type}",
        run_cmd.call_args_list[0].args[0],
    )
    assert f"chmod +r {certs_dir}/{cert_type}.p12" in run_cmd.call_args_list[1].args[0]

    if not remove_ca_from_request_bundle.called:
        assert not any("-alias old-ca-0" in call.args[0] for call in run_cmd.call_args_list)
    assert not any("-alias old-ca " in call.args[0] for call in run_cmd.call_args_list)
    assert certs_dir in str(tempfile.call_args_list[0][1]["dir"])

    if remove_ca_from_request_bundle.called:
        assert not harness.charm.state.server.tls_ca_renewing
        assert not harness.charm.state.server.tls_ca_renewed
    else:
        assert harness.charm.state.server.tls_ca_renewing
        assert harness.charm.state.server.tls_ca_renewed

    assert harness.model.unit.status.message == ""
    assert harness.model.unit.status == original_status


# Additional potential phases of the workflow


# Mock to investigate/compare/alter
@pytest.mark.parametrize(
    ("deployment_type", "leader"),
    list(
        itertools.product(
            [
                (DeploymentType.MAIN_ORCHESTRATOR),
                (DeploymentType.OTHER),
                (DeploymentType.FAILOVER_ORCHESTRATOR),
            ],
            [True, False],
        )
    ),
)
def test_on_certificate_available_rotation_ongoing_on_this_unit(
    deployment_type, leader, harness, substrate, mocker, mock_fs_interactions
):
    """Additional 'certificate-available' event while processing CA rotation.

    This run represents a 'certificate-available' right before the leader
    sets the TLS renewal flags in the peer relation.

    In this case, the leader must execute the update logic for itself.

    Remaining units will just wait until the first flags are set, hence
    will not have `run_cmd` calls.

    Applies to:
        - any deployment
        - any unit
    """
    deployment_desc = mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.purge_initial_default_users"
    )
    mocker.patch(
        "opensearch_single_kernel.managers.internal_users.InternalUsersManager.put_or_update_internal_user_leader"
    )
    split_ca_chain = mocker.patch("opensearch_single_kernel.utils.certificates.split_ca_chain")

    mocker.patch("opensearch_single_kernel.managers.config.ConfigManager.update_opensearch_config")
    read_stored_ca = mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.read_stored_ca"
    )
    mocker.patch("opensearch_single_kernel.managers.tls.TlsManager.update_request_ca_bundle")
    workload_class = _workload_class_name(substrate)
    mocker.patch(f"opensearch_single_kernel.workload.{substrate}.{workload_class}.temp_file")
    run_cmd = mocker.patch(
        f"opensearch_single_kernel.workload.{substrate}.{workload_class}.run_cmd"
    )
    add_status = mocker.patch(
        "opensearch_single_kernel.core.state.ClusterState.add_status_if_not_present"
    )
    csr = "old_csr"
    cert = "new_cert"
    chain = ["new_chain"]
    ca = NEW_CA_PEM

    harness.charm.state.secrets.put_object(
        Scope.APP,
        CertType.APP_ADMIN.val,
        {
            "csr": csr,
            "keystore-password": "keystore_12345",
            "truststore-password": "truststore_12345",
            "ca-cert": "old_ca_cert",
            "cert": "old_cert",
        },
    )

    read_stored_ca.return_value = OLD_CA_PEM

    # Applies to ANY deployment type
    deployment_desc.return_value = DeploymentDescription(
        config=PeerClusterConfig(cluster_name="", init_hold=False, roles=[], profile="production"),
        start=StartMode.WITH_GENERATED_ROLES,
        pending_directives=[],
        typ=deployment_type,
        app=App(model_uuid=harness.charm.model.uuid, name=harness.charm.app.name),
        state=DeploymentState(value=State.ACTIVE),
    )

    harness.charm.on.certificate_available = MagicMock(
        certificate_signing_request=csr, chain=chain, certificate=cert, ca=ca
    )

    # this unit already requested the admin certificate, no takeover on leader election
    mocker.patch(f"{TLS_REQUIRES}.get_requirer_csrs", return_value=[MagicMock(csr=csr)])
    harness.set_leader(is_leader=leader)

    # This unit is within the process of certificate renewal
    with harness.hooks_disabled():
        harness.charm.state.server.tls_ca_renewing = True

    split_ca_chain.return_value = ["new_ca"]
    harness.charm.tls_events._on_certificate_available(harness.charm.on.certificate_available)

    if leader:
        assert_run_cmd_matches(run_cmd, r"keytool -changealias -alias ca-0 -destalias old-ca-0")
        assert_run_cmd_matches(run_cmd, r"keytool -importcert.* *-alias ca-0")
        assert_tls_ca_rotation_status(harness)
        assert harness.charm.state.secrets.get_object(Scope.APP, CertType.APP_ADMIN.val) == {
            "csr": csr,
            "chain": "new_chain",
            "keystore-password": "keystore_12345",
            "truststore-password": "truststore_12345",
            "ca-cert": ca,
            "cert": "new_cert",
        }
    else:
        # We have scope == Scope.APP, so we will skip the entire logic
        assert run_cmd.call_count == 0
        add_status.assert_not_called()
        assert harness.charm.state.secrets.get_object(Scope.APP, CertType.APP_ADMIN.val) == {
            "csr": csr,
            "keystore-password": "keystore_12345",
            "truststore-password": "truststore_12345",
            "ca-cert": "old_ca_cert",
            "cert": "old_cert",
        }


# Mock to investigate/compare/alter

# TODO: Add final test of on_certificate_available and rotation ongoing on other unit
# After we implement scale up scale down.


def test_on_certificate_available_same_ca_chain_does_not_rotate_ca(harness, mocker):
    """A CA chain stored in a different order than provided does not start a CA rotation."""
    harness.charm.state.secrets.put_object(Scope.UNIT, CertType.UNIT_HTTP.val, {"csr": "csr"})
    mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    )
    mocker.patch.object(
        harness.charm.tls_manager,
        "read_stored_ca",
        return_value=f"{CHAIN_ROOT_CA_PEM}{CHAIN_INTERMEDIATE_CA_PEM}",
    )
    store_new_ca = mocker.patch.object(harness.charm.tls_manager, "store_new_ca")
    mocker.patch.object(harness.charm.tls_manager, "store_new_tls_resources", return_value=True)
    harness.charm.restart_opensearch_event = MagicMock()

    harness.charm.tls_events._on_certificate_available(
        MagicMock(
            certificate_signing_request="csr",
            certificate="cert",
            chain=["cert"],
            ca=f"{CHAIN_INTERMEDIATE_CA_PEM}{CHAIN_ROOT_CA_PEM}",
        )
    )

    store_new_ca.assert_not_called()
    harness.charm.restart_opensearch_event.emit.assert_not_called()
    assert not harness.charm.state.server.tls_ca_renewing


@pytest.mark.parametrize(
    "stored_ca, expected",
    [
        (f"{CHAIN_ROOT_CA_PEM}{CHAIN_INTERMEDIATE_CA_PEM}", True),
        (CHAIN_INTERMEDIATE_CA_PEM, True),
        (CHAIN_ROOT_CA_PEM, False),
        (OLD_CA_PEM, False),
    ],
    ids=["chain", "intermediate-only", "root-only", "unrelated-ca"],
)
def test_all_tls_resources_stored_checks_cert_is_signed_by_stored_ca(
    stored_ca, expected, harness, mocker
):
    """The unit's certificates count as current only if the stored CA signed them."""
    tls_manager = harness.charm.tls_manager
    mocker.patch.object(tls_manager, "read_stored_ca", return_value=stored_ca)
    mocker.patch.object(tls_manager.workload, "exists", return_value=True)
    mocker.patch.object(tls_manager, "get_secrets_for_cert_type", return_value={})
    mocker.patch.object(tls_manager, "get_cert_from_path", return_value=CHAIN_UNIT_CERT_PEM)

    assert tls_manager.all_tls_resources_stored() is expected


@pytest.fixture
def clients(harness):
    with harness.hooks_disabled():
        harness.set_leader(True)
        client = harness.add_relation(CLIENT_RELATION, "client")
        harness.update_relation_data(client, "client", {"index": "logs"})
        new_client = harness.add_relation(CLIENT_RELATION, "new-client")
    return [harness.model.get_relation(CLIENT_RELATION, id) for id in (client, new_client)]


def tls_ca(harness, relation) -> str:
    return harness.charm.state.external_client_by_relation(relation).tls_ca


def test_finalize_rotation_skips_uninitialized_clients(harness, mocker, clients):
    tls_manager = harness.charm.tls_manager
    mocker.patch.object(tls_manager, "remove_old_ca")
    mocker.patch.object(tls_manager, "update_request_ca_bundle", return_value=True)
    mocker.patch.object(
        type(harness.charm.state.application), "admin_secrets", new_callable=PropertyMock
    ).return_value = {"chain": "new-chain"}

    tls_manager.finalize_ca_certs_rotation()

    assert [tls_ca(harness, relation) for relation in clients] == ["new-chain", ""]


def test_cert_available_skips_uninitialized_clients(
    harness, mocker, patch_deployment_desc, clients
):
    tls_manager = harness.charm.tls_manager
    mocker.patch.object(
        tls_manager, "find_secret", return_value=(Scope.UNIT, CertType.UNIT_HTTP, {})
    )
    mocker.patch.object(tls_manager, "update_certificate_secret_if_needed")
    mocker.patch.object(
        tls_manager, "read_stored_ca", side_effect=lambda alias=None: None if alias else "ca"
    )
    mocker.patch.object(tls_manager, "store_new_tls_resources", return_value=True)
    harness.charm.state.secrets.put_object(
        Scope.APP, CertType.APP_ADMIN.val, {"cert": "cert", "chain": "new-chain"}
    )

    harness.charm.tls_events._on_certificate_available(MagicMock(chain=[], ca="ca"))

    assert [tls_ca(harness, relation) for relation in clients] == ["new-chain", ""]


@pytest.mark.parametrize("operation", ["available", "expiring", "reissue"])
def test_certificate_events_retry_failed_secret_reads(
    harness, mocker, bootstrap_admin_secret, operation
):
    """A read failure leaves the certificate pending; retry completes the same operation."""
    with harness.hooks_disabled():
        harness.set_leader(True)
    charm = harness.charm
    secrets = charm.state.secrets
    events = charm.tls_events
    cert_type = CertType.UNIT_TRANSPORT
    secrets.put_object(Scope.UNIT, cert_type.val, {"csr": "unit-csr", "cert": "old-cert"})
    label = secrets.label(Scope.UNIT, cert_type.val)
    secret_id = secrets.get_secret_id(Scope.UNIT, cert_type.val)
    secrets.cached_secrets.delete(Scope.UNIT, label)
    mocker.patch.object(
        charm.tls_manager, "read_stored_ca", side_effect=lambda alias=None: None if alias else "ca"
    )
    mocker.patch.object(charm.tls_manager, "store_new_tls_resources", return_value=True)
    mocker.patch.object(charm.tls_manager, "update_request_ca_bundle", return_value=True)
    configured = mocker.patch.object(events, "on_tls_conf_set")
    revoke = mocker.patch.object(events.certs, "request_certificate_revocation")
    request = mocker.patch.object(events.certs, "request_certificate_creation")
    event = MagicMock(
        certificate="old-cert", certificate_signing_request="unit-csr", ca="ca", chain=["ca"]
    )
    if operation == "reissue":
        charm.state.server.certs_reissue_pending = {cert_type.val}
        handler = events._on_tls_relation_changed
    elif operation == "expiring":
        handler = events._on_certificate_expiring
    else:
        event.certificate = "new-cert"
        handler = events._on_certificate_available
    get_secret = harness.model.get_secret

    def lookup(*args, **kwargs):
        if kwargs.get("label") == label:
            raise ModelError("Juju temporarily unavailable")
        return get_secret(*args, **kwargs)

    failed = mocker.patch.object(harness.model, "get_secret", side_effect=lookup)
    handler(event)
    event.defer.assert_called_once()
    configured.assert_not_called()
    revoke.assert_not_called()
    request.assert_not_called()
    assert harness.model.get_secret(id=secret_id).get_content()["cert"] == "old-cert"
    if operation == "reissue":
        assert charm.state.server.certs_reissue_pending == {cert_type.val}

    mocker.stop(failed)
    event.reset_mock()
    handler(event)
    event.defer.assert_not_called()
    if operation == "available":
        configured.assert_called_once()
        assert secrets.get_object(Scope.UNIT, cert_type.val)["cert"] == "new-cert"
    elif operation == "expiring":
        revoke.assert_called_once_with(b"unit-csr")
        assert charm.state.server.certs_reissue_pending == {cert_type.val}
    else:
        request.assert_called_once_with(certificate_signing_request=b"unit-csr")
        assert not charm.state.server.certs_reissue_pending


@pytest.mark.parametrize(
    "requested, expected",
    [(["old-csr"], b"old-csr"), ([], b"new-csr")],
    ids=["same-relation", "new-relation"],
)
def test_on_relation_created_csr_reuse(harness, mocker, requested, expected):
    """A deferred retry resends the stored CSR; a new TLS relation gets a new one."""
    mocker.patch(
        "opensearch_single_kernel.core.state.OpenSearchApplication.deployment_desc",
        new_callable=PropertyMock,
    ).return_value = deployment_descriptions["ok"]
    mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.get_secrets_for_cert_type",
        return_value={"csr": "old-csr"},
    )
    mocker.patch(
        "opensearch_single_kernel.managers.tls.TlsManager.create_certificate_signing_request",
        return_value=b"new-csr",
    )
    certs = harness.charm.tls_events.certs
    mocker.patch.object(
        certs, "get_requirer_csrs", return_value=[MagicMock(csr=csr) for csr in requested]
    )
    request = mocker.patch.object(certs, "request_certificate_creation")
    with harness.hooks_disabled():
        harness.set_leader(True)

    harness.charm.tls_events._on_tls_relation_created(MagicMock())

    request.assert_called_with(certificate_signing_request=expected)


def test_post_start_ca_rotation_sets_tls_configured(harness, mocker):
    """The tls_configured flag is set after a restart with certs from a new CA."""
    charm = harness.charm
    charm.state.server.tls_ca_renewing = True
    charm.state.server.tls_ca_renewed = True
    mocker.patch.object(charm.state, "reset_ca_rotation_state")
    mocker.patch.object(charm.tls_manager, "read_stored_ca", return_value=None)
    mocker.patch.object(charm.tls_manager, "all_tls_resources_stored", return_value=True)
    mocker.patch.object(charm.tls_manager, "is_fully_configured", return_value=True)
    mocker.patch.object(charm.tls_manager, "store_admin_tls_secrets_if_applies")
    request = mocker.patch.object(charm.opensearch_events, "request_new_unit_certificates")

    charm.opensearch_events.post_start_ca_rotation()

    assert charm.state.server.tls_configured
    request.assert_not_called()


@pytest.mark.parametrize("issued_by_current_ca", [True, False])
def test_needs_new_cert(harness, mocker, issued_by_current_ca):
    """A cert already issued by the current CA is not requested again."""
    charm = harness.charm
    cert_type = CertType.UNIT_HTTP
    charm.state.secrets.put_object(Scope.UNIT, cert_type.val, {"csr": "unit-csr"})
    mocker.patch(f"{TLS_REQUIRES}.get_certificate_signing_requests", return_value=[])
    mocker.patch(
        f"{TLS_REQUIRES}.get_provider_certificates",
        return_value=[MagicMock(csr="unit-csr\n", revoked=False, certificate="cert")],
    )
    mocker.patch.object(charm.tls_manager, "read_stored_ca", return_value="ca")
    mocker.patch(
        "opensearch_single_kernel.events.opensearch.is_signed_by_ca",
        return_value=issued_by_current_ca,
    )

    assert charm.opensearch_events._needs_new_cert(cert_type) is not issued_by_current_ca


def test_request_certificate_reissue_different_csr(harness, mocker):
    """A changed CSR is renewed in one step"""
    charm = harness.charm
    cert_type = CertType.UNIT_HTTP
    charm.state.secrets.put_object(Scope.UNIT, cert_type.val, {"csr": "new-csr"})
    charm.state.server.certs_reissue_pending = {cert_type.val}
    renewal = mocker.patch(f"{TLS_REQUIRES}.request_certificate_renewal")

    charm.tls_events.request_certificate_reissue(cert_type, "old-csr")

    renewal.assert_called_once_with(
        old_certificate_signing_request=b"old-csr",
        new_certificate_signing_request=b"new-csr",
    )
    assert not charm.state.server.certs_reissue_pending
