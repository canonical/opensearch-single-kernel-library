#!/usr/bin/env python3
# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Handler for TLS events."""

import logging
from typing import TYPE_CHECKING

from ops import (
    ActionEvent,
    LeaderElectedEvent,
    ModelError,
    Object,
    RelationBrokenEvent,
    RelationChangedEvent,
    RelationCreatedEvent,
)

from opensearch_single_kernel.common.constants import (
    OLD_CA_ALIAS,
    OPENSEARCH_USERS,
    TLS_RELATION,
    CertType,
    DeploymentType,
    PClusterRefreshRelDataRes,
    Scope,
    StoreType,
)
from opensearch_single_kernel.common.exceptions import (
    OpenSearchCmdError,
    OpenSearchError,
    OpenSearchFileOperationError,
    OpenSearchK8sError,
)
from opensearch_single_kernel.lib.charms.tls_certificates_interface.v3.tls_certificates import (
    CertificateAvailableEvent,
    CertificateExpiringEvent,
    CertificateInvalidatedEvent,
    TLSCertificatesRequiresV3,
)
from opensearch_single_kernel.utils.certificates import ca_fingerprints
from opensearch_single_kernel.utils.helpers import generate_password
from opensearch_single_kernel.utils.secrets import password_key

if TYPE_CHECKING:
    from opensearch_single_kernel.charms.base import OpenSearchBaseCharm

logger = logging.getLogger(__name__)


class TLSEventsHandler(Object):
    """Class implementing OpenSearch TLS events handling."""

    def __init__(self, charm: "OpenSearchBaseCharm"):
        super().__init__(charm, key="tls_events")
        self.charm = charm

        # Requirer
        self.certs = TLSCertificatesRequiresV3(charm, TLS_RELATION, expiry_notification_time=23)

        # Events
        self.framework.observe(
            self.charm.on[TLS_RELATION].relation_created, self._on_tls_relation_created
        )
        self.framework.observe(
            self.charm.on[TLS_RELATION].relation_changed, self._on_tls_relation_changed
        )
        self.framework.observe(
            self.charm.on[TLS_RELATION].relation_broken, self._on_tls_relation_broken
        )
        self.framework.observe(self.charm.on.leader_elected, self._on_leader_elected)

        self.framework.observe(self.certs.on.certificate_available, self._on_certificate_available)
        self.framework.observe(self.certs.on.certificate_expiring, self._on_certificate_expiring)
        self.framework.observe(
            self.certs.on.certificate_invalidated, self._on_certificate_invalidated
        )

        # Actions
        self.framework.observe(self.charm.on.set_tls_private_key_action, self._on_set_private_key)
        self.framework.observe(self.charm.on.set_password_action, self._on_set_password_action)
        self.framework.observe(self.charm.on.get_password_action, self._on_get_password_action)

    def _on_set_private_key(self, event: ActionEvent) -> None:  # noqa: C901
        """Set the TLS private key, which will be used for requesting the certificate."""
        if not self.charm.state.application.deployment_desc:
            event.fail("The action can only be run once the deployment is complete.")
            return

        try:
            if self.charm.upgrades_manager.in_progress:
                event.fail("Setting private key not supported while upgrade in-progress")
                return
        except OpenSearchK8sError as e:
            logger.error("Cannot check upgrade state: %s", e)
            event.fail("Cannot check upgrade state. See logs.")
            return

        if not self.charm.state.tls_relation:
            event.fail("TLS relation not available.")
            return

        cert_type = CertType(event.params["category"])  # type
        scope = Scope.APP if cert_type == CertType.APP_ADMIN else Scope.UNIT
        if scope == Scope.APP and not (
            self.charm.unit.is_leader()
            and self.charm.state.application.deployment_desc.typ
            == DeploymentType.MAIN_ORCHESTRATOR
        ):
            event.fail(
                "Only the juju leader unit of the main orchestrator can set private key for the admin certificates."
            )
            return

        if cert_type.val in self.charm.state.server.certs_reissue_pending:
            event.fail(
                f"A reissue of the {cert_type.val} certificate is already in progress. "
                "Retry once it completes."
            )
            return

        try:
            old_csr = (self.charm.tls_manager.get_secrets_for_cert_type(cert_type) or {}).get(
                "csr"
            )
            secrets = {
                "key": event.params.get("key", None),
                "key-password": event.params.get("password", None),
            }
            csr = self.charm.tls_manager.create_certificate_signing_request(
                scope, cert_type, secret=secrets
            )

            if not old_csr:
                self.certs.request_certificate_creation(certificate_signing_request=csr)
            elif old_csr.rstrip() == csr.decode().rstrip():
                # Make sure the TLS provider is aware of the CSR
                requested_csrs = {
                    req.csr.strip() for req in self.certs.get_certificate_signing_requests()
                }
                if csr.decode().strip() not in requested_csrs:
                    logger.info(
                        "CSR of %s not found in the relation, requesting it.", cert_type.val
                    )
                    self.certs.request_certificate_creation(certificate_signing_request=csr)
                    return
                event.set_results(
                    {"message": "The provided key is already in use; no renewal requested."}
                )
            else:
                self.certs.request_certificate_renewal(
                    old_certificate_signing_request=old_csr.encode("utf-8"),
                    new_certificate_signing_request=csr,
                )
        except ValueError as e:
            logger.error(e)
            event.fail(f"Private key not rotated due to:\n{str(e)}")
        except ModelError as e:
            logger.error(e)
            event.fail(
                f"Private key not rotated due to credentials access error, please retry.\n{e}"
            )

    def _is_workload_ready(self) -> bool:
        """Check if the workload is present or connectable."""
        try:
            return self.charm.workload.workload_present or self.charm.workload.can_connect
        except OpenSearchCmdError as e:
            logger.warning("Failed to check the workload status: %s", e)
            return False

    def _on_tls_relation_created(self, event: RelationCreatedEvent) -> None:  # noqa: C901
        """Request certificate when TLS relation created."""
        if not self._is_workload_ready():
            logger.warning("Workload not ready for TLS relation created, deferring.")
            event.defer()
            return

        try:
            if self.charm.upgrades_manager.in_progress:
                logger.warning(
                    "Modifying relations during an upgrade is not supported."
                    "The charm may be in a broken, unrecoverable state"
                )
                event.defer()
                return
        except OpenSearchK8sError as e:
            logger.warning("Cannot check upgrade state: %s", e)
            event.defer()
            return

        if not (deployment_desc := self.charm.state.application.deployment_desc):
            event.defer()
            return

        if not self.charm.state.fqdn_resolvable:
            logger.warning(
                "Unit canonical FQDN not yet resolvable in DNS, deferring CSR generation."
            )
            event.defer()
            return

        try:
            cert_types = [CertType.UNIT_TRANSPORT, CertType.UNIT_HTTP]
            if (
                self.charm.unit.is_leader()
                and deployment_desc.typ == DeploymentType.MAIN_ORCHESTRATOR
            ):
                self.charm.tls_manager.create_store_pwd_if_not_exists(
                    Scope.APP, CertType.APP_ADMIN, StoreType.TRUSTSTORE
                )
                cert_types.insert(0, CertType.APP_ADMIN)
            elif not self.charm.state.application.admin_secrets.get("truststore-password"):
                logger.debug("Truststore-password from main-orchestrator not available yet.")
                event.defer()
                return

            requested = {request.csr.strip() for request in self.certs.get_requirer_csrs()}
            for cert_type in cert_types:
                scope = Scope.APP if cert_type == CertType.APP_ADMIN else Scope.UNIT
                self.charm.tls_manager.create_store_pwd_if_not_exists(
                    scope, cert_type, StoreType.KEYSTORE
                )
                # Reuse the saved request when a previous bootstrap attempt was deferred.
                secrets = self.charm.tls_manager.get_secrets_for_cert_type(cert_type)
                csr = secrets.get("csr")
                if csr and csr.strip() in requested:
                    csr = csr.encode("utf-8")
                else:
                    csr = self.charm.tls_manager.create_certificate_signing_request(
                        scope, cert_type
                    )
                self.certs.request_certificate_creation(certificate_signing_request=csr)
        except ModelError as e:
            logger.warning(
                "Failed to read or write TLS secrets, deferring TLS bootstrap: %s",
                e,
            )
            event.defer()

    def _on_certificate_available(self, event: CertificateAvailableEvent) -> None:
        """Install the available certificate, retrying failed Juju operations."""
        try:
            self._install_certificate(event)
        except ModelError as e:
            logger.warning(
                "Cannot access Juju credentials; deferring certificate installation: %s", e
            )
            event.defer()

    def _install_certificate(self, event: CertificateAvailableEvent) -> None:  # noqa: C901
        """Enable TLS when TLS certificate available.

        CertificateAvailableEvents fire whenever a new certificate is created by the TLS charm.
        """
        if not (deployment_desc := self.charm.state.application.deployment_desc):
            logger.debug("Deployment description not yet computed, deferring event.")
            event.defer()
            return

        if not self._is_workload_ready():
            logger.warning("Workload not ready for certificate available, deferring.")
            event.defer()
            return

        try:
            scope, cert_type, secrets = self.charm.tls_manager.find_secret(
                event.certificate_signing_request, "csr"
            )
            logger.debug("%s.%s TLS certificate available.", scope.val, cert_type.val)
        except TypeError:
            logger.debug("Unknown certificate available.")
            return
        # variables for better readability
        deployment_desc = self.charm.state.application.deployment_desc
        is_main_orchestrator = deployment_desc.typ == DeploymentType.MAIN_ORCHESTRATOR

        logger.debug("Received certificate for scope: %s, cert_type: %s", scope.val, cert_type.val)

        if not self.charm.unit.is_leader() and scope == Scope.APP:
            return

        # skip a deferred event if the provider has issued another cert for same csr
        if any(
            provider_cert.csr.strip() == event.certificate_signing_request.strip()
            and provider_cert.certificate.strip() != event.certificate.strip()
            for provider_cert in self.certs.get_provider_certificates()
        ):
            logger.debug("Ignoring a replaced %s certificate.", cert_type.val)
            return

        old_cert = secrets.get("cert", None)
        ca_chain = "\n".join(event.chain[::-1])

        self.charm.tls_manager.update_certificate_secret_if_needed(
            scope=scope,
            cert_type=cert_type,
            ca_chain=ca_chain,
            certificate=event.certificate,
            ca=event.ca,
        )

        try:
            current_stored_ca = self.charm.tls_manager.read_stored_ca()

        except OpenSearchFileOperationError as e:
            logger.error("Error while reading stored CA certificate: %s", e)
            event.defer()
            return
        logger.debug("Current stored CA: %s, New CA: %s", current_stored_ca, event.ca)
        if ca_fingerprints(current_stored_ca) != ca_fingerprints(event.ca):
            if not self.charm.tls_manager.store_new_ca(
                cert_type,
                create_store_pwd=self.charm.unit.is_leader() and is_main_orchestrator,
            ):
                logger.debug("Could not store new CA certificate.")
                event.defer()
                return

            # replacing the current CA initiates a rolling restart and certificate renewal
            # the workflow is the following:
            # get new CA -> set tls_ca_renewing -> restart -> post_start_init -> set tls_ca_renewed
            # -> request new certs -> get new certs -> on_tls_conf_set
            # -> delete both tls_ca_renewing and tls_ca_renewed
            if current_stored_ca:
                self.charm.state.server.tls_ca_renewing = True
                peer_clusters_servers = self.charm.state.all_peer_clusters_servers(remote=False)
                for peer_cluster_server in peer_clusters_servers:
                    peer_cluster_server.tls_ca_renewing = True
                logger.debug("Restarting opensearch due to CA rotation")
                self.charm.restart_opensearch_event.emit()
                event.defer()
                return

        # store the certificates and keys in a key store
        if not self.charm.tls_manager.store_new_tls_resources(
            cert_type, self.charm.tls_manager.get_secrets_for_cert_type(cert_type)
        ):
            event.defer()
            return

        # apply the chain.pem file for API requests, only if the CA cert has not been updated
        admin_secrets = self.charm.state.application.admin_secrets
        try:
            old_ca_present = self.charm.tls_manager.read_stored_ca(alias=OLD_CA_ALIAS)
        except OpenSearchFileOperationError as e:
            logger.error("Error while reading stored CA certificate: %s", e)
            event.defer()
            return

        if not old_ca_present:
            if not admin_secrets.get("cert"):
                if not self.charm.tls_manager.update_request_ca_bundle():
                    event.defer()
                    return

            # while the old CA is still in the trust store the fleet has not reloaded the new
            # one yet: external clients only get it in finalize_ca_certs_rotation()
            for external_client in self.charm.state.external_clients:
                # skip clients that haven't requested an index yet
                if not external_client.index:
                    continue
                try:
                    external_client.tls_ca = self.charm.state.secrets.get_object(
                        Scope.APP, CertType.APP_ADMIN.val
                    )["chain"]
                except KeyError as e:
                    # As we are setting the ca_chain, it should not be likely to happen a KeyError
                    # at update_certs. This logic is left for a very corner case.
                    logger.error("Failed to update relation TLS info: missing key %s", str(e))
                    event.defer()
                    return

        if admin_secrets.get("chain") and not old_ca_present:
            if not self.charm.tls_manager.update_request_ca_bundle():
                event.defer()
                return

        # store the admin certificates in non-leader units
        # if admin cert not available we need to defer, otherwise it will never be stored
        if not self.charm.unit.is_leader():
            if admin_secrets.get("cert"):
                if not self.charm.tls_manager.store_new_tls_resources(
                    CertType.APP_ADMIN, admin_secrets
                ):
                    event.defer()
                    return
            else:
                logger.info("Admin certificate not available yet. Waiting for next events.")
                event.defer()
                return

        renewal = old_ca_present is not None or (
            old_cert is not None and old_cert != event.certificate
        )

        try:
            self.on_tls_conf_set(event, scope, cert_type, renewal)
        except (OpenSearchError, OpenSearchFileOperationError) as e:
            logger.exception(e)
            event.defer()

        # Publish secrets and readiness after updating tls_configured, including on
        # the failover: consumers need this before they can bootstrap the cluster.
        if self.charm.unit.is_leader() and self.charm.state.is_peer_cluster_provider():
            if (
                self.charm.peer_cluster_orchestrator_manager.refresh_relation_data()
                == PClusterRefreshRelDataRes.FAILED
            ):
                event.defer()

    def _on_certificate_expiring(
        self, event: CertificateExpiringEvent | CertificateInvalidatedEvent
    ) -> None:
        """Request the new certificate when old certificate is expiring."""
        logger.info("Received event type %s", type(event).__name__)

        try:
            scope, cert_type, secrets = self.charm.tls_manager.find_secret(
                event.certificate, "cert"
            )
            logger.debug("%s.%s TLS certificate expiring.", scope.val, cert_type.val)
        except TypeError:
            logger.debug("Unknown certificate expiring.")
            return
        except ModelError as e:
            logger.warning("Cannot read TLS credentials; deferring certificate renewal: %s", e)
            event.defer()
            return

        # In case old leader is back and receive certificate expiring
        if scope == Scope.APP and not self.charm.unit.is_leader():
            # this unit was the leader that requested the admin certificate, the current
            # leader requested its own on election and is in charge of renewing it
            logger.info("Admin certificate expiring on a non-leader unit, leaving it to leader.")
            return

        del self.charm.state.server.tls_configured

        peer_clusters_servers = self.charm.state.all_peer_clusters_servers(remote=False)
        for peer_cluster_server in peer_clusters_servers:
            del peer_cluster_server.tls_configured

        old_csr = secrets["csr"]

        if cert_type != CertType.APP_ADMIN and not self.charm.state.fqdn_resolvable:
            logger.warning(
                "Unit canonical FQDN not yet resolvable in DNS, deferring certificate renewal."
            )
            event.defer()
            return

        self.request_certificate_reissue(cert_type, old_csr)

    def request_certificate_reissue(self, cert_type: CertType, old_csr: str | None) -> None:
        """Request certificate to be reissued

        This is done by revoking the current certificate and waiting for the provider to drop it
        before re-requesting it. This is necessary because the provider will ignore a request
        for a certificate that is already issued.
        """
        if not (csr := old_csr):
            logger.warning("No CSR provided for %s, nothing to reissue.", cert_type.val)
            return

        # if request is not identical, use one-step request rather than revoke + re-request
        new_csr = self.charm.tls_manager.get_secrets_for_cert_type(cert_type).get("csr")
        if new_csr and new_csr.strip() != csr.strip():
            self.certs.request_certificate_renewal(
                old_certificate_signing_request=csr.encode("utf-8"),
                new_certificate_signing_request=new_csr.encode("utf-8"),
            )
            self.charm.state.server.certs_reissue_pending = (
                self.charm.state.server.certs_reissue_pending - {cert_type.val}
            )
            return

        logger.debug("Revoking the CSR of %s to request a new one.", cert_type.val)
        self.certs.request_certificate_revocation(csr.encode("utf-8"))

        self.charm.state.server.certs_reissue_pending = (
            self.charm.state.server.certs_reissue_pending | {cert_type.val}
        )
        logger.info(
            "Revoked the CSR of %s, awaiting the provider before re-requesting it.",
            cert_type.val,
        )

    def _on_certificate_invalidated(self, event: CertificateInvalidatedEvent) -> None:
        """Handle a cert that was revoked or has expired"""
        logger.debug("Received certificate invalidation. Reason: %s", event.reason)
        self._on_certificate_expiring(event)

    def _on_tls_relation_changed(self, event: RelationChangedEvent) -> None:
        """Handle the TLS relation changed event.

        This is mainly used for checking if the provider has dropped the
        revoked certificates, so we can re-request them.
        """
        # If no pending certificates just skip
        if not (pending := self.charm.state.server.certs_reissue_pending):
            return

        provider_csrs = {cert.csr.rstrip() for cert in self.certs.get_provider_certificates()}

        still_pending = set()
        for cert_type_val in pending:
            try:
                cert_type = CertType(cert_type_val)
            except ValueError:
                logger.warning("Unknown cert type %s flagged for reissue.", cert_type_val)
                continue

            # Only the leader should renew the admin cert, non-leader units should drop any pending
            # admin renewal and continue processing renewals for their own unit-level certificates
            if cert_type == CertType.APP_ADMIN and not self.charm.unit.is_leader():
                continue
            try:
                secrets = self.charm.tls_manager.get_secrets_for_cert_type(cert_type)
            except ModelError as e:
                logger.warning("Cannot read TLS credentials; deferring certificate reissue: %s", e)
                event.defer()
                return
            # If we have already dropped the CSR from our secrets, we cannot re-request it anymore.
            if not (csr := secrets["csr"]):
                logger.warning(
                    "No CSR stored for %s anymore, dropping its pending reissue.", cert_type_val
                )
                continue

            # If CSR is still present in relation data
            if csr.rstrip() in provider_csrs:
                logger.info(
                    "Provider still holds a certificate for %s, retrying its reissue later.",
                    cert_type_val,
                )
                still_pending.add(cert_type_val)
                continue
            # CSR dropped, request new one
            self.certs.request_certificate_creation(
                certificate_signing_request=csr.encode("utf-8")
            )
            logger.info("Re-requested the CSR of %s.", cert_type_val)

        if still_pending:
            self.charm.state.server.certs_reissue_pending = still_pending
        else:
            del self.charm.state.server.certs_reissue_pending

    def _on_leader_elected(self, event: LeaderElectedEvent) -> None:
        """Request the admin certificate from the new leader.

        The certificate expiry is only notified to the unit that requested it.
        """
        if not self.charm.unit.is_leader() or not self.charm.state.tls_relation:
            return

        if not (deployment_desc := self.charm.state.application.deployment_desc):
            event.defer()
            return

        if deployment_desc.typ != DeploymentType.MAIN_ORCHESTRATOR:
            return

        # Not requested yet, or already requested by this unit
        admin_csr = self.charm.state.application.admin_secrets.get("csr")
        requested_csrs = {req.csr.strip() for req in self.certs.get_requirer_csrs()}
        if not admin_csr or admin_csr.strip() in requested_csrs:
            return

        if self.charm.upgrades_manager.in_progress:
            event.defer()
            return

        # New key: the provider ignores a CSR it already issued a certificate for
        logger.info("Requesting a new admin certificate after leader election.")
        csr = self.charm.tls_manager.create_certificate_signing_request(
            Scope.APP, CertType.APP_ADMIN
        )
        self.certs.request_certificate_creation(certificate_signing_request=csr)

    def _on_tls_relation_broken(self, _: RelationBrokenEvent) -> None:
        """Notify the charm that the relation is broken."""
        try:
            if self.charm.upgrades_manager.in_progress:
                logger.warning(
                    "Modifying relations during an upgrade is not supported."
                    "The charm may be in a broken, unrecoverable state"
                )
        except OpenSearchK8sError as e:
            logger.warning("Cannot check upgrade state: %s", e)

    def on_tls_conf_set(
        self,
        event: CertificateAvailableEvent,
        scope: Scope,
        cert_type: CertType,
        renewal: bool,
    ) -> None:
        """Called after certificate ready and stored on the corresponding scope databag.

        - Store the cert on the file system, on all nodes for APP certificates
        - Update the corresponding yaml conf files
        - Run the security admin script

        Raises:
            OpenSearchFileOperationError: If there is an error while operating with certificate
              files.
        """
        if scope == Scope.UNIT:
            admin_secrets = self.charm.state.application.admin_secrets
            if not admin_secrets.get("truststore-password"):
                event.defer()
                return

            self.charm.config_manager.update_opensearch_config()
            # write the admin cert conf on all units, in case there is a leader loss + cert renewal
            if not admin_secrets.get("subject"):
                return

        if not self.charm.tls_manager.store_admin_tls_secrets_if_applies():
            event.defer()
            return

        # In case of renewal of the unit transport layer cert - restart opensearch
        if not renewal or not self.charm.state.application.is_admin_user_initialized:
            return

        if not self.charm.tls_manager.is_fully_configured():
            logger.debug("TLS not fully configured yet, deferring event.")
            event.defer()
            return

        if self.charm.state.server.started:
            if not self.charm.tls_manager.reload_tls_certificates():
                self.charm.restart_opensearch_event.emit()
                return
            self.charm.tls_manager.set_tls_configured()

        self.charm.state.reset_ca_rotation_state()
        # if all certs are stored and CA rotation is complete in the cluster
        # we delete the old ca and update the chain to only include the new one
        if (
            self.charm.tls_manager.read_stored_ca(OLD_CA_ALIAS)
            and self.charm.state.ca_and_certs_rotation_complete_in_cluster
        ):
            logger.info("on_tls_conf_set: Detected CA rotation complete in cluster")
            self.charm.tls_manager.finalize_ca_certs_rotation()

    def _on_set_password_action(self, event: ActionEvent) -> None:
        """Set new admin password from user input or generate if not passed."""
        if not self.charm.state.application.deployment_desc:
            event.fail("The action can only be run once the deployment is complete.")
            return
        if self.charm.state.application.deployment_desc.typ != DeploymentType.MAIN_ORCHESTRATOR:
            event.fail("The action can only be run on the main orchestrator cluster.")
            return
        if not self.charm.unit.is_leader():
            event.fail("The action can only be run on leader unit.")
            return

        try:
            if self.charm.upgrades_manager.in_progress:
                event.fail("Setting password not supported while upgrade in-progress")
                return
        except OpenSearchK8sError as e:
            logger.error("Cannot check upgrade state: %s", e)
            event.fail("Cannot check upgrade state. See logs.")
            return

        user_name = event.params.get("username")
        if user_name not in OPENSEARCH_USERS:
            event.fail(f"Only the {OPENSEARCH_USERS} usernames are allowed for this action.")
            return

        password = event.params.get("password") or generate_password()
        try:
            if not self.charm.internal_users_manager.put_or_update_internal_user_leader(
                user_name, password
            ):
                event.fail("Failed to update user")
                return
            label = password_key(user_name)
            event.set_results({label: password})

            # We know we are already running for MAIN_ORCH. and its leader unit
            if (
                self.charm.peer_cluster_orchestrator_manager.refresh_relation_data()
                == PClusterRefreshRelDataRes.FAILED
            ):
                event.fail(
                    f"Password updated for {user_name}, but peer-cluster synchronisation "
                    "is incomplete. Check the unit logs."
                )
        except (OpenSearchError, ModelError) as e:
            event.fail(f"Failed to complete password change for {user_name}: {e}")

    def _on_get_password_action(self, event: ActionEvent) -> None:
        """Return the password and cert chain for the admin user of the cluster."""
        if not self.charm.state.application.deployment_desc:
            event.fail("The action can only be run once the deployment is complete.")
            return

        user_name = event.params.get("username")
        if user_name not in OPENSEARCH_USERS:
            event.fail(f"Only the {OPENSEARCH_USERS} username is allowed for this action.")
            return

        if not self.charm.state.application.is_admin_user_initialized:
            event.fail(f"{user_name} user not configured yet.")
            return

        try:
            if not self.charm.tls_manager.is_fully_configured():
                event.fail("TLS certificates not configured yet.")
                return

            password = self.charm.state.application.get_user_password(user_name)
            ca_chain = self.charm.state.application.admin_secrets["chain"]
        except ModelError as e:
            logger.error(e)
            event.fail(f"Cannot read credentials for {user_name}, please retry:\n{e}")
            return

        event.set_results(
            {
                "username": user_name,
                "password": password,
                "ca-chain": ca_chain,
            }
        )
