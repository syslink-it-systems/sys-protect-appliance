# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from python.srv.core import edition, tls_bootstrap
from python.srv.core.mongo_db_wrapper import SYSTEM_STATE
from python.srv.services import agent_trust, tls_certificate_service
from python.srv.services.api_errors import ApiError
from python.srv.services.engine import repository_admin, system_info

URL = "https://customer.example.com"


def settings(**values: str):
    names = {"edition": "ABR_EDITION", "url": "ABR_PUBLIC_URL", "proxies": "ABR_TRUSTED_PROXIES", "cert": "ABR_TLS_PUBLIC_CERT_FILE"}
    return patch.dict(os.environ, {names[key]: value for key, value in values.items()})


class EditionTests(unittest.TestCase):
    def test_a_server_is_an_appliance_unless_told_otherwise(self) -> None:
        with settings(edition=""):
            self.assertEqual(edition.edition(), "appliance")
            edition.check()
        self.assertEqual(system_info.system_version()["edition"], "appliance")

    def test_an_unknown_edition_is_not_taken_for_the_appliance(self) -> None:
        with settings(edition="clout"), self.assertRaisesRegex(RuntimeError, "ABR_EDITION"):
            edition.check()

    def test_the_cloud_needs_its_address_and_named_proxies(self) -> None:
        with settings(edition="cloud", url=""), self.assertRaisesRegex(RuntimeError, "ABR_PUBLIC_URL"):
            edition.check()
        with settings(edition="cloud", url=URL, proxies="*"), self.assertRaisesRegex(RuntimeError, "ABR_TRUSTED_PROXIES"):
            edition.check()
        with settings(edition="cloud", url=URL, proxies="10.0.0.2, 10.1.0.0/16"):
            edition.check()
            self.assertEqual(edition.trusted_proxies(), ["10.0.0.2", "10.1.0.0/16"])

    def test_the_public_address_is_an_https_origin(self) -> None:
        for value, wanted in ((URL + "/", URL), (URL + ":443", URL), (URL + ":8443", URL + ":8443"), ("https://[2001:db8::1]", "https://[2001:db8::1]")):
            with settings(url=value):
                self.assertEqual(edition.public_url(), wanted)
        for value in ("http://customer.example.com", URL + "/console", "customer.example.com", "https://u:p@example.com", URL + ":x"):
            with self.subTest(value), settings(url=value), self.assertRaises(RuntimeError):
                edition.public_url()


class CloudRepositoryTests(unittest.TestCase):
    def test_no_repository_on_the_shared_machines_disk(self) -> None:
        with tempfile.TemporaryDirectory() as folder, settings(edition="cloud", url=URL):
            for payload in (
                {"type": "local", "path": folder},
                {"type": "local", "address": folder},
                {"type": "smb", "path": folder, "server": "nas", "share": "backup"},
                {"type": "nfs", "server": "nas", "share": "/backup"},
            ):
                with self.subTest(payload), self.assertRaises(ApiError) as caught:
                    repository_admin.create_repository_record({"name": "Disk", **payload})
                self.assertEqual(caught.exception.code, "not_in_cloud")


class PublicCertificateTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        key = patch.dict(os.environ, {"ABR_CREDENTIAL_KEY_FILE": str(self.folder / "credentials.key")})
        key.start()
        self.addCleanup(key.stop)
        SYSTEM_STATE.pop(agent_trust.STATE_ID, None)
        self.addCleanup(SYSTEM_STATE.pop, agent_trust.STATE_ID, None)
        self.own = self.certificate("own")
        self.balancer = self.certificate("balancer")
        tls_certificate_service.register_live_tls(self.own, self.own.with_suffix(".key"), None)
        self.addCleanup(tls_certificate_service.clear_live_tls)
        agent_trust.reset()
        self.addCleanup(agent_trust.reset)

    def certificate(self, name: str) -> Path:
        path = self.folder / f"{name}.crt"
        tls_bootstrap.ensure_self_signed_cert(path, path.with_suffix(".key"))
        return path

    def test_agents_are_told_the_load_balancers_certificate_and_only_the_public_address(self) -> None:
        own = tls_certificate_service.served_fingerprint()
        with settings(url=URL, cert=str(self.balancer)):
            presented = tls_certificate_service.served_fingerprint()
            self.assertNotEqual(presented, own)
            self.assertEqual(tls_certificate_service.get_certificate()["fingerprint_sha256"], presented)
            self.assertEqual(agent_trust.prove("5a" * 32)["certificate_sha256"], presented.replace(":", ""))
            self.assertEqual(agent_trust.server_urls(8443), [URL])

    def test_a_new_certificate_of_the_load_balancer_needs_no_restart(self) -> None:
        with settings(cert=str(self.balancer)):
            before = tls_certificate_service.served_fingerprint()
            self.certificate("next").replace(self.balancer)
            self.assertNotEqual(tls_certificate_service.served_fingerprint(), before)

    def test_a_customer_does_not_change_the_providers_certificate(self) -> None:
        for values in ({"edition": "cloud", "url": URL}, {"cert": str(self.balancer)}):
            with settings(**values):
                for change in (lambda: tls_certificate_service.install_certificate("x", "y"), tls_certificate_service.revert_to_generated_certificate):
                    with self.assertRaises(ApiError) as caught:
                        change()
                    self.assertEqual(caught.exception.code, "certificate_managed_by_provider")


if __name__ == "__main__":
    unittest.main()
