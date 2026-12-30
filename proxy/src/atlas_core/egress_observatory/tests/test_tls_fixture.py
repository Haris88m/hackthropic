"""Certificate fixture portability; no proxy, sockets, or system trust changes."""

import subprocess

from atlas_core.egress_observatory.tests.test_live_proxy import _certificates


def test_fixture_chain_is_independent_of_host_req_defaults(tmp_path, monkeypatch):
    # Host openssl.cnf files can supply their own req/x509 extensions. The
    # fixture must define its own CA profile instead of merging both profiles.
    config = tmp_path / "host.cnf"
    config.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=host_leaf\n"
        "[dn]\n[host_leaf]\nkeyUsage=critical,digitalSignature\n"
    )
    monkeypatch.setenv("OPENSSL_CONF", str(config))
    for name in ("issuer", "unrelated"):
        (tmp_path / name).mkdir()
    issuer, leaf, _ = _certificates(tmp_path / "issuer")
    unrelated, _, _ = _certificates(tmp_path / "unrelated")
    for ca, should_pass in ((issuer, True), (unrelated, False)):
        result = subprocess.run(
            ["openssl", "verify", "-purpose", "sslserver", "-CAfile", str(ca), str(leaf)],
            capture_output=True, text=True, check=False, timeout=10,
        )
        assert (result.returncode == 0) == should_pass, result.stderr
