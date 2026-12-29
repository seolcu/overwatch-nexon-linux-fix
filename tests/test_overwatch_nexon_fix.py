#!/usr/bin/env python3
"""Offline regression tests for overwatch-nexon-linux-fix.sh."""

import base64
import fcntl
import hashlib
import os
import re
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "overwatch-nexon-linux-fix.sh"

SELF_SIGNED_G4 = "DDFB16CD4931C973A2037D3FC83A4D7D775D05E4"
CROSS_G4 = "A99D5B79E9F1CDA59CDAB6373169D5353F5874C6"
PINNED_ROOT = "0563B8630D62D75ABBC8AB1E4BDFB5A899B24D43"


def run_cmd(cmd, env=None, cwd=None, check=False):
    return subprocess.run(
        cmd,
        env=env,
        cwd=cwd,
        text=True,
        capture_output=True,
        check=check,
    )


def cert_sha1_from_pem(pem_text):
    body = "".join(
        line.strip()
        for line in pem_text.splitlines()
        if line.strip() and not line.startswith("-----")
    )
    return hashlib.sha1(base64.b64decode(body)).hexdigest().upper()


def pem_to_der(pem_text):
    body = "".join(
        line.strip()
        for line in pem_text.splitlines()
        if line.strip() and not line.startswith("-----")
    )
    return base64.b64decode(body)


def format_wine_reg_cert_section(store, thumb, der_bytes, *, lower_header=False, crlf=False):
    sha1 = hashlib.sha1(der_bytes).digest()
    blob = struct.pack("<III", 3, 1, len(sha1)) + sha1
    blob += struct.pack("<III", 32, 1, len(der_bytes)) + der_bytes
    hexs = ["%02x" % b for b in blob]
    blob_key = '"blob"=hex:' if lower_header else '"Blob"=hex:'
    lines, cur = [], blob_key
    for i, h in enumerate(hexs):
        piece = h + ("," if i < len(hexs) - 1 else "")
        if len(cur) + len(piece) > 76:
            lines.append(cur + "\\")
            cur = "  "
        cur += piece
    lines.append(cur)
    key = f"Software\\\\Microsoft\\\\SystemCertificates\\\\{store}\\\\Certificates\\\\{thumb}"
    if lower_header:
        key = key.lower()
    nl = "\r\n" if crlf else "\n"
    return f"[{key}] 1700000000{nl}#time=1da000000000000{nl}" + nl.join(lines) + nl


def build_minimal_signed_pe(pkcs7_der: bytes | None) -> bytes:
    """Build a minimal valid PE32+ binary optionally carrying a WIN_CERTIFICATE."""
    e_lfanew = 0x80
    dd_off = e_lfanew + 24 + 112  # PE32+ DataDirectory start
    sec_entry_off = dd_off + 4 * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY (index 4)
    header_size = 0x200
    buf = bytearray(header_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\0\0"
    struct.pack_into("<H", buf, e_lfanew + 24, 0x20B)  # PE32+
    if pkcs7_der is not None:
        win_cert_len = 8 + len(pkcs7_der)
        win_cert = struct.pack("<IHH", win_cert_len, 0x0200, 0x0002) + pkcs7_der
        sec_off = len(buf)
        struct.pack_into("<II", buf, sec_entry_off, sec_off, len(win_cert))
        buf.extend(win_cert)
    return bytes(buf)


def make_stub_bwrap(bin_dir: Path, log_path: Path | None = None) -> Path:
    """Create a stub bwrap executable that logs invocations and runs the wrapped command."""
    bwrap = bin_dir / "bwrap"
    log_line = f'printf "%s\\n" "$*" >> "{log_path}"\n' if log_path else ""
    bwrap.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'if [ "${1:-}" = "--version" ]; then echo "bubblewrap 0.9.0-stub"; exit 0; fi\n'
        f"{log_line}"
        'while [ $# -gt 0 ]; do\n'
        '    if [ "$1" = "--" ]; then shift; break; fi\n'
        "    shift\n"
        "done\n"
        'exec "$@"\n',
        encoding="utf-8",
    )
    bwrap.chmod(0o755)
    return bwrap


def extract_host_self_signed_g4() -> str:
    """Extract the real self-signed G4 cert from the host CA bundle if present."""
    for path in (
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
    ):
        if os.path.isfile(path) and os.access(path, os.R_OK):
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            for m in re.finditer(
                r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                text,
                re.S,
            ):
                if cert_sha1_from_pem(m.group(0)) == SELF_SIGNED_G4:
                    return m.group(0) + "\n"
    return ""


class OverwatchNexonFixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.bwrap_log = self.root / "bwrap.log"
        make_stub_bwrap(self.bin_dir, self.bwrap_log)

    def tearDown(self):
        self.tmp.cleanup()

    def base_env(self, home: Path | None = None, xdg_data: Path | None = None):
        env = os.environ.copy()
        env["HOME"] = str(home or (self.root / "home"))
        env["XDG_DATA_HOME"] = str(xdg_data or (self.root / "xdg-data"))
        env["PATH"] = f"{self.bin_dir}:{env.get('PATH', '')}"
        env.pop("OW_PREFIX", None)
        env.pop("WINEPREFIX", None)
        env.pop("STEAM_COMPAT_DATA_PATH", None)
        return env

    def run_sourced(self, bash_snippet: str, env=None):
        full = f'source "{SCRIPT}"\n{bash_snippet}\n'
        return run_cmd(["bash", "-euo", "pipefail", "-c", full], env=env or self.base_env())

    def test_bash_syntax(self):
        res = run_cmd(["bash", "-n", str(SCRIPT)])
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_registry_install_idempotent_and_repairs_corrupted_blob(self):
        pfx = self.root / "prefix with spaces"
        pfx.mkdir()
        reg = pfx / "system.reg"
        reg.write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        reg.chmod(0o640)

        env = self.base_env()
        # First install
        res = self.run_sourced(f'prepare_prefix "{pfx}"', env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(stat.S_IMODE(reg.stat().st_mode), 0o640)

        res = self.run_sourced(f'reg_cert_sha1 "{pfx}" CA "$CROSS_G4"', env=env)
        self.assertEqual(res.stdout.strip(), CROSS_G4)

        res = self.run_sourced(f'reg_cert_pem "{pfx}" CA "$CROSS_G4"', env=env)
        self.assertIn("-----BEGIN CERTIFICATE-----", res.stdout)
        self.assertEqual(cert_sha1_from_pem(res.stdout), CROSS_G4)

        # Second call is a clean no-op
        res = self.run_sourced(f'prepare_prefix "{pfx}"', env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("already prepared", res.stdout)

        # Corrupt existing CA section blob with bogus cert bytes; install_cert must replace, not duplicate
        bogus_section = format_wine_reg_cert_section("CA", CROSS_G4, b"not-the-cross-cert")
        reg.write_text("WINE REGISTRY Version 2\n\n" + bogus_section, encoding="utf-8")

        res = self.run_sourced(f'cert_installed "{pfx}"', env=env)
        self.assertNotEqual(res.returncode, 0)

        res = self.run_sourced(f'prepare_prefix "{pfx}"', env=env)
        self.assertEqual(res.returncode, 0, res.stderr)

        res = self.run_sourced(f'cert_installed "{pfx}"', env=env)
        self.assertEqual(res.returncode, 0, res.stderr)

        text = reg.read_text(encoding="utf-8")
        headers = re.findall(
            rf"^\[Software\\\\Microsoft\\\\SystemCertificates\\\\CA\\\\Certificates\\\\{CROSS_G4}\]",
            text,
            re.M | re.I,
        )
        self.assertEqual(len(headers), 1, f"expected 1 CA section, got {len(headers)}")

    def test_registry_crlf_and_case_insensitive_purge(self):
        pfx = self.root / "crlf-prefix"
        pfx.mkdir()
        # Generate a throwaway cert and override SELF_SIGNED_G4 in the sourced test
        run_cmd(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(self.root / "k.key"),
                "-out", str(self.root / "g4.pem"),
                "-days", "1", "-subj", "/CN=Fake Self-Signed G4",
            ],
            check=True,
        )
        der = pem_to_der((self.root / "g4.pem").read_text(encoding="utf-8"))
        thumb = hashlib.sha1(der).hexdigest().upper()

        section = format_wine_reg_cert_section("ROOT", thumb, der, lower_header=True, crlf=True)
        bookkeeping = (
            "[Software\\\\Wine\\\\HostImportedCertificates] 1700000000\r\n"
            f'"{thumb}"=dword:00000001\r\n'
        )
        reg = pfx / "system.reg"
        reg.write_bytes(("WINE REGISTRY Version 2\r\n\r\n" + section + "\r\n" + bookkeeping).encode())

        env = self.base_env()
        res = self.run_sourced(
            f'SELF_SIGNED_G4="{thumb}"\n'
            f'self_signed_root_present "{pfx}"\n'
            f'purge_self_signed_root "{pfx}"\n'
            f'if self_signed_root_present "{pfx}"; then exit 99; fi\n',
            env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        remaining = reg.read_text(encoding="utf-8")
        self.assertIn("HostImportedCertificates", remaining)
        self.assertNotIn(f"root\\\\certificates\\\\{thumb.lower()}", remaining.lower())

    def test_build_certdir_atomic_and_cache_validation(self):
        g4_pem = extract_host_self_signed_g4()
        if not g4_pem:
            self.skipTest("host CA bundle does not contain self-signed G4")

        good_bundle = self.root / "good-bundle.pem"
        good_bundle.write_text(g4_pem, encoding="utf-8")

        bad_bundle = self.root / "bad-bundle.pem"
        run_cmd(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(self.root / "other.key"),
                "-out", str(bad_bundle),
                "-days", "1", "-subj", "/CN=Unrelated Root",
            ],
            check=True,
        )

        env = self.base_env()
        state_dir = Path(env["XDG_DATA_HOME"]) / "overwatch-nexon-fix"
        certdir = state_dir / "certs"

        # 1. Build from minimal bundle containing only SELF_SIGNED_G4 -> fallbacks added
        res = self.run_sourced(
            f'host_bundle() {{ echo "{good_bundle}"; }}\nbuild_certdir',
            env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((certdir / "ca-certificates.crt").is_file())
        self.assertTrue((certdir / "ca-bundle.crt").is_file())
        self.assertTrue((certdir / "244b5494.0").exists())
        self.assertTrue((certdir / ".built-from").is_file())

        # Verify SELF_SIGNED_G4 dropped and PINNED_ROOT present
        res = self.run_sourced(
            f'if bundle_has "{certdir}/ca-certificates.crt" "$SELF_SIGNED_G4"; then exit 10; fi\n'
            f'bundle_has "{certdir}/ca-certificates.crt" "$PINNED_ROOT"\n',
            env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        # 2. Removing sentinel symlink 244b5494.0 must trigger rebuild even if .built-from matches
        (certdir / "244b5494.0").unlink()
        res = self.run_sourced(
            f'host_bundle() {{ echo "{good_bundle}"; }}\nbuild_certdir',
            env=env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((certdir / "244b5494.0").exists())

        # 3. Failed rebuild must preserve existing working CERTDIR and leave no temp dirs
        marker = certdir / ".marker"
        marker.write_text("intact", encoding="utf-8")
        res = self.run_sourced(
            f'host_bundle() {{ echo "{bad_bundle}"; }}\nbuild_certdir',
            env=env,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue(marker.is_file(), "existing certdir was destroyed on failed rebuild")
        self.assertTrue((certdir / "ca-certificates.crt").is_file())
        leftover = [p.name for p in state_dir.iterdir() if p.name.startswith("certs.tmp.")]
        self.assertEqual(leftover, [], f"leftover staging dirs: {leftover}")

    def test_find_steam_runtime_spaces_and_version_ordering(self):
        home = self.root / "home with spaces"
        xdg = self.root / "My Data [umu]"
        (xdg / "umu" / "steamrt3").mkdir(parents=True)
        (xdg / "umu" / "steamrt4").mkdir(parents=True)
        for ver in ("steamrt3", "steamrt4"):
            runner = xdg / "umu" / ver / "run"
            runner.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            runner.chmod(0o755)

        env = self.base_env(home=home, xdg_data=xdg)
        res = self.run_sourced("find_steam_runtime", env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), str(xdg / "umu" / "steamrt4" / "run"))

    def test_check_dll_chain_cross_signed_topology_and_edge_cases(self):
        pki = self.root / "pki"
        pki.mkdir()

        def ossl(*args):
            run_cmd(["openssl", *args], cwd=pki, check=True)

        ca_ext = pki / "ca.ext"
        ca_ext.write_text(
            "basicConstraints=critical,CA:TRUE\n"
            "keyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid:always\n",
            encoding="utf-8",
        )
        cs_ext = pki / "cs.ext"
        cs_ext.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=codeSigning\n",
            encoding="utf-8",
        )
        ts_ext = pki / "ts.ext"
        ts_ext.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=timeStamping\n",
            encoding="utf-8",
        )

        # 1. Pinned Root CA (analog of DigiCert Assured ID Root CA)
        ossl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "pinned.key", "-out", "pinned.pem",
            "-days", "365", "-subj", "/CN=Test Assured ID Root CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        # 2. G4 keypair shared by BOTH self-signed G4 and cross-signed G4 (exact real topology!)
        ossl("genrsa", "-out", "g4.key", "2048")
        ossl(
            "req", "-x509", "-key", "g4.key", "-out", "self_g4.pem",
            "-days", "365", "-subj", "/CN=Test Trusted Root G4",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        ossl("req", "-new", "-key", "g4.key", "-out", "g4.csr", "-subj", "/CN=Test Trusted Root G4")
        ossl(
            "x509", "-req", "-in", "g4.csr", "-CA", "pinned.pem", "-CAkey", "pinned.key",
            "-CAcreateserial", "-out", "cross_g4.pem", "-days", "365", "-extfile", "ca.ext",
        )
        # 3. Code Signing Intermediate CA (signed by G4 key)
        ossl(
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "cs_ca.key", "-out", "cs_ca.csr",
            "-subj", "/CN=Test G4 Code Signing CA1",
        )
        ossl(
            "x509", "-req", "-in", "cs_ca.csr", "-CA", "cross_g4.pem", "-CAkey", "g4.key",
            "-CAcreateserial", "-out", "cs_ca.pem", "-days", "365", "-extfile", "ca.ext",
        )
        # 4. Code Signing Leaf (analog of NEXON Korea Corporation)
        ossl(
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "leaf.key", "-out", "leaf.csr",
            "-subj", "/CN=Test NEXON Korea Corporation",
        )
        ossl(
            "x509", "-req", "-in", "leaf.csr", "-CA", "cs_ca.pem", "-CAkey", "cs_ca.key",
            "-CAcreateserial", "-out", "leaf.pem", "-days", "365", "-extfile", "cs.ext",
        )
        # 5. Unrelated Timestamping Responder chain (placed FIRST in PKCS#7!)
        ossl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "ts_root.key", "-out", "ts_root.pem",
            "-days", "365", "-subj", "/CN=Test Timestamp Root",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        ossl(
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "ts_leaf.key", "-out", "ts_leaf.csr",
            "-subj", "/CN=Test Timestamp Responder",
        )
        ossl(
            "x509", "-req", "-in", "ts_leaf.csr", "-CA", "ts_root.pem", "-CAkey", "ts_root.key",
            "-CAcreateserial", "-out", "ts_leaf.pem", "-days", "365", "-extfile", "ts.ext",
        )
        # 6. Completely unrelated Code Signing chain (root is in certdir, NOT pinned root)
        ossl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "other_root.key", "-out", "other_root.pem",
            "-days", "365", "-subj", "/CN=Other Unrelated Root",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        ossl(
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "other_leaf.key", "-out", "other_leaf.csr",
            "-subj", "/CN=Other Code Signer",
        )
        ossl(
            "x509", "-req", "-in", "other_leaf.csr", "-CA", "other_root.pem", "-CAkey", "other_root.key",
            "-CAcreateserial", "-out", "other_leaf.pem", "-days", "365", "-extfile", "cs.ext",
        )

        # Build PKCS#7 with ts_leaf FIRST, then code-signing leaf, then code-signing CA (NO cross_g4!)
        p7_pem = pki / "dll_certs.pem"
        p7_pem.write_text(
            (pki / "ts_leaf.pem").read_text()
            + (pki / "leaf.pem").read_text()
            + (pki / "cs_ca.pem").read_text(),
            encoding="utf-8",
        )
        p7_der = subprocess.run(
            ["openssl", "crl2pkcs7", "-nocrl", "-certfile", str(p7_pem), "-outform", "DER"],
            capture_output=True,
            check=True,
        ).stdout
        dll_path = pki / "gamescale64.dll"
        dll_path.write_bytes(build_minimal_signed_pe(p7_der))

        other_p7_der = subprocess.run(
            ["openssl", "crl2pkcs7", "-nocrl", "-certfile", str(pki / "other_leaf.pem"), "-outform", "DER"],
            capture_output=True,
            check=True,
        ).stdout
        other_dll = pki / "other.dll"
        other_dll.write_bytes(build_minimal_signed_pe(other_p7_der))

        unsigned_dll = pki / "unsigned.dll"
        unsigned_dll.write_bytes(build_minimal_signed_pe(None))

        truncated_dll = pki / "truncated.dll"
        truncated_dll.write_bytes(b"MZ\x00\x00")

        pinned_fp = cert_sha1_from_pem((pki / "pinned.pem").read_text())
        self_g4_fp = cert_sha1_from_pem((pki / "self_g4.pem").read_text())
        cross_g4_der = pem_to_der((pki / "cross_g4.pem").read_text())
        cross_g4_fp = hashlib.sha1(cross_g4_der).hexdigest().upper()

        # Prefix WITH CrossG4 in CA store
        pfx_with = pki / "pfx_with"
        pfx_with.mkdir()
        (pfx_with / "system.reg").write_text(
            "WINE REGISTRY Version 2\n\n"
            + format_wine_reg_cert_section("CA", cross_g4_fp, cross_g4_der),
            encoding="utf-8",
        )
        # Prefix WITHOUT CrossG4
        pfx_without = pki / "pfx_without"
        pfx_without.mkdir()
        (pfx_without / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")

        # Healthy certdir: pinned + ts_root + other_root (NO self_g4)
        certdir_ok = pki / "certdir_ok"
        certdir_ok.mkdir()
        (certdir_ok / "ca-certificates.crt").write_text(
            (pki / "pinned.pem").read_text()
            + (pki / "ts_root.pem").read_text()
            + (pki / "other_root.pem").read_text(),
            encoding="utf-8",
        )
        # Broken certdir: STILL includes self_g4
        certdir_bad = pki / "certdir_bad"
        certdir_bad.mkdir()
        (certdir_bad / "ca-certificates.crt").write_text(
            (pki / "self_g4.pem").read_text()
            + (pki / "pinned.pem").read_text()
            + (pki / "ts_root.pem").read_text(),
            encoding="utf-8",
        )

        def run_check(certdir: Path, dll: Path, pfx: Path):
            return self.run_sourced(
                f'SELF_SIGNED_G4="{self_g4_fp}"\n'
                f'CROSS_G4="{cross_g4_fp}"\n'
                f'PINNED_ROOT="{pinned_fp}"\n'
                f'CERTDIR="{certdir}"\n'
                f'DOCTOR_FAIL=0\n'
                f'check_dll_chain "{dll}" "{pfx}"\n'
                f'echo "DOCTOR_FAIL=$DOCTOR_FAIL"\n'
            )

        # (a) Healthy setup: must PASS and reach Test Assured ID Root CA (picking Code Signing leaf over TS leaf)
        res = run_check(certdir_ok, dll_path, pfx_with)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DOCTOR_FAIL=0", res.stdout, res.stdout)
        self.assertIn("Test NEXON Korea Corporation", res.stdout)
        self.assertIn("Test Assured ID Root CA", res.stdout)

        # (b) Missing CrossG4 in prefix CA store: must FAIL
        res = run_check(certdir_ok, dll_path, pfx_without)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DOCTOR_FAIL=1", res.stdout, res.stdout)
        self.assertIn("real signature does NOT verify", res.stdout)

        # (c) Broken certdir still containing SelfSignedG4: must FAIL (must not claim pinned root reached!)
        res = run_check(certdir_bad, dll_path, pfx_with)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DOCTOR_FAIL=1", res.stdout, res.stdout)
        self.assertIn("does NOT reach the pinned root", res.stdout)

        # (d) Unrelated CA root (also exercises empty mid.pem without CrossG4): must FAIL
        res = run_check(certdir_ok, other_dll, pfx_without)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DOCTOR_FAIL=1", res.stdout, res.stdout)
        self.assertIn("does NOT reach the pinned root", res.stdout)

        # (e) Unsigned PE: clean failure, no Python traceback
        res = run_check(certdir_ok, unsigned_dll, pfx_with)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DOCTOR_FAIL=1", res.stdout, res.stdout)
        self.assertNotIn("Traceback", res.stdout + res.stderr)

        # (f) Truncated PE: clean failure, no Python traceback
        res = run_check(certdir_ok, truncated_dll, pfx_with)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DOCTOR_FAIL=1", res.stdout, res.stdout)
        self.assertNotIn("Traceback", res.stdout + res.stderr)

    def test_ow_prefix_override_and_cli_lifecycle(self):
        g4_pem = extract_host_self_signed_g4()
        if not g4_pem:
            self.skipTest("host CA bundle does not contain self-signed G4")
        g4_der = pem_to_der(g4_pem)

        pfx1 = self.root / "Prefix One"
        pfx2 = self.root / "Prefix Two"
        for p in (pfx1, pfx2):
            p.mkdir()
            (p / "system.reg").write_text(
                "WINE REGISTRY Version 2\n\n"
                + format_wine_reg_cert_section("Root", SELF_SIGNED_G4, g4_der),
                encoding="utf-8",
            )

        env = self.base_env()
        # Install Prefix One
        env1 = dict(env, OW_PREFIX=str(pfx1))
        res = run_cmd([str(SCRIPT), "install"], env=env1)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue((pfx1 / "system.reg.bak-overwatch-nexon-fix").is_file())

        # status with OW_PREFIX=Prefix Two must inspect Prefix Two, not saved Prefix One
        env2 = dict(env, OW_PREFIX=str(pfx2))
        res = run_cmd([str(SCRIPT), "status"], env=env2)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(str(pfx2.resolve()), res.stdout)
        self.assertIn("missing", res.stdout)

        # run with OW_PREFIX=Prefix Two must purge SELF_SIGNED_G4 from Prefix Two and pass env/args
        # (설치한 뒤 게임이 자체서명 G4 를 다시 넣은 상태)
        res = run_cmd([str(SCRIPT), "install"], env=env2)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        with (pfx2 / "system.reg").open("a", encoding="utf-8") as f:
            f.write("\n" + format_wine_reg_cert_section("Root", SELF_SIGNED_G4, g4_der))
        res = run_cmd(
            [str(SCRIPT), "run", "bash", "-c", 'echo "ENV=$PRESSURE_VESSEL_IMPORT_CA_CERTS ARG=$1"', "_", "ok"],
            env=env2,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("ENV=1 ARG=ok", res.stdout)
        bwrap_calls = self.bwrap_log.read_text(encoding="utf-8")
        self.assertIn("/etc/ssl/certs", bwrap_calls)
        res = self.run_sourced(f'self_signed_root_present "{pfx2}"', env=env)
        self.assertNotEqual(res.returncode, 0, "cmd_run did not purge self-signed G4 from OW_PREFIX")

        # uninstall restores original system.reg; reverting the last one removes STATE_DIR
        res = run_cmd([str(SCRIPT), "uninstall"], env=env2)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res = run_cmd([str(SCRIPT), "uninstall"], env=env1)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res = self.run_sourced(f'self_signed_root_present "{pfx1}"', env=env)
        self.assertEqual(res.returncode, 0, "uninstall did not restore original system.reg")
        self.assertFalse((Path(env["XDG_DATA_HOME"]) / "overwatch-nexon-fix").exists())

    def test_doctor_multiple_dlls_and_unreadable_dir(self):
        g4_pem = extract_host_self_signed_g4()
        if not g4_pem:
            self.skipTest("host CA bundle does not contain self-signed G4")

        pfx = self.root / "doctor-pfx"
        (pfx / "drive_c" / "Overwatch" / "_retail_").mkdir(parents=True)
        (pfx / "drive_c" / "Overwatch" / "_ptr_").mkdir(parents=True)
        locked = pfx / "drive_c" / "aaa_unreadable"
        locked.mkdir(parents=True)
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        (pfx / "drive_c" / "Overwatch" / "_retail_" / "gamescale64.dll").write_bytes(
            build_minimal_signed_pe(None)
        )
        (pfx / "drive_c" / "Overwatch" / "_ptr_" / "gamescale64.dll").write_bytes(
            build_minimal_signed_pe(None)
        )

        env = dict(self.base_env(), OW_PREFIX=str(pfx))
        res = run_cmd([str(SCRIPT), "install"], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        locked.chmod(0o000)
        try:
            res = run_cmd([str(SCRIPT), "doctor"], env=env)
            # 서명 없는 DLL 이라 실패 항목이 있다. 끝까지 진단한 뒤 1 로 끝나야 한다.
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("5. 환경 / environment", res.stdout)
            self.assertIn("pressure-vessel sentinel present", res.stdout)
        finally:
            locked.chmod(0o755)

    def test_export_root_without_bwrap(self):
        g4_pem = extract_host_self_signed_g4()
        if not g4_pem:
            self.skipTest("host CA bundle does not contain self-signed G4")

        # Build a restricted bin dir with needed tools but explicitly NO bwrap
        no_bwrap_bin = self.root / "no-bwrap-bin"
        no_bwrap_bin.mkdir()
        for tool in ("bash", "openssl", "python3", "readlink", "basename", "dirname"):
            found = shutil.which(tool)
            if found:
                (no_bwrap_bin / tool).symlink_to(found)

        out_pem = self.root / "exported-g4.pem"
        env = self.base_env()
        env["PATH"] = str(no_bwrap_bin)
        res = run_cmd([str(SCRIPT), "export-root", str(out_pem)], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(out_pem.is_file())
        self.assertEqual(cert_sha1_from_pem(out_pem.read_text(encoding="utf-8")), SELF_SIGNED_G4)

    def test_uninstall_keeps_registry_changes_made_after_install(self):
        pfx = self.root / "uninstall-pfx"
        pfx.mkdir()
        reg = pfx / "system.reg"
        backup = pfx / "system.reg.bak-overwatch-nexon-fix"
        header = "WINE REGISTRY Version 2\n"
        original = '\n[Software\\\\Original] 1\n"a"="1"\n'
        later = '\n[Software\\\\AfterInstall] 2\n"b"="2"\n'
        # 지문이 맞지 않는 G4 항목은 손상된 백업으로 보므로 진짜 인증서를 쓴다.
        g4 = extract_host_self_signed_g4()
        if not g4:
            self.skipTest("host CA bundle does not contain self-signed G4")
        root = "\n" + format_wine_reg_cert_section("Root", SELF_SIGNED_G4, pem_to_der(g4))
        env = dict(self.base_env(), OW_PREFIX=str(pfx))
        # 호스트에 떠 있는 wineserver 와 무관하게
        (self.bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (self.bin_dir / "pgrep").chmod(0o755)

        reg.write_text(header + original, encoding="utf-8")
        res = self.run_sourced(f'prepare_prefix "{pfx}"', env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        # 백업에는 Root 항목이 있었고 설치 때 지워진 상태를 만든다.
        backup.write_text(header + root + original, encoding="utf-8")
        reg.write_text(reg.read_text(encoding="utf-8") + later, encoding="utf-8")
        reg.chmod(0o640)

        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        text = reg.read_text(encoding="utf-8")
        self.assertIn(original.strip(), text)
        self.assertIn(later.strip(), text)
        self.assertNotIn(CROSS_G4, text)
        self.assertEqual(text.count(root.strip()), 1)
        self.assertEqual(stat.S_IMODE(reg.stat().st_mode), 0o640)

    def test_uninstall_keeps_cross_cert_that_predates_install(self):
        pfx = self.root / "preinstalled-pfx"
        pfx.mkdir()
        cross = "\n" + format_wine_reg_cert_section("CA", CROSS_G4, b"pre-existing")
        for name in ("system.reg", "system.reg.bak-overwatch-nexon-fix"):
            (pfx / name).write_text("WINE REGISTRY Version 2\n" + cross, encoding="utf-8")
        env = dict(self.base_env(), OW_PREFIX=str(pfx))
        (self.bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (self.bin_dir / "pgrep").chmod(0o755)

        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual((pfx / "system.reg").read_text(encoding="utf-8").count(cross.strip()), 1)

    def stub_pgrep(self):
        # 호스트에 떠 있는 wineserver 와 무관하게
        (self.bin_dir / "pgrep").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (self.bin_dir / "pgrep").chmod(0o755)

    def make_installed_prefix(self, pfx: Path):
        """교차서명 인증서를 넣고 백업이 남은, install 직후와 같은 프리픽스."""
        pfx.mkdir(parents=True)
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        res = self.run_sourced(f'prepare_prefix "{pfx.resolve()}"')
        self.assertEqual(res.returncode, 0, res.stderr)

    def has_cross_cert(self, pfx: Path):
        return CROSS_G4 in (pfx / "system.reg").read_text(encoding="utf-8")

    def test_uninstall_reverts_every_installed_prefix(self):
        if not extract_host_self_signed_g4():
            self.skipTest("host CA bundle does not contain self-signed G4")
        self.stub_pgrep()
        env = self.base_env()
        prefixes = [self.root / "Prefix One", self.root / "Prefix Two"]
        for pfx in prefixes:
            pfx.mkdir()
            (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            res = run_cmd([str(SCRIPT), "install"], env=dict(env, OW_PREFIX=str(pfx)))
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        for pfx in prefixes:
            self.assertFalse(self.has_cross_cert(pfx), f"not reverted: {pfx}")
        self.assertFalse((Path(env["XDG_DATA_HOME"]) / "overwatch-nexon-fix").exists())

    def test_uninstall_reports_missing_and_keeps_it_for_retry(self):
        self.stub_pgrep()
        env = self.base_env()
        state = Path(env["XDG_DATA_HOME"]) / "overwatch-nexon-fix"
        gone, ok, locked = (self.root / n for n in ("gone", "ok", "locked"))
        self.make_installed_prefix(ok)
        self.make_installed_prefix(locked)
        state.mkdir(parents=True)
        (state / "prefixes").write_text(
            "".join(f"{p.resolve()}\0" for p in (gone, locked, ok)), encoding="utf-8"
        )
        (locked / "system.reg").chmod(0o000)
        try:
            res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        finally:
            (locked / "system.reg").chmod(0o644)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertFalse(self.has_cross_cert(ok))
        self.assertIn("partially removed", res.stderr)
        self.assertNotIn("제거 완료", res.stdout)
        kept = (state / "prefixes").read_text(encoding="utf-8").split("\0")[:-1]
        if os.geteuid() != 0:
            self.assertEqual(kept, [str(gone.resolve()), str(locked.resolve())])
            self.assertTrue(self.has_cross_cert(locked))

    def test_uninstall_with_ow_prefix_keeps_the_other_record(self):
        self.stub_pgrep()
        env = self.base_env()
        state = Path(env["XDG_DATA_HOME"]) / "overwatch-nexon-fix"
        one, two = self.root / "one", self.root / "two"
        self.make_installed_prefix(one)
        self.make_installed_prefix(two)
        state.mkdir(parents=True)
        (state / "prefixes").write_text(f"{one.resolve()}\0{two.resolve()}\0", encoding="utf-8")

        res = run_cmd([str(SCRIPT), "uninstall"], env=dict(env, OW_PREFIX=str(two)))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(self.has_cross_cert(two))
        self.assertTrue(self.has_cross_cert(one))
        self.assertIn(f"OW_PREFIX={one.resolve()} ", res.stderr)

        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(self.has_cross_cert(one))
        self.assertFalse(state.exists())

    def test_uninstall_old_state_reports_unrecorded_prefix(self):
        self.stub_pgrep()
        env = self.base_env()
        state = Path(env["XDG_DATA_HOME"]) / "overwatch-nexon-fix"
        compat = Path(env["HOME"]) / ".local/share/Steam/steamapps/compatdata"
        first, last = compat / "1" / "pfx", compat / "2" / "pfx"
        for pfx in (first, last):
            self.make_installed_prefix(pfx)
            (pfx / "drive_c").mkdir()
            (pfx / "drive_c" / "gamescale64.dll").write_bytes(b"MZ")
        # 이전 버전의 상태: 마지막 프리픽스 하나만 저장돼 있다.
        state.mkdir(parents=True)
        (state / "prefix").write_text(f"{last.resolve()}\n", encoding="utf-8")

        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(self.has_cross_cert(last))
        self.assertTrue(self.has_cross_cert(first))
        self.assertIn(f"OW_PREFIX={first.resolve()} ", res.stderr)

    def test_install_over_old_state_keeps_previous_prefix(self):
        if not extract_host_self_signed_g4():
            self.skipTest("host CA bundle does not contain self-signed G4")
        self.stub_pgrep()
        env = self.base_env()
        state = Path(env["XDG_DATA_HOME"]) / "overwatch-nexon-fix"
        old, new = self.root / "old pfx", self.root / "new pfx"
        self.make_installed_prefix(old)
        state.mkdir(parents=True)
        (state / "prefix").write_text(f"{old.resolve()}\n", encoding="utf-8")
        new.mkdir()
        (new / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")

        res = run_cmd([str(SCRIPT), "install"], env=dict(env, OW_PREFIX=str(new)))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(self.has_cross_cert(new))
        self.assertFalse(self.has_cross_cert(old), "prefix saved by the old version was forgotten")

    def install(self, env, pfx):
        """CLI 로 설치한다. 기록 형식에 기대지 않도록 상태 파일을 직접 쓰지 않는다."""
        os.makedirs(pfx, exist_ok=True)
        with open(os.path.join(pfx, "system.reg"), "w", encoding="utf-8") as f:
            f.write("WINE REGISTRY Version 2\n")
        res = self.run_bytes(dict(env, OW_PREFIX=str(pfx)), "install")
        self.assertEqual(res.returncode, 0, res.stderr)

    def cli_env(self):
        if not extract_host_self_signed_g4():
            self.skipTest("host CA bundle does not contain self-signed G4")
        self.stub_pgrep()
        env = dict(self.base_env(), LC_ALL="C.UTF-8")
        return env, Path(env["XDG_DATA_HOME"]) / "overwatch-nexon-fix"

    def run_bytes(self, env, *args):
        # 출력에 UTF-8 이 아닌 경로가 섞일 수 있어 bytes 로 받는다.
        return subprocess.run([str(SCRIPT), *args], env=env, capture_output=True)

    def test_partial_uninstall_keeps_last_installed_record(self):
        env, state = self.cli_env()
        a, b, c = (self.root.resolve() / n for n in "ABC")
        for pfx in (a, b, c):
            self.install(env, pfx)
        res = run_cmd([str(SCRIPT), "uninstall"], env=dict(env, OW_PREFIX=str(a)))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual((state / "prefix").read_text(), f"{c}\n")

        # 마지막 설치한 곳을 되돌리면 남은 곳 중 가장 나중 것. 다시 설치한 곳이 최신이다.
        self.install(env, a)
        self.install(env, b)
        res = run_cmd([str(SCRIPT), "uninstall"], env=dict(env, OW_PREFIX=str(b)))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual((state / "prefix").read_text(), f"{a}\n")

    def test_uninstall_handles_non_utf8_and_newline_paths(self):
        env, state = self.cli_env()
        base = os.fsencode(self.root.resolve())
        euckr = os.fsdecode(base + b"/\xb0\xd4\xc0\xd3")
        newline = os.fsdecode(base + b"/new\nline")
        plain = os.fsdecode(base + b"/plain")

        def reverted(pfx):
            with open(os.path.join(pfx, "system.reg"), "rb") as f:
                return CROSS_G4.encode() not in f.read()

        for bad in (euckr, newline):
            with self.subTest(path=bad, mode="single"):
                self.install(env, bad)
                res = self.run_bytes(env, "uninstall")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertTrue(reverted(bad))
                self.assertFalse(state.exists())
            with self.subTest(path=bad, mode="mixed"):
                self.install(env, bad)
                self.install(env, plain)
                res = self.run_bytes(env, "uninstall")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertTrue(reverted(bad) and reverted(plain))
                self.assertFalse(state.exists())
            with self.subTest(path=bad, mode="OW_PREFIX partial"):
                self.install(env, bad)
                self.install(env, plain)
                res = self.run_bytes(dict(env, OW_PREFIX=plain), "uninstall")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertTrue(reverted(plain))
                self.assertFalse(reverted(bad))
                self.assertTrue(state.exists(), "record of the other prefix was dropped")
                res = self.run_bytes(env, "uninstall")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertTrue(reverted(bad))
                self.assertFalse(state.exists())

    def test_old_line_based_record_with_newline_path(self):
        env, state = self.cli_env()
        pfx = self.root.resolve() / "old\nstate"
        self.make_installed_prefix(pfx)
        state.mkdir(parents=True)
        (state / "prefix").write_text(f"{pfx}\n", encoding="utf-8")
        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.has_cross_cert(pfx))

    def test_forget_drops_only_one_record(self):
        env, state = self.cli_env()
        old, new, locked = (self.root.resolve() / n for n in ("old pfx", "new pfx", "locked"))
        self.install(env, locked)
        self.install(env, old)
        old.rename(new)
        (locked / "system.reg").chmod(0o000)
        try:
            res = run_cmd([str(SCRIPT), "uninstall"], env=env)
            self.assertEqual(res.returncode, 1, res.stderr)
            hint = next(l for l in res.stderr.splitlines() if " forget " in l and "old pfx" in l)
            res = run_cmd(["sh", "-c", hint.strip()], env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("NOT reverted", res.stderr)
            self.assertTrue(state.exists())
        finally:
            (locked / "system.reg").chmod(0o644)
        self.assertTrue(self.has_cross_cert(new))
        res = run_cmd([str(SCRIPT), "forget", str(self.root / "never")], env=env)
        self.assertEqual(res.returncode, 1)
        # 다른 기록은 남아 있어 한 번의 uninstall 로 되돌아간다.
        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.has_cross_cert(locked))
        self.assertFalse(state.exists())

    def test_uninstall_through_symlink_and_preexisting_cert(self):
        env, state = self.cli_env()
        compat = Path(env["HOME"]).resolve() / ".local/share/Steam/steamapps/compatdata"
        pre, moved, link = compat / "1/pfx", self.root.resolve() / "moved", self.root.resolve() / "link"
        self.make_installed_prefix(pre)
        shutil.copy(pre / "system.reg", pre / "system.reg.bak-overwatch-nexon-fix")
        (pre / "drive_c").mkdir()
        (pre / "drive_c" / "gamescale64.dll").write_bytes(b"MZ")
        self.install(env, link)
        link.rename(moved)
        link.symlink_to(moved)
        res = run_cmd([str(SCRIPT), "uninstall"], env=dict(env, OW_PREFIX=str(link)))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(state.exists(), res.stderr)
        # 설치 전부터 인증서가 있던 곳은 설치 흔적으로 알리지 않는다.
        self.assertNotIn("unrecorded prefix", res.stderr)

    def test_hints_in_doctor_and_prefix_errors_are_quoted(self):
        script_dir = self.root / "a b"
        script_dir.mkdir()
        copy = script_dir / SCRIPT.name
        shutil.copy(SCRIPT, copy)
        self.stub_pgrep()
        env = self.base_env()
        quoted = f"'{copy.resolve()}' install"
        res = run_cmd([str(copy), "install"], env=env)
        self.assertIn(quoted, res.stderr)
        res = run_cmd([str(copy), "doctor"], env=env)
        self.assertIn(quoted, res.stdout)

    def test_doctor_exit_status_ignores_warnings(self):
        # 진단 항목 전부를 실제 환경 없이 통과시키기 어려워, 실패 집계만 바꿔 확인한다.
        stubs = (
            'check_deps() { :; }\n'
            'host_bundle() { echo /dev/null; }\n'
            'target_prefix() { :; }\n'
            'live_sessions() { :; }\n'
        )
        res = self.run_sourced(stubs + 'd_bad() { d_warn "$@"; }\ncmd_doctor')
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res = self.run_sourced(stubs + 'cmd_doctor')
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)

    def test_printed_launch_command_survives_spaces_and_quotes(self):
        script_dir = self.root / "새 폴더 it's $HOME"
        script_dir.mkdir()
        copy = script_dir / SCRIPT.name
        shutil.copy(SCRIPT, copy)
        pfx = self.root / "status-pfx"
        pfx.mkdir()
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        env = dict(self.base_env(), OW_PREFIX=str(pfx))

        res = run_cmd([str(copy), "status"], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res_status = res.stdout
        printed = next(l for l in res.stdout.splitlines() if l.endswith(" run <command>"))
        command = printed.strip()[: -len(" run <command>")]
        res = run_cmd(["sh", "-c", f"printf '%s' {command}"], env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, str(copy.resolve()))

        # install·doctor 안내도 같은 방식으로 따옴표 처리한다.
        hints = [l for l in res_status.splitlines() if l.endswith((" install", " doctor"))]
        self.assertEqual(len(hints), 3, res_status)
        for line in hints:
            command, sub = line.split("→")[-1].strip().rsplit(" ", 1)
            res = run_cmd(["sh", "-c", f"printf '%s' {command}"], env=env)
            self.assertEqual(res.stdout, str(copy.resolve()), line)

    def add_self_signed_root(self, pfx: Path):
        der = pem_to_der(extract_host_self_signed_g4())
        with (pfx / "system.reg").open("a", encoding="utf-8") as f:
            f.write("\n" + format_wine_reg_cert_section("Root", SELF_SIGNED_G4, der))

    def has_self_signed_root(self, pfx: Path):
        return f"Root\\\\Certificates\\\\{SELF_SIGNED_G4}" in (pfx / "system.reg").read_text(encoding="utf-8")

    def run_game(self, env, pfx=None):
        """run 으로 감싼 명령이 실제로 실행됐는지까지 확인하고 결과를 돌려준다."""
        if pfx is not None:
            env = dict(env, OW_PREFIX=str(pfx))
        res = run_cmd([str(SCRIPT), "run", "echo", "GAME STARTED"], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("GAME STARTED", res.stdout)
        return res

    def test_run_leaves_never_installed_prefix_alone(self):
        env, _ = self.cli_env()
        other, never = self.root.resolve() / "other", self.root.resolve() / "never pfx"
        self.install(env, other)
        never.mkdir()
        (never / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        self.add_self_signed_root(never)
        before = (never / "system.reg").read_bytes()
        res = self.run_game(env, never)
        self.assertEqual((never / "system.reg").read_bytes(), before)

        # 안내한 명령으로 설치하면 되돌릴 수 있다.
        hint = next(l for l in res.stderr.splitlines() if l.endswith(" install"))
        res = run_cmd(["sh", "-c", hint.strip()], env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.has_self_signed_root(never))
        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(self.has_self_signed_root(never))

        # 제거한 뒤에는 백업 파일이 남아 있어도 설치한 곳이 아니다.
        before = (never / "system.reg").read_bytes()
        self.run_game(env, never)
        self.assertEqual((never / "system.reg").read_bytes(), before)

    def test_run_still_purges_installed_prefixes(self):
        env, state = self.cli_env()
        base = self.root.resolve()
        pfx, moved, link = base / "pfx", base / "moved", base / "link"

        def check(use):
            self.add_self_signed_root(pfx)
            self.run_game(env, use)
            self.assertFalse(self.has_self_signed_root(pfx))

        self.install(env, pfx)
        link.symlink_to(pfx)
        for use in (None, pfx, link):
            with self.subTest("recorded", use=use):
                check(use)
        with self.subTest("state of an older version"):
            (state / "prefixes").unlink()
            check(None)
        with self.subTest("recorded, certificate lost, path became a symlink"):
            (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            pfx.rename(moved)
            pfx.symlink_to(moved)
            check(pfx)
        with self.subTest("damaged record does not block the game"):
            (state / "prefixes").write_bytes(b"")
            check(None)
            (state / "prefixes").unlink()
        with self.subTest("forgotten"):
            shutil.rmtree(state)
            self.install(env, pfx)
            res = run_cmd([str(SCRIPT), "forget", str(moved)], env=env)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(state.exists())
            check(pfx)

    def test_run_backs_up_installed_prefix_without_backup(self):
        # 이미 준비된 프리픽스에 install 하면 바꿀 것이 없어 백업도 없다.
        env, _ = self.cli_env()
        pfx = self.root.resolve() / "prepared"
        self.make_installed_prefix(pfx)
        backup = pfx / "system.reg.bak-overwatch-nexon-fix"
        backup.unlink()
        res = run_cmd([str(SCRIPT), "install"], env=dict(env, OW_PREFIX=str(pfx)))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(backup.exists())
        self.add_self_signed_root(pfx)
        self.run_game(env)
        self.assertFalse(self.has_self_signed_root(pfx))
        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(self.has_self_signed_root(pfx), "run removed it without a backup")
        # 새 백업에는 교차서명 인증서도 들어 있어 남는다. 그 사실을 알려야 한다.
        self.assertTrue(self.has_cross_cert(pfx))
        self.assertIn("cross-certificate is also in the backup", res.stderr)

        # 설치 전 백업이 있으면 인증서까지 되돌리고, 남았다고 알리지 않는다.
        clean = self.root.resolve() / "clean"
        self.install(env, clean)
        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.has_cross_cert(clean))
        self.assertNotIn("also in the backup", res.stderr)

    def test_run_starts_game_when_prefix_is_unknown(self):
        env, state = self.cli_env()
        pfx = self.root.resolve() / "outside"
        for damaged in (["prefix"], ["prefix", "prefixes"]):
            with self.subTest(damaged=damaged):
                shutil.rmtree(state, ignore_errors=True)
                self.install(env, pfx)
                self.add_self_signed_root(pfx)
                before = (pfx / "system.reg").read_bytes()
                for name in damaged:
                    (state / name).write_bytes(b"")
                res = self.run_game(env)
                if damaged == ["prefix"]:
                    # 전체 목록은 남아 있으므로 그곳은 계속 정리한다.
                    self.assertFalse(self.has_self_signed_root(pfx))
                else:
                    self.assertIn("No prefix selected", res.stderr)
                    self.assertEqual((pfx / "system.reg").read_bytes(), before)
        with self.subTest("wrong OW_PREFIX"):
            res = self.run_game(env, self.root / "nope")
            self.assertIn("no system.reg", res.stderr)
            self.assertIn("No prefix selected", res.stderr)

    def test_run_starts_game_when_purge_cannot_write(self):
        env, _ = self.cli_env()
        pfx = self.root.resolve() / "pfx"
        self.install(env, pfx)
        self.add_self_signed_root(pfx)
        before, names = (pfx / "system.reg").read_bytes(), sorted(os.listdir(pfx))

        def check(res):
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("GAME STARTED", res.stdout)
            self.assertIn("Could not remove the self-signed G4", res.stderr)
            self.assertNotIn("Traceback", res.stderr)
            self.assertEqual((pfx / "system.reg").read_bytes(), before)
            self.assertEqual(sorted(os.listdir(pfx)), names)

        with self.subTest("disk full"):
            # 가짜 bwrap 의 로그도 제한에 걸리지 않게 로그 없는 것으로 바꾼다.
            make_stub_bwrap(self.bin_dir)
            check(run_cmd(
                ["bash", "-c", 'trap "" XFSZ; ulimit -f 0; exec "$0" run echo "GAME STARTED"', str(SCRIPT)],
                env=env,
            ))
        if os.geteuid() != 0:
            with self.subTest("read-only prefix"):
                pfx.chmod(0o555)
                try:
                    check(run_cmd([str(SCRIPT), "run", "echo", "GAME STARTED"], env=env))
                finally:
                    pfx.chmod(0o755)

    def test_run_warns_on_never_installed_prefix_without_g4(self):
        env, _ = self.cli_env()
        pfx = self.root.resolve() / "never"
        pfx.mkdir()
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        self.assertIn("Not installed on this prefix", self.run_game(env, pfx).stderr)
        self.install(env, pfx)
        self.assertNotIn("Not installed on this prefix", self.run_game(env, pfx).stderr)

    def test_install_stops_when_backup_fails(self):
        env, _ = self.cli_env()
        pfx = self.root.resolve() / "pfx"
        pfx.mkdir()
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        self.add_self_signed_root(pfx)
        before = (pfx / "system.reg").read_bytes()
        # 쓰다가 실패해 일부만 남기는 cp
        fake_cp = self.bin_dir / "cp"
        fake_cp.write_text('#!/bin/sh\nfor d; do :; done\necho part > "$d"\nexit 1\n', encoding="utf-8")
        fake_cp.chmod(0o755)
        res = run_cmd([str(SCRIPT), "install"], env=dict(env, OW_PREFIX=str(pfx)))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("Backup failed", res.stderr)
        self.assertNotIn("installed.", res.stdout)
        self.assertEqual((pfx / "system.reg").read_bytes(), before)
        self.assertEqual(os.listdir(pfx), ["system.reg"])
        # 원인을 고치면 그대로 다시 설치하고 되돌릴 수 있다.
        fake_cp.unlink()
        for command in ("install", "uninstall"):
            res = run_cmd([str(SCRIPT), command], env=dict(env, OW_PREFIX=str(pfx)))
            self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(self.has_self_signed_root(pfx))
        self.assertFalse(self.has_cross_cert(pfx))

    def damage(self, state, kind, a, c):
        record = state / "prefixes"
        if kind == "unreadable":
            record.chmod(0o000)
        elif kind == "truncated":
            record.write_text(f"{a}\0{c}", encoding="utf-8")
            (state / "prefix").write_text(f"{a}\n", encoding="utf-8")
        elif kind == "line-based":
            record.write_text(f"{a}\n{c}\n", encoding="utf-8")
        elif kind == "empty":
            record.write_bytes(b"")
        elif kind == "directory":
            record.unlink()
            record.mkdir()
        elif kind == "zero-filled":
            record.write_bytes(b"\0" * 64)

    def test_damaged_record_is_kept_and_printed_recovery_works(self):
        env, state = self.cli_env()
        moved = 0
        for kind in ("unreadable", "truncated", "line-based", "empty", "zero-filled", "directory"):
            if kind == "unreadable" and os.geteuid() == 0:
                continue
            for action in ("uninstall", "install"):
                with self.subTest(kind=kind, action=action):
                    a, c = (self.root.resolve() / f"{kind} {action} {n}" for n in "AC")
                    self.install(env, a)
                    self.install(env, c)
                    self.damage(state, kind, a, c)
                    res = run_cmd([str(SCRIPT), "uninstall"], env=env)
                    self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                    self.assertNotIn("제거 완료", res.stdout)
                    self.assertTrue(self.has_cross_cert(a) and self.has_cross_cert(c))
                    self.assertTrue((state / "prefixes").exists())

                    # 안내한 명령을 그대로 실행한다.
                    lines = [l.strip() for l in res.stderr.splitlines()]
                    move = next(l for l in lines if l.startswith("mv "))
                    step = next(l for l in lines if l.endswith(f" {action}")).split(": ", 1)[1]
                    self.assertEqual(run_cmd(["sh", "-c", move], env=env).returncode, 0)
                    for pfx in (a, c):
                        res = run_cmd(["sh", "-c", step.replace("<prefix>", f"'{pfx}'")], env=env)
                        self.assertEqual(res.returncode, 0, res.stderr)
                    if action == "install":
                        res = run_cmd([str(SCRIPT), "uninstall"], env=env)
                        self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertFalse(self.has_cross_cert(a) or self.has_cross_cert(c))
                    self.assertFalse(state.exists())
                    # 전에 옮겨 둔 기록을 덮어쓰지 않는다.
                    moved += 1
                    self.assertEqual(len(list(state.parent.glob("*.broken*"))), moved)

    def test_unreadable_record_recovers_with_printed_chmod(self):
        if os.geteuid() == 0:
            self.skipTest("root can read everything")
        env, state = self.cli_env()
        a, c = self.root.resolve() / "A", self.root.resolve() / "C"
        for name in ("prefixes", "prefix"):
            with self.subTest(name):
                self.install(env, a)
                self.install(env, c)
                if name == "prefix":  # 이전 버전의 상태. 자동 탐색으로는 다른 곳(A)만 찾는다.
                    (state / "prefixes").unlink()
                    (a / "drive_c").mkdir()
                    (a / "drive_c" / "gamescale64.dll").write_bytes(b"MZ")
                (state / name).chmod(0o000)
                res = run_cmd([str(SCRIPT), "uninstall"], env=dict(env, WINEPREFIX=str(a)))
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertTrue(self.has_cross_cert(a) and self.has_cross_cert(c))
                hint = next(l for l in res.stderr.splitlines() if l.strip().startswith("chmod "))
                self.assertEqual(run_cmd(["sh", "-c", hint.strip()], env=env).returncode, 0)
                res = run_cmd([str(SCRIPT), "uninstall"], env=env)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertFalse(self.has_cross_cert(c))
                self.assertEqual(self.has_cross_cert(a), name == "prefix")

    def test_other_commands_do_not_lose_a_damaged_record(self):
        env, state = self.cli_env()
        a, c, new = (self.root.resolve() / n for n in ("A", "C", "new"))
        self.install(env, a)
        self.install(env, c)
        new.mkdir()
        (new / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        self.damage(state, "line-based", a, c)
        before = {n: (state / n).read_bytes() for n in ("prefixes", "prefix")}
        for args, extra, code in (
            (["install"], {"OW_PREFIX": str(new)}, 1),
            (["forget", str(c)], {}, 1),
            (["uninstall"], {"OW_PREFIX": str(a)}, 1),
            (["status"], {}, 0),
            (["doctor"], {}, 1),
            (["run", "true"], {}, 0),
        ):
            with self.subTest(args[0]):
                res = run_cmd([str(SCRIPT), *args], env=dict(env, **extra))
                self.assertEqual({n: (state / n).read_bytes() for n in before if (state / n).exists()}, before)
                self.assertEqual(res.returncode, code, res.stdout + res.stderr)
        self.assertFalse(self.has_cross_cert(new))
        self.assertTrue(self.has_cross_cert(a) and self.has_cross_cert(c))

    def test_failed_record_write_keeps_the_old_record(self):
        env, state = self.cli_env()
        a, b = self.root.resolve() / "A", self.root.resolve() / "B"
        self.install(env, a)
        before = (state / "prefixes").read_bytes()
        b.mkdir()
        (b / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        # 파일 크기 제한으로 가득 찬 디스크를 흉내 낸다.
        res = run_cmd(
            ["bash", "-c", 'trap "" XFSZ; ulimit -f 0; exec "$0" install', str(SCRIPT)],
            env=dict(env, OW_PREFIX=str(b)),
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual((state / "prefixes").read_bytes(), before)

    def test_doctor_without_prefix_explains_and_finishes(self):
        env, _ = self.cli_env()
        compat = Path(env["HOME"]) / ".local/share/Steam/steamapps/compatdata"
        cases = [({}, "gamescale64.dll 이 있는 Wine 프리픽스를 찾지 못했습니다"),
                 ({"OW_PREFIX": str(self.root / "nope")}, "no system.reg")]
        for extra, reason in cases + [({}, "multiple prefixes found")]:
            if reason.startswith("multiple"):
                for n in "12":
                    (compat / n / "pfx").mkdir(parents=True)
                    (compat / n / "pfx" / "system.reg").write_text("WINE REGISTRY Version 2\n")
                    (compat / n / "pfx" / "gamescale64.dll").write_bytes(b"MZ")
            with self.subTest(reason):
                res = run_cmd([str(SCRIPT), "doctor"], env=dict(env, **extra))
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertIn("prefix not found", res.stdout)
                self.assertIn(reason, res.stdout)
                self.assertIn("4. 실행 중인 세션", res.stdout)
                self.assertIn("5. 환경 / environment", res.stdout)
                # 실패 수는 출력된 ✗ 수와 같다 (신뢰 목록 없음, 프리픽스 없음).
                self.assertEqual(res.stdout.count("✗"), 2, res.stdout)
                self.assertIn("2 check(s) failed", res.stderr)

    def test_doctor_counts_steam_runtime_failure_once(self):
        env, _ = self.cli_env()
        pfx = self.root.resolve() / "pfx"
        self.install(env, pfx)
        runner = Path(env["XDG_DATA_HOME"]) / "umu" / "steamrt4" / "run"
        runner.parent.mkdir(parents=True)
        failed = []
        for code in (0, 1):
            runner.write_text(f"#!/bin/sh\nexit {code}\n", encoding="utf-8")
            runner.chmod(0o755)
            res = run_cmd([str(SCRIPT), "doctor"], env=env)
            self.assertIn("2b. Steam Linux Runtime", res.stdout)
            self.assertEqual("fails inside the container" in res.stdout, code == 1)
            failed.append(int(re.search(r"(\d+) check\(s\) failed", res.stderr).group(1)))
        self.assertEqual(failed[1] - failed[0], 1)

    def test_run_purges_every_installed_prefix(self):
        env, state = self.cli_env()
        base = self.root.resolve()
        compat, other = base / "compat data", base / "other"
        first, link = compat / "pfx", base / "link"
        self.install(env, first)
        self.install(env, other)
        link.symlink_to(compat)

        cases = {
            "no environment": {},
            "STEAM_COMPAT_DATA_PATH": {"STEAM_COMPAT_DATA_PATH": str(compat)},
            "symlinked path": {"STEAM_COMPAT_DATA_PATH": str(link), "WINEPREFIX": str(link / "pfx")},
            "stale WINEPREFIX": {"WINEPREFIX": str(other)},
            "missing folders": {"STEAM_COMPAT_DATA_PATH": str(base / "no"), "WINEPREFIX": str(base / "no")},
        }
        for name, extra in cases.items():
            with self.subTest(name):
                self.add_self_signed_root(first)
                self.add_self_signed_root(other)
                res = self.run_game(dict(env, **extra))
                self.assertFalse(self.has_self_signed_root(first))
                self.assertFalse(self.has_self_signed_root(other))
                self.assertEqual(res.stderr, "")

        with self.subTest("explicit OW_PREFIX wins"):
            self.add_self_signed_root(first)
            self.add_self_signed_root(other)
            self.run_game(dict(env, WINEPREFIX=str(first)), other)
            self.assertTrue(self.has_self_signed_root(first))
            self.assertFalse(self.has_self_signed_root(other))

        with self.subTest("a failed install does not take over"):
            failed = base / "failed"
            failed.mkdir()
            (failed / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            (failed / "system.reg.bak-overwatch-nexon-fix").mkdir()
            res = run_cmd([str(SCRIPT), "install"], env=dict(env, OW_PREFIX=str(failed)))
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.run_game(env)
            self.assertFalse(self.has_self_signed_root(first))

    def test_run_follows_environment_to_unrecorded_prefix(self):
        # 이전 버전은 마지막 프리픽스만 기록했다.
        env, state = self.cli_env()
        base = self.root.resolve()
        old, last, never = base / "old", base / "last", base / "never"
        self.install(env, old)
        self.install(env, last)
        (state / "prefixes").unlink()
        never.mkdir()
        (never / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        self.add_self_signed_root(old)
        self.add_self_signed_root(never)
        before = (never / "system.reg").read_bytes()

        res = self.run_game(dict(env, WINEPREFIX=str(old)))
        self.assertFalse(self.has_self_signed_root(old))
        res = self.run_game(dict(env, WINEPREFIX=str(never)))
        self.assertIn("Not installed on this prefix", res.stderr)
        self.assertEqual((never / "system.reg").read_bytes(), before)

    def test_run_warns_when_recorded_prefix_lost_the_certificate(self):
        env, _ = self.cli_env()
        pfx = self.root.resolve() / "pfx"
        self.install(env, pfx)
        self.assertEqual(self.run_game(env).stderr, "")
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        res = self.run_game(env)
        self.assertIn("cross-certificate is missing", res.stderr)

    def test_concurrent_install_keeps_the_original_backup(self):
        env, _ = self.cli_env()
        pfx = self.root.resolve() / "pfx"
        pfx.mkdir()
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        self.add_self_signed_root(pfx)
        # 첫 cp 가 복사하기 직전에 다른 install 이 처음부터 끝까지 실행된다.
        other_state = self.root / "other-state"
        cp = shutil.which("cp")
        fake_cp = self.bin_dir / "cp"
        fake_cp.write_text(
            "#!/bin/sh\n"
            f'if mkdir "{self.root}/once" 2>/dev/null; then\n'
            f'    XDG_DATA_HOME="{other_state}" "{SCRIPT}" install >/dev/null || exit 1\n'
            "fi\n"
            f'exec "{cp}" "$@"\n',
            encoding="utf-8",
        )
        fake_cp.chmod(0o755)
        env = dict(env, OW_PREFIX=str(pfx))
        for command in ("install", "uninstall"):
            res = run_cmd([str(SCRIPT), command], env=env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(self.has_self_signed_root(pfx), "the original backup was overwritten")
        self.assertFalse(self.has_cross_cert(pfx))
        self.assertEqual(sorted(os.listdir(pfx)), ["system.reg", "system.reg.bak-overwatch-nexon-fix"])

    def test_empty_backup_is_not_trusted(self):
        env, state = self.cli_env()
        pfx = self.root.resolve() / "pfx"
        pfx.mkdir()
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        self.add_self_signed_root(pfx)
        backup = pfx / "system.reg.bak-overwatch-nexon-fix"
        env = dict(env, OW_PREFIX=str(pfx))

        def cli(command):
            return run_cmd([str(SCRIPT), command], env=env)

        with self.subTest("original entry still there: back it up again"):
            backup.write_bytes(b"")
            self.assertEqual(cli("install").returncode, 0)
            self.assertEqual(cli("uninstall").returncode, 0)
            self.assertTrue(self.has_self_signed_root(pfx))
        for name, keep_copy in (("lost: rerun clears the record", False), ("lost: a good copy restores", True)):
            with self.subTest(name):
                self.assertEqual(cli("install").returncode, 0)
                good = backup.read_bytes()
                backup.write_bytes(b"")
                res = cli("install")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("existing backup is empty", res.stderr)
                res = cli("uninstall")
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("could not be restored", res.stderr)
                self.assertFalse(self.has_cross_cert(pfx))
                self.assertTrue(state.exists())
                if keep_copy:
                    backup.write_bytes(good)
                # 안내한 명령을 그대로 실행한다.
                hint = next(l for l in res.stderr.splitlines() if l.endswith(" uninstall"))
                res = run_cmd(["sh", "-c", hint.strip()], env=env)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertFalse(state.exists())
                self.assertEqual(self.has_self_signed_root(pfx), keep_copy)
                if not keep_copy:
                    self.add_self_signed_root(pfx)
                    backup.unlink()

    def test_empty_backup_uninstall_succeeds_when_nothing_is_lost(self):
        env, state = self.cli_env()
        base = self.root.resolve()

        def make(name, g4):
            pfx = base / name
            pfx.mkdir()
            (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            if g4:
                self.add_self_signed_root(pfx)
            (pfx / "system.reg.bak-overwatch-nexon-fix").write_bytes(b"")
            return pfx, dict(env, OW_PREFIX=str(pfx))

        def cli(command, use):
            res = run_cmd([str(SCRIPT), command], env=use)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("existing backup is empty", res.stderr)

        with self.subTest("no self-signed G4 to begin with"):
            pfx, use = make("plain", False)
            cli("install", use)
            cli("uninstall", use)
            self.assertFalse(self.has_cross_cert(pfx))
            self.assertFalse(self.has_self_signed_root(pfx))
        with self.subTest("nothing was changed, state of an older version"):
            pfx, use = make("untouched", True)
            shutil.rmtree(state, ignore_errors=True)
            state.mkdir(parents=True)
            (state / "prefix").write_text(f"{pfx}\n", encoding="utf-8")
            before = (pfx / "system.reg").read_bytes()
            cli("uninstall", env)
            self.assertEqual((pfx / "system.reg").read_bytes(), before)
            self.assertFalse(state.exists())
        with self.subTest("installed by an older version, G4 came back"):
            pfx, use = make("returned", False)
            cli("install", use)
            self.add_self_signed_root(pfx)
            (pfx / "system.reg.bak-overwatch-nexon-fix").write_bytes(b"")
            cli("install", use)
            cli("uninstall", use)
            self.assertFalse(self.has_cross_cert(pfx))
            self.assertTrue(self.has_self_signed_root(pfx))

    def test_missing_certificate_hint_forgets_the_recorded_path(self):
        env, state = self.cli_env()
        base = self.root.resolve()
        pfx, moved = base / "pfx", base / "moved"
        self.install(env, pfx)
        pfx.rename(moved)
        pfx.symlink_to(moved)
        (moved / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        res = self.run_game(env, pfx)
        hint = next(l for l in res.stderr.splitlines() if " forget " in l)
        res = run_cmd(["sh", "-c", hint.strip()], env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(state.exists())

    def make_original(self, name):
        """자체서명 G4 가 있는, 설치 전 프리픽스."""
        pfx = self.root.resolve() / name
        pfx.mkdir()
        (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
        self.add_self_signed_root(pfx)
        return pfx, pfx / "system.reg.bak-overwatch-nexon-fix"

    def wait_for(self, ready):
        deadline = time.monotonic() + 60
        while not ready():
            self.assertLess(time.monotonic(), deadline, "timed out")
            time.sleep(0.02)

    def start_paused(self, env, tool, pattern, *args):
        """인자가 pattern 에 맞는 첫 tool 호출에서 멈춘 채로 명령을 시작한다.
        cat 은 읽은 뒤에, mv 는 옮기기 전에 멈춘다. 돌려준 함수를 부르면 계속한다."""
        hook = Path(tempfile.mkdtemp(dir=self.root))
        real = shutil.which(tool)
        pause = f'touch "{hook}/reached"; while [ ! -e "{hook}/go" ]; do sleep 0.02; done'
        body = f'"{real}" "$@"; rc=$?; {pause}; exit $rc' if tool == "cat" else f'{pause}; exec "{real}" "$@"'
        (hook / tool).write_text(
            f'#!/bin/sh\ncase "$*" in {pattern})\n'
            f'if mkdir "{hook}/once" 2>/dev/null; then {body}; fi;;\nesac\nexec "{real}" "$@"\n',
            encoding="utf-8",
        )
        (hook / tool).chmod(0o755)
        proc = subprocess.Popen(
            [str(SCRIPT), *args], env=dict(env, PATH=f"{hook}:{env['PATH']}"), start_new_session=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        def stop():
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()

        self.addCleanup(stop)
        self.wait_for((hook / "reached").exists)
        return proc, (hook / "go").touch, stop

    def test_concurrent_record_changes_are_not_lost(self):
        # 첫 명령이 기록을 읽은 직후(cat) 또는 쓰는 도중(mv)에 멈춘 사이 다른 곳에 install 한다.
        env, state = self.cli_env()
        read, write = ("cat", "*/prefix"), ("mv", "*prefixes.tmp*")
        cases = {
            "install, another prefix": (read, ["install"], "new", ["A", "C", "new", "late"]),
            "install, while writing": (write, ["install"], "new", ["A", "C", "new", "late"]),
            "install, same prefix": (write, ["install"], "late", ["A", "C", "late"]),
            "uninstall one": (read, ["uninstall"], "C", ["A", "late"]),
            "uninstall all": (read, ["uninstall"], None, ["late"]),
            "forget": (read, ["forget", "C"], None, ["A", "late"]),
        }
        for name, (hook, args, use, expected) in cases.items():
            with self.subTest(name):
                base = Path(tempfile.mkdtemp(dir=self.root)).resolve()
                for n in ("prefixes", "prefix"):
                    (state / n).unlink(missing_ok=True)
                for n in ("A", "C"):
                    self.install(env, base / n)
                for n in ("new", "late"):
                    (base / n).mkdir()
                    (base / n / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
                args = [str(base / a) if a == "C" else a for a in args]
                first_env = dict(env, OW_PREFIX=str(base / use)) if use else env
                first, resume, _ = self.start_paused(first_env, *hook, *args)
                log = base / "late.log"
                with log.open("w") as out:
                    late = subprocess.Popen(
                        [str(SCRIPT), "install"], env=dict(env, OW_PREFIX=str(base / "late")),
                        stdout=out, stderr=out,
                    )
                # 잠금이 없으면 끝까지 실행되고, 있으면 기다린다고 알린다.
                self.wait_for(lambda: late.poll() is not None or "waiting for another" in log.read_text())
                resume()
                self.assertEqual((first.wait(60), late.wait(60)), (0, 0), log.read_text())
                records = (state / "prefixes").read_text().split("\0")[:-1] if state.exists() else []
                self.assertEqual(sorted(records), sorted(str(base / n) for n in expected))
                self.assertTrue(self.has_cross_cert(base / "late"))

    def test_lock_does_not_outlive_a_killed_run_or_delay_the_game(self):
        env, state = self.cli_env()
        pfx, _ = self.make_original("pfx")
        self.install(env, self.root.resolve() / "other")
        use = dict(env, OW_PREFIX=str(pfx))
        first, _, kill = self.start_paused(use, "mv", "*prefixes.tmp*", "install")
        res = self.run_game(env)
        self.assertNotIn("waiting for another", res.stderr)
        self.assertIsNone(first.poll())
        kill()
        res = run_cmd([str(SCRIPT), "install"], env=use)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("waiting for another", res.stderr)
        self.assertEqual(sorted(p.name for p in state.parent.iterdir()), [state.name])

    def test_lock_timeout_and_unlockable_filesystem(self):
        env, state = self.cli_env()
        pfx, _ = self.make_original("pfx")
        env = dict(env, OW_PREFIX=str(pfx))
        before = (pfx / "system.reg").read_bytes()
        state.parent.mkdir(parents=True)
        fd = os.open(state.parent, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            res = self.run_sourced("LOCK_WAIT=0; cmd_install", env=env)
        finally:
            os.close(fd)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("Another run is still going", res.stderr)
        self.assertEqual((pfx / "system.reg").read_bytes(), before)
        self.assertFalse(state.exists())

        # flock 을 지원하지 않는 파일시스템: 알리고 전처럼 동작한다.
        site = self.root / "site"
        site.mkdir()
        (site / "sitecustomize.py").write_text(
            "import errno, fcntl\n"
            "def flock(*a):\n    raise OSError(errno.ENOLCK, 'no locks')\n"
            "fcntl.flock = flock\n",
            encoding="utf-8",
        )
        for command in ("install", "uninstall"):
            res = run_cmd([str(SCRIPT), command], env=dict(env, PYTHONPATH=str(site)))
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Cannot lock the install record", res.stderr)
        self.assertTrue(self.has_self_signed_root(pfx))

    # Wine 이 쓰는 줄 형태 (server/registry.c). 자체서명 G4 보다 앞에서 끊기는 백업을 만든다.
    REG_HEAD = (
        "WINE REGISTRY Version 2\n;; All keys relative to REGISTRY\\\\Machine\n\n#arch=win64\n\n"
        "[Software\\\\A \\[x\\]] 1700000000 123\n#time=1da000000000000\n"
    )

    def test_cut_off_backup_is_not_trusted(self):
        env, _ = self.cli_env()
        self.install(env, self.root.resolve() / "other")  # 매번 신뢰 목록을 새로 만들지 않게
        cuts = {
            "header": "WINE REGISTRY Ver",
            "key": self.REG_HEAD + "\n[Software\\\\Micro",
            "value name": self.REG_HEAD + '"Na',
            "value type": self.REG_HEAD + '"Name"=dwo',
            "string": self.REG_HEAD + '"Name"="C:\\\\win\\"do',
            "expand string": self.REG_HEAD + '@=str(2):"%Sys',
            "hex": self.REG_HEAD + '"Blob"=hex:03,00,\\\n  00,01,',
            "hex, half a byte": self.REG_HEAD + '"Blob"=hex:03,0',
            "hex continued, half a byte": self.REG_HEAD + '"Blob"=hex:03,00,\\\n  00,0',
            "short dword": self.REG_HEAD + '"n"=dword:0000',
            "NUL-filled tail": self.REG_HEAD + '"Name"="C:' + "\0" * 4096,
            "only NUL": "\0" * 4096,
            "hex line break": self.REG_HEAD + '"Blob"=hex(7):03,00,\\\n',
        }
        for name, text in cuts.items():
            with self.subTest(name):
                pfx, backup = self.make_original(f"cut {name}")
                use = dict(env, OW_PREFIX=str(pfx))
                backup.write_text(text, encoding="utf-8")
                for command in ("install", "uninstall"):
                    res = run_cmd([str(SCRIPT), command], env=use)
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertTrue(self.has_self_signed_root(pfx), "the cut-off backup was trusted")
                self.assertFalse(self.has_cross_cert(pfx))
                self.assertEqual((pfx / f"{backup.name}.damaged").read_text(encoding="utf-8"), text)

    def test_backup_with_broken_self_signed_root_is_not_restored(self):
        env, _ = self.cli_env()
        self.install(env, self.root.resolve() / "other")
        # G4 항목 한가운데서 끊긴 백업. 바이트가 완성된 자리라도 지문으로 알 수 있다.
        for name, extra, tail in (
            ("after a comma", 1, ""), ("half a byte", 2, ""), ("whole byte", 3, ""),
            ("complete file, wrong certificate", 3, "\n\n[Software\\\\Z] 1700000000\n"),
        ):
            for again in (False, True):
                with self.subTest(name, install_again=again):
                    pfx, backup = self.make_original(f"{name} {again}")
                    use = dict(env, OW_PREFIX=str(pfx))
                    self.assertEqual(run_cmd([str(SCRIPT), "install"], env=use).returncode, 0)
                    text = backup.read_text(encoding="utf-8")
                    broken = text[: text.index(",", len(text) // 2) + extra] + tail
                    backup.write_text(broken, encoding="utf-8")
                    warned = "" if not again else run_cmd([str(SCRIPT), "install"], env=use).stderr
                    res = run_cmd([str(SCRIPT), "uninstall"], env=use)
                    self.assertFalse(self.has_self_signed_root(pfx), "a broken entry was written")
                    self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                    self.assertIn("could not be restored", res.stderr)
                    self.assertEqual("existing backup is empty" in warned, again)
                    self.assertFalse(self.has_cross_cert(pfx))
                    self.assertEqual(backup.read_text(encoding="utf-8"), broken)

    def test_damaged_backups_are_kept_or_reported(self):
        env, _ = self.cli_env()
        self.install(env, self.root.resolve() / "other")
        cut = self.REG_HEAD + '"Na'
        real_cp = shutil.which("cp")
        fake_ln, fake_cp = self.bin_dir / "ln", self.bin_dir / "cp"
        for name in ("name taken", "no hard links", "copy fails"):
            with self.subTest(name):
                pfx, backup = self.make_original(name)
                backup.write_text(cut, encoding="utf-8")
                taken = pfx / f"{backup.name}.damaged"
                taken.write_text("mine", encoding="utf-8")
                if name != "name taken":
                    fake_ln.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                    fake_ln.chmod(0o755)
                if name == "copy fails":
                    fake_cp.write_text(
                        '#!/bin/sh\nfor d; do :; done\ncase "$d" in *.damaged*) echo part > "$d"; exit 1;; esac\n'
                        f'exec "{real_cp}" "$@"\n', encoding="utf-8")
                    fake_cp.chmod(0o755)
                use = dict(env, OW_PREFIX=str(pfx))
                res = run_cmd([str(SCRIPT), "install"], env=use)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(taken.read_text(encoding="utf-8"), "mine")
                kept = pfx / f"{backup.name}.damaged.1"
                if name == "copy fails":
                    self.assertFalse(kept.exists())
                    self.assertIn("Could not keep a copy of the damaged backup", res.stderr)
                else:
                    self.assertTrue(kept.exists(), "the damaged backup was dropped")
                    self.assertEqual(kept.read_text(encoding="utf-8"), cut)
                    self.assertIn(str(kept), res.stdout)
                self.assertEqual(run_cmd([str(SCRIPT), "uninstall"], env=use).returncode, 0)
                self.assertTrue(self.has_self_signed_root(pfx))
                for fake in (fake_ln, fake_cp):
                    fake.unlink(missing_ok=True)

        with self.subTest("killed before the new backup is in place"):
            pfx, backup = self.make_original("killed")
            backup.write_text(cut, encoding="utf-8")
            _, _, kill = self.start_paused(dict(env, OW_PREFIX=str(pfx)), "mv", "*.tmp.*", "install")
            kill()
            self.assertEqual(backup.read_text(encoding="utf-8"), cut)
            self.assertTrue(self.has_self_signed_root(pfx))

    def test_blocked_first_install_does_not_cause_a_false_alarm(self):
        env, state = self.cli_env()
        for text in ("", self.REG_HEAD + "[Softw"):
            with self.subTest(backup=text[-8:]):
                pfx = Path(tempfile.mkdtemp(dir=self.root)).resolve()
                (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
                (pfx / "system.reg.bak-overwatch-nexon-fix").write_text(text, encoding="utf-8")
                use = dict(env, OW_PREFIX=str(pfx))
                (self.bin_dir / "pgrep").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                self.assertEqual(run_cmd([str(SCRIPT), "install"], env=use).returncode, 1)
                self.stub_pgrep()
                for command in ("install", "uninstall"):
                    res = run_cmd([str(SCRIPT), command], env=use)
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertFalse(self.has_cross_cert(pfx))
                self.assertFalse(state.exists())

    def test_complete_backup_is_never_called_cut_off(self):
        env, _ = self.cli_env()
        pfx = self.root.resolve() / "pfx"
        pfx.mkdir()
        backup = pfx / "system.reg.bak-overwatch-nexon-fix"
        values = (
            '"Name"="C:\\\\dir\\\\"', '@="say \\"hi\\""', '"a\\"=b"=""', '"n"=dword:0000000a', '"e"=hex:',
            '"m"=str(7):"a\\0b\\0"', '"x"=str(2):"%PATH%"', '"h"=hex(b):01,02,\\\n  03,04', '#link',
            '"d"=dword:1', '"o"=hex:1', "@=hex:1,2", '"z"="\\\\0"', '#class="x"', "[Software\\\\B] 1700000000", "[Software\\\\C]", "", ";; note",
        )
        # 줄바꿈 없이 끝나는 파일은 사람이 고친 것일 수 있다. CRLF 도 마찬가지다.
        # 자릿수가 모자란 값은 다른 도구나 사람이 쓴 것일 수 있다. 줄이 끝나 있으면 믿는다.
        short = ('"d"=dword:1', '"o"=hex:1', "@=hex:1,2")
        for value in values:
            for end in ("", "\n", "\r\n", "\n\n"):
                if value in short and end == "":
                    continue
                with self.subTest(value=value, end=end):
                    backup.write_bytes((self.REG_HEAD + value + end).encode())
                    res = self.run_sourced(
                        f'if backup_damaged "{pfx}"; then echo damaged; else echo trusted; fi', env=env
                    )
                    self.assertEqual(res.stdout, "trusted\n", res.stderr)
        with self.subTest("CRLF and no final newline"):
            pfx, backup = self.make_original("crlf")
            use = dict(env, OW_PREFIX=str(pfx))
            self.assertEqual(run_cmd([str(SCRIPT), "install"], env=use).returncode, 0)
            backup.write_bytes(backup.read_bytes().rstrip().replace(b"\n", b"\r\n"))
            res = run_cmd([str(SCRIPT), "uninstall"], env=use)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(self.has_self_signed_root(pfx))
        with self.subTest("cut off after the self-signed G4: still restores it"):
            pfx, backup = self.make_original("late cut")
            use = dict(env, OW_PREFIX=str(pfx))
            self.assertEqual(run_cmd([str(SCRIPT), "install"], env=use).returncode, 0)
            with backup.open("a", encoding="utf-8") as f:
                f.write("\n[System\\\\Curr")
            res = run_cmd([str(SCRIPT), "uninstall"], env=use)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(self.has_self_signed_root(pfx))
        with self.subTest("NUL-filled right after the self-signed G4: restores only the entry"):
            pfx, backup = self.make_original("nul")
            use = dict(env, OW_PREFIX=str(pfx))
            self.assertEqual(run_cmd([str(SCRIPT), "install"], env=use).returncode, 0)
            with backup.open("ab") as f:
                f.write(b"\0" * 512)
            res = run_cmd([str(SCRIPT), "uninstall"], env=use)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(self.has_self_signed_root(pfx))
            self.assertNotIn(b"\0", (pfx / "system.reg").read_bytes())

    def test_reinstall_after_failed_restore_still_reports_the_loss(self):
        env, state = self.cli_env()
        pfx, backup = self.make_original("pfx")
        env = dict(env, OW_PREFIX=str(pfx))

        def cli(command, code):
            res = run_cmd([str(SCRIPT), command], env=env)
            self.assertEqual(res.returncode, code, res.stdout + res.stderr)
            return res.stderr

        cli("install", 0)
        backup.write_bytes(b"")
        cli("uninstall", 1)
        warned = cli("install", 0)
        self.assertIn("could not be restored", cli("uninstall", 1))
        self.assertIn("existing backup is empty", warned)
        # 안내대로 한 번 더 실행해 받아들이면, 그 뒤의 install 은 새로 시작한다.
        cli("uninstall", 0)
        self.assertFalse(state.exists())
        cli("install", 0)
        cli("uninstall", 0)

    def test_empty_backup_with_broken_certificate_reports_the_loss(self):
        env, _ = self.cli_env()
        for again in (False, True):
            with self.subTest(install_again=again):
                pfx, backup = self.make_original(f"pfx {again}")
                use = dict(env, OW_PREFIX=str(pfx))
                self.assertEqual(run_cmd([str(SCRIPT), "install"], env=use).returncode, 0)
                backup.write_bytes(b"")
                broken = format_wine_reg_cert_section("CA", CROSS_G4, b"broken", lower_header=True)
                (pfx / "system.reg").write_text("WINE REGISTRY Version 2\n\n" + broken, encoding="utf-8")
                if again:
                    self.assertEqual(run_cmd([str(SCRIPT), "install"], env=use).returncode, 0)
                res = run_cmd([str(SCRIPT), "uninstall"], env=use)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("could not be restored", res.stderr)

    def test_stale_temporary_backups_are_removed(self):
        env, _ = self.cli_env()
        pfx, backup = self.make_original("pfx")
        env = dict(env, OW_PREFIX=str(pfx))
        # 복사 직후 강제 종료된다.
        fake_cp = self.bin_dir / "cp"
        fake_cp.write_text(f'#!/bin/sh\n"{shutil.which("cp")}" "$@"\nkill -9 $PPID\n', encoding="utf-8")
        fake_cp.chmod(0o755)
        for _ in range(2):
            self.assertEqual(run_cmd([str(SCRIPT), "install"], env=env).returncode, -signal.SIGKILL)
        fake_cp.unlink()
        killed = list(pfx.glob(f"{backup.name}.tmp.*"))
        self.assertEqual(len(killed), 2)
        old = time.time() - 3 * 86400
        for path in killed:
            os.utime(path, (old, old))
        dead = killed[0].name.rsplit(".", 1)[1]
        # 실행 중인 PID, 방금 만든 파일(PID 가 안 보이는 샌드박스), 사용자의 파일은 남긴다.
        keep = [pfx / f"{backup.name}.tmp.{n}" for n in (os.getpid(), f"{dead}0000000", "mine", f"{dead}.bak")]
        for path in keep:
            path.write_text("keep", encoding="utf-8")
            if path != keep[1]:
                os.utime(path, (old, old))
        for command in ("install", "uninstall"):
            with self.subTest(command):
                if command == "uninstall":
                    killed[0].write_text("again", encoding="utf-8")
                    os.utime(killed[0], (old, old))
                res = run_cmd([str(SCRIPT), command], env=env)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(sorted(pfx.glob(f"{backup.name}.tmp.*")), sorted(keep))
        self.assertTrue(self.has_self_signed_root(pfx))


if __name__ == "__main__":
    unittest.main(verbosity=2)
