#!/usr/bin/env python3
"""
tdd suite for neobyter (.nbz) cross-platform mountable directories,
explorer/finder 'new -> .nbz archive folder' shellnew integration,
and windows / macos native gui bundles.
"""
import http.client
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

NB_ROOT = "/home/nate/nb"
NB_BIN = f"{NB_ROOT}/neobyter"
SCRATCH = "/mnt/n/scratch"


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_cmd(cmd, env=None, check=True, timeout=60):
    e = os.environ.copy()
    e["TMPDIR"] = SCRATCH
    if env:
        e.update(env)
    p = subprocess.run(cmd, env=e, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise AssertionError(f"Command failed (rc={p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
    return p


def test_1a_new_empty_nbz_folder_and_append():
    print("[TEST 1A] --new-archive / --shell-new 0-entry .nbz archive folder & append...", flush=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as td:
        arc = f"{td}/New Archive Folder.nbz"
        run_cmd([NB_BIN, "--new-archive", arc])
        assert os.path.isfile(arc) and os.path.getsize(arc) >= 32, "Empty .nbz archive not created"
        run_cmd([NB_BIN, "-q", "-t", arc])
        lst = run_cmd([NB_BIN, "-l", arc])
        assert lst.returncode == 0

        # append a file into the initially-empty .nbz archive folder
        f1 = f"{td}/hello.txt"
        payload = b"Hello from a newly created .nbz Explorer Archive Folder!\n" * 20
        with open(f1, "wb") as fp:
            fp.write(payload)
        run_cmd([NB_BIN, "-q", "-a", "-C", td, "hello.txt", "-o", arc])
        run_cmd([NB_BIN, "-q", "-t", arc])

        out_dir = f"{td}/ext"
        os.makedirs(out_dir)
        run_cmd([NB_BIN, "-q", "-x", arc, "-C", out_dir])
        with open(f"{out_dir}/hello.txt", "rb") as fp:
            assert fp.read() == payload
    print("  [PASS] 1A: 0-entry .nbz archive creation, -t/-l, and -a append verified.", flush=True)


def test_1b_linux_fuse_live_rw_mount():
    print("[TEST 1B] Linux FUSE3 live read-write mounted .nbz directory...", flush=True)
    if not os.path.exists("/dev/fuse"):
        print("  [SKIP] /dev/fuse unavailable", flush=True)
        return
    with tempfile.TemporaryDirectory(dir=SCRATCH) as td:
        src_dir = f"{td}/seed"
        os.makedirs(f"{src_dir}/docs")
        with open(f"{src_dir}/docs/readme.txt", "wb") as f:
            f.write(b"Original mounted document v1\n")
        with open(f"{src_dir}/obsolete.txt", "wb") as f:
            f.write(b"Delete me inside mount\n")

        arc = f"{td}/project_folder.nbz"
        run_cmd([NB_BIN, "-q", "-c", "-C", src_dir, ".", "-o", arc])

        mnt = f"{td}/mnt_point"
        os.makedirs(mnt)
        e = os.environ.copy()
        e["TMPDIR"] = SCRATCH
        proc = subprocess.Popen(
            [NB_BIN, "--mount", arc, mnt, "--foreground", "--backend=fuse"],
            env=e,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # wait for mount to become live
            ready = False
            for _ in range(50):
                if os.path.isfile(f"{mnt}/docs/readme.txt"):
                    ready = True
                    break
                time.sleep(0.1)
            assert ready, f"FUSE mount did not become ready; stderr={proc.stderr.read() if proc.poll() is not None else 'running'}"

            # 1. read existing compressed file directly from mounted directory
            with open(f"{mnt}/docs/readme.txt", "rb") as f:
                assert f.read() == b"Original mounted document v1\n"

            # 2. mutate inside mounted directory: mkdir, write new file, update existing, unlink obsolete
            os.makedirs(f"{mnt}/src", exist_ok=True)
            new_code = b"int main(void) { return 42; }\n" * 64
            with open(f"{mnt}/src/main.c", "wb") as f:
                f.write(new_code)
            with open(f"{mnt}/docs/readme.txt", "wb") as f:
                f.write(b"Updated inside live FUSE mount v2!\n")
            os.remove(f"{mnt}/obsolete.txt")
        finally:
            run_cmd([NB_BIN, "--unmount", mnt], check=False)
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)

        # verify all filesystem mutations synced atomically back into project_folder.nbz!
        run_cmd([NB_BIN, "-q", "-t", arc])
        verify_dir = f"{td}/verify_ext"
        os.makedirs(verify_dir)
        run_cmd([NB_BIN, "-q", "-x", arc, "-C", verify_dir])
        assert not os.path.exists(f"{verify_dir}/obsolete.txt"), "Deleted file persisted in .nbz!"
        with open(f"{verify_dir}/docs/readme.txt", "rb") as f:
            assert f.read() == b"Updated inside live FUSE mount v2!\n"
        with open(f"{verify_dir}/src/main.c", "rb") as f:
            assert f.read() == new_code
    print("  [PASS] 1B: Live FUSE3 kernel mount read/write/delete & atomic .nbz commit verified.", flush=True)


def test_1c_cross_platform_webdav_loopback_mount():
    print("[TEST 1C] Cross-platform RFC-4918 WebDAV loopback mount server (macOS/Windows/Linux)...", flush=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as td:
        arc = f"{td}/mac_win_share.nbz"
        run_cmd([NB_BIN, "--new-archive", arc])
        port = pick_free_port()
        mnt = f"{td}/dav_stage"
        os.makedirs(mnt)

        e = os.environ.copy()
        e["TMPDIR"] = SCRATCH
        proc = subprocess.Popen(
            [NB_BIN, "--mount", arc, mnt, "--foreground", "--backend=webdav", f"--webdav-port={port}"],
            env=e,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # wait for loopback webdav server
            up = False
            for _ in range(50):
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    conn.request("OPTIONS", "/")
                    resp = conn.getresponse()
                    dav_hdr = resp.getheader("DAV", "")
                    resp.read()
                    conn.close()
                    if resp.status == 200 and "1" in dav_hdr:
                        up = True
                        break
                except OSError:
                    time.sleep(0.1)
            assert up, "WebDAV loopback mount server did not start"

            # mkcol /notes
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("MKCOL", "/notes")
            r = conn.getresponse()
            r.read()
            assert r.status in (201, 200), f"MKCOL status={r.status}"

            # put /notes/todo.txt
            body = b"Cross-platform macOS mount_webdav & Windows WebClient test payload!\n" * 16
            conn.request("PUT", "/notes/todo.txt", body=body, headers={"Content-Length": str(len(body))})
            r = conn.getresponse()
            r.read()
            assert r.status in (201, 200, 204), f"PUT status={r.status}"

            # lock & unlock (required by macos finder & windows explorer webclient for rw mounts!)
            conn.request("LOCK", "/notes/todo.txt", body=b"", headers={"Content-Length": "0"})
            r = conn.getresponse()
            tok = r.getheader("Lock-Token", "")
            r.read()
            assert r.status == 200 and "opaquelocktoken:" in tok, f"LOCK failed: {r.status} {tok}"

            conn.request("UNLOCK", "/notes/todo.txt", headers={"Lock-Token": tok})
            r = conn.getresponse()
            r.read()
            assert r.status in (204, 200), f"UNLOCK failed: {r.status}"

            # propfind depth: 1 on /notes
            conn.request("PROPFIND", "/notes/", headers={"Depth": "1"})
            r = conn.getresponse()
            xml_bytes = r.read()
            assert r.status == 207, f"PROPFIND status={r.status}"
            ET.fromstring(xml_bytes)  # must be well-formed xml
            assert b"todo.txt" in xml_bytes

            # get /notes/todo.txt
            conn.request("GET", "/notes/todo.txt")
            r = conn.getresponse()
            got = r.read()
            assert r.status == 200 and got == body
            conn.close()
        finally:
            proc.terminate()
            proc.wait(timeout=15)

        # confirm graceful sigterm committed webdav writes back into mac_win_share.nbz!
        run_cmd([NB_BIN, "-q", "-t", arc])
        ext = f"{td}/ext_dav"
        os.makedirs(ext)
        run_cmd([NB_BIN, "-q", "-x", arc, "-C", ext])
        with open(f"{ext}/notes/todo.txt", "rb") as f:
            assert f.read() == body
    print("  [PASS] 1C: RFC-4918 WebDAV Level-2 read/write/lock/propfind & .nbz commit verified.", flush=True)


def test_1d_shell_integration_and_win_mac_gui_artifacts():
    print("[TEST 1D] Windows Explorer ShellNew + macOS Finder Quick Actions & GUI binaries...", flush=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as td:
        run_cmd([NB_BIN, "--export-shell-assets", td])
        reg_file = f"{td}/neobyter-windows-explorer.reg"
        wf_new = f"{td}/macos-services/New .nbz Archive Folder.workflow/Contents/document.wflow"
        wf_mnt = f"{td}/macos-services/Mount .nbz Directory.workflow/Contents/document.wflow"
        seed_nbz = f"{td}/shellnew_template.nbz"
        assert os.path.isfile(reg_file), "Missing Windows Explorer .reg integration file"
        assert os.path.isfile(wf_new), "Missing macOS Finder 'New .nbz Archive Folder.workflow'"
        assert os.path.isfile(wf_mnt), "Missing macOS Finder 'Mount .nbz Directory.workflow'"
        assert os.path.isfile(seed_nbz), "Missing ShellNew template .nbz"
        reg_txt = open(reg_file, "r", encoding="utf-8").read()
        assert "ShellNew" in reg_txt and "Neobyter.ArchiveFolder" in reg_txt and "Directory\\Background\\shell" in reg_txt
        run_cmd([NB_BIN, "-q", "-t", seed_nbz])

    # check compiled windows gui pe subsystem == 2 (image_subsystem_windows_gui) & macos universal2 .app
    win_gui = f"{NB_ROOT}/bin/neobyter-gui-windows-x86_64.exe"
    mac_app = f"{NB_ROOT}/gui/macos/Neobyter.app/Contents/MacOS/Neobyter"
    mac_plist = f"{NB_ROOT}/gui/macos/Neobyter.app/Contents/Info.plist"
    assert os.path.isfile(win_gui), f"Missing Windows GUI binary {win_gui}"
    hdr = open(win_gui, "rb").read(1024)
    pe_off = struct.unpack("<I", hdr[0x3C:0x40])[0]
    subsys = struct.unpack("<H", hdr[pe_off + 24 + 68 : pe_off + 24 + 70])[0]
    assert subsys == 2, f"Expected Windows GUI subsystem (2), got {subsys}"

    assert os.path.isfile(mac_app) and os.path.isfile(mac_plist), "Missing macOS Neobyter.app bundle"
    mhdr = open(mac_app, "rb").read(16)
    magic_be, nfat = struct.unpack(">II", mhdr[:8])
    assert magic_be == 0xCAFEBABE and nfat == 2, "Expected Universal2 Mach-O fat binary in Neobyter.app"
    plist_txt = open(mac_plist, "r", encoding="utf-8").read()
    assert "nbz" in plist_txt and "NSServices" in plist_txt
    print("  [PASS] 1D: Windows Explorer ShellNew + PE GUI & macOS Finder Quick Actions + Universal2 .app verified.", flush=True)


if __name__ == "__main__":
    test_1a_new_empty_nbz_folder_and_append()
    test_1b_linux_fuse_live_rw_mount()
    test_1c_cross_platform_webdav_loopback_mount()
    test_1d_shell_integration_and_win_mac_gui_artifacts()
    print("\n[ALL NEOBYTER MOUNT & EXPLORER/FINDER GUI TDD TESTS PASSED]", flush=True)
