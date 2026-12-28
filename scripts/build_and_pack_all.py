#!/usr/bin/env python3
# cross-platform release builder & neobyterx self-extracting executable packer
# for neobyter, neobyterx, neobyterv, and visual-progress / explorer guis.
# all comments in lower case; temporary files live strictly on /mnt/n/scratch.

import concurrent.futures
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

NB_ROOT = Path("/home/nate/nb")
NBV_ROOT = Path("/home/nate/neobyterv")
ZIG = "/mnt/n/scratch/zig-linux-aarch64-0.13.0/zig"
SCRATCH = Path("/mnt/n/scratch")


def run(cmd):
    env = os.environ.copy()
    env["TMPDIR"] = str(SCRATCH)
    env["ZIG_GLOBAL_CACHE_DIR"] = f"{SCRATCH}/zig_cache"
    env["ZIG_LOCAL_CACHE_DIR"] = f"{SCRATCH}/zig_local_cache"
    p = subprocess.run([str(c) for c in cmd], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(map(str, cmd))}\n{p.stdout}\n{p.stderr}")
    return p


def make_universal2(x64_path: Path, arm64_path: Path, out_path: Path):
    d_x64 = x64_path.read_bytes()
    d_arm = arm64_path.read_bytes()
    align_bits = 14
    align = 1 << align_bits
    off1 = align
    off2 = ((off1 + len(d_x64) + align - 1) // align) * align
    hdr = struct.pack(">II", 0xCAFEBABE, 2)
    hdr += struct.pack(">iiIII", 0x01000007, 3, off1, len(d_x64), align_bits)
    hdr += struct.pack(">iiIII", 0x0100000C, 0, off2, len(d_arm), align_bits)
    with out_path.open("wb") as f:
        f.write(hdr)
        f.write(b"\x00" * (off1 - len(hdr)))
        f.write(d_x64)
        f.write(b"\x00" * (off2 - (off1 + len(d_x64))))
        f.write(d_arm)
    os.chmod(out_path, 0o755)


def write_sha256sums(bin_dir: Path):
    lines = []
    for p in sorted(bin_dir.iterdir()):
        if not p.is_file() or p.name == "SHA256SUMS" or p.suffix in (".pdb", ".ilk"):
            continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{h}  {p.name}\n")
    (bin_dir / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")


# target matrix: (suffix, zig_target, is_static, is_win, is_mac)
TARGETS = [
    ("linux-arm64",          "aarch64-linux-gnu.2.28",       False, False, False),
    ("linux-arm64-static",   "aarch64-linux-musl",           True,  False, False),
    ("linux-x86_64",         "x86_64-linux-gnu.2.28",        False, False, False),
    ("linux-x86_64-static",  "x86_64-linux-musl",            True,  False, False),
    ("linux-x86",            "x86-linux-gnu.2.28",           False, False, False),
    ("linux-x86-static",     "x86-linux-musl",               True,  False, False),
    ("linux-armhf",          "arm-linux-gnueabihf.2.28",     False, False, False),
    ("linux-armhf-static",   "arm-linux-musleabihf",         True,  False, False),
    ("linux-riscv64-static", "riscv64-linux-musl",           True,  False, False),
    ("linux-ppc64le",        "powerpc64le-linux-gnu.2.28",   False, False, False),
    ("linux-ppc64le-static", "powerpc64le-linux-musl",       True,  False, False),
    ("linux-mips64el",       "mips64el-linux-gnuabi64.2.28", False, False, False),
    ("linux-mips64el-static","mips64el-linux-musl",          True,  False, False),
    ("linux-mips64",         "mips64-linux-gnuabi64.2.28",   False, False, False),
    ("linux-mips64-static",  "mips64-linux-musl",            True,  False, False),
    ("windows-x86_64.exe",   "x86_64-windows-gnu",           False, True,  False),
    ("windows-arm64.exe",    "aarch64-windows-gnu",          False, True,  False),
    ("windows-x86.exe",      "x86-windows-gnu",              False, True,  False),
    ("macos-x86_64",         "x86_64-macos",                 False, False, True),
    ("macos-arm64",          "aarch64-macos",                False, False, True),
]


def is_nbxp_packed(p: Path, src: Path | None = None) -> bool:
    if not p.is_file() or p.stat().st_size < 128:
        return False
    if src is not None and p.stat().st_mtime < src.stat().st_mtime:
        return False
    with p.open("rb") as fp:
        fp.seek(-72, 2)
        return fp.read(8) == b"NBXP\x01\x00\x00\x01"


def build_one_target(item, td: Path, host_nbx: Path):
    sfx, zt, is_static, is_win, is_mac = item
    nbx_name = f"neobyterx-{sfx}"
    common_warn = ["-Wall", "-Wextra", "-Wpedantic", "-Werror"]

    nbx_src = NB_ROOT / "neobyterx.c"
    nb_src = NB_ROOT / "neobyter.c"
    nbv_src = NBV_ROOT / "neobyterv.c"
    nbx_out = NB_ROOT / "bin" / nbx_name
    nb_pck_out = NB_ROOT / "bin" / f"neobyter-{sfx}"
    nbv_pck_out = NBV_ROOT / "bin" / f"neobyterv-{sfx}"
    nbx_fresh = nbx_out.is_file() and nbx_out.stat().st_mtime >= nbx_src.stat().st_mtime
    if nbx_fresh and is_nbxp_packed(nb_pck_out, nb_src) and is_nbxp_packed(nbv_pck_out, nbv_src):
        return f"{sfx} (cached)"
    if not nbx_fresh:
        cmd_nbx = [ZIG, "cc", "-target", zt, "-Os"]
        if not is_mac:
            cmd_nbx.append("-s")
        if is_static:
            cmd_nbx.append("-static")
        if not is_win and not is_mac:
            cmd_nbx.append("-Wl,-z,max-page-size=4096")
        if is_win:
            cmd_nbx.append("-Wl,--subsystem,console")
        cmd_nbx += [*common_warn, str(nbx_src), "-lm", "-o", str(nbx_out)]
        run(cmd_nbx)

    # 2. build console sfx stub for this target
    stub_con = td / f"stub_con_{sfx}"
    cmd_st = [ZIG, "cc", "-target", zt, "-Os", f'-DSFX_TARGET_NBX="{nbx_name}"']
    if not is_mac:
        cmd_st.append("-s")
    if is_static:
        cmd_st.append("-static")
    if not is_win and not is_mac:
        cmd_st.append("-Wl,-z,max-page-size=4096")
    if is_win:
        cmd_st.append("-Wl,--subsystem,console")
    cmd_st += [*common_warn, str(NB_ROOT / "neobyter_sfx_stub.c"), "-o", str(stub_con)]
    run(cmd_st)

    # 3. build raw neobyter and neobyterv for this target, then pack with neobyterx!
    for app, root_d, src_c, need_dl in [
        ("neobyter",  NB_ROOT,  NB_ROOT / "neobyter.c",   True),
        ("neobyterv", NBV_ROOT, NBV_ROOT / "neobyterv.c", False),
    ]:
        packed_out = root_d / "bin" / f"{app}-{sfx}"
        if is_nbxp_packed(packed_out, src_c):
            continue
        raw_out = td / f"{app}_raw_{sfx}"
        cmd = [ZIG, "cc", "-target", zt, "-O3"]
        if not is_mac:
            cmd.append("-s")
        if is_static:
            cmd.append("-static")
        if is_win:
            st_sz = "8388608" if "x86.exe" in sfx and "x86_64" not in sfx else "16777216"
            cmd += ["-Wl,--subsystem,console", f"-Wl,--stack,{st_sz}"]
        elif is_mac:
            cmd += ["-Wl,-stack_size,0x1000000", "-pthread", "-lm"]
        else:
            cmd += ["-Wl,-z,max-page-size=4096", "-pthread", "-lm"]
            if need_dl and not is_static:
                cmd.append("-ldl")
        cmd += [*common_warn, str(src_c), "-o", str(raw_out)]
        run(cmd)

        packed_out = root_d / "bin" / f"{app}-{sfx}"
        tmp_pack = td / f"{app}_pck_{sfx}"
        run([str(host_nbx), "--pack-exe", str(raw_out), str(stub_con), str(tmp_pack)])
        if tmp_pack.stat().st_size < raw_out.stat().st_size:
            shutil.copy2(tmp_pack, packed_out)
        else:
            shutil.copy2(raw_out, packed_out)
        os.chmod(packed_out, 0o755)
        raw_out.unlink(missing_ok=True)
        tmp_pack.unlink(missing_ok=True)

    for ext in (".pdb", ".ilk"):
        for d in (NB_ROOT / "bin", NBV_ROOT / "bin"):
            for p in d.glob(f"*{ext}"):
                p.unlink(missing_ok=True)
    return sfx


def main():
    (NB_ROOT / "bin").mkdir(exist_ok=True)
    (NBV_ROOT / "bin").mkdir(exist_ok=True)

    # build native host neobyterx first
    host_nbx = NB_ROOT / "neobyterx"
    run([
        "gcc", "-Os", "-s", "-Wl,-z,max-page-size=4096",
        "-Wall", "-Wextra", "-Wpedantic", "-Werror",
        "-Werror=frame-larger-than=32768",
        str(NB_ROOT / "neobyterx.c"), "-o", str(host_nbx), "-lm"
    ])
    shutil.copy2(host_nbx, NBV_ROOT / "neobyterx")

    with tempfile.TemporaryDirectory(dir=str(SCRATCH)) as tds:
        td = Path(tds)
        # warm zig libc cache once before 4-worker parallel cross-compile
        print("[pack] building & packing cross-platform matrix via neobyterx...", flush=True)
        build_one_target(TARGETS[0], td, host_nbx)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(build_one_target, it, td, host_nbx) for it in TARGETS[1:]]
            for f in concurrent.futures.as_completed(futs):
                print(f"  [ok] {f.result()}", flush=True)

        # copy neobyterx binaries into neobyterv/bin as well so self-extracting binaries resolve locally
        for p in (NB_ROOT / "bin").glob("neobyterx-*"):
            shutil.copy2(p, NBV_ROOT / "bin" / p.name)

        # assemble macos universal2 neobyterx, sfx_stub, neobyter, and neobyterv!
        make_universal2(
            NB_ROOT / "bin" / "neobyterx-macos-x86_64",
            NB_ROOT / "bin" / "neobyterx-macos-arm64",
            NB_ROOT / "bin" / "neobyterx-macos-universal",
        )
        shutil.copy2(NB_ROOT / "bin" / "neobyterx-macos-universal", NBV_ROOT / "bin" / "neobyterx-macos-universal")

        # build universal2 console stub (seeking eof-72 works identically on fat mach-o!)
        st_u_x64 = td / "st_u_x64"
        st_u_arm = td / "st_u_arm"
        for zt, o in [("x86_64-macos", st_u_x64), ("aarch64-macos", st_u_arm)]:
            run([
                ZIG, "cc", "-target", zt, "-Os", '-DSFX_TARGET_NBX="neobyterx-macos-universal"',
                "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                str(NB_ROOT / "neobyter_sfx_stub.c"), "-o", str(o)
            ])
        stub_uni = td / "stub_macos_universal"
        make_universal2(st_u_x64, st_u_arm, stub_uni)

        for app, root_d, src_c in [
            ("neobyter",  NB_ROOT,  NB_ROOT / "neobyter.c"),
            ("neobyterv", NBV_ROOT, NBV_ROOT / "neobyterv.c"),
        ]:
            uni_out = root_d / "bin" / f"{app}-macos-universal"
            if is_nbxp_packed(uni_out, src_c):
                continue
            rx = td / f"{app}_mx"
            ra = td / f"{app}_ma"
            ru = td / f"{app}_mu"
            for zt, o in [("x86_64-macos", rx), ("aarch64-macos", ra)]:
                run([
                    ZIG, "cc", "-target", zt, "-O3", "-Wl,-stack_size,0x1000000",
                    "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                    str(src_c), "-pthread", "-lm", "-o", str(o)
                ])
            make_universal2(rx, ra, ru)
            run([str(host_nbx), "--pack-exe", str(ru), str(stub_uni), str(uni_out)])

        # pack existing native guis (rebuild only if missing)
        if not (NB_ROOT / "bin" / "neobyter-gui-windows-x86_64.exe").is_file():
            run(["python3", str(NB_ROOT / "scripts" / "build_guis.py")])
        if not (NBV_ROOT / "bin" / "neobyterv-gui-windows-x86_64.exe").is_file():
            run(["python3", str(NBV_ROOT / "scripts" / "build_guis.py")])

        for sfx, zt in [
            ("windows-x86_64.exe", "x86_64-windows-gnu"),
            ("windows-arm64.exe",  "aarch64-windows-gnu"),
            ("windows-x86.exe",    "x86-windows-gnu"),
        ]:
            stub_gui = td / f"stub_win_gui_{sfx}"
            run([
                ZIG, "cc", "-target", zt, "-Os", "-s", f'-DSFX_TARGET_NBX="neobyterx-{sfx}"',
                "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                "-Wl,--subsystem,windows",
                str(NB_ROOT / "neobyter_sfx_stub.c"), "-o", str(stub_gui)
            ])
            for gui_bin in [
                NB_ROOT / "bin" / f"neobyter-gui-{sfx}",
                NBV_ROOT / "bin" / f"neobyterv-gui-{sfx}",
            ]:
                if is_nbxp_packed(gui_bin):
                    continue
                pck = td / f"pck_{gui_bin.name}"
                run([str(host_nbx), "--pack-exe", str(gui_bin), str(stub_gui), str(pck)])
                if pck.stat().st_size + 2048 < gui_bin.stat().st_size:
                    shutil.copy2(pck, gui_bin)

        # pack linux neobyterv studio gui & macos universal2 studio guis
        stub_lg = td / "stub_linux_gui"
        run([
            "gcc", "-Os", "-s", "-Wl,-z,max-page-size=4096",
            '-DSFX_TARGET_NBX="neobyterx-linux-arm64"',
            "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            str(NB_ROOT / "neobyter_sfx_stub.c"), "-o", str(stub_lg)
        ])
        lg_bin = NBV_ROOT / "bin" / "neobyterv-gui-linux-arm64"
        if not is_nbxp_packed(lg_bin):
            pck_lg = td / "pck_lg"
            run([str(host_nbx), "--pack-exe", str(lg_bin), str(stub_lg), str(pck_lg)])
            if pck_lg.stat().st_size < lg_bin.stat().st_size:
                shutil.copy2(pck_lg, lg_bin)

        for mac_gui, app_bin in [
            (NB_ROOT / "bin" / "neobyter-gui-macos-universal",   NB_ROOT / "gui/macos/Neobyter.app/Contents/MacOS/Neobyter"),
            (NBV_ROOT / "bin" / "neobyterv-gui-macos-universal", NBV_ROOT / "gui/macos/NeobyterV.app/Contents/MacOS/NeobyterV"),
        ]:
            if is_nbxp_packed(mac_gui):
                continue
            pck_mg = td / f"pck_{mac_gui.name}"
            run([str(host_nbx), "--pack-exe", str(mac_gui), str(stub_uni), str(pck_mg)])
            if pck_mg.stat().st_size + 2048 < mac_gui.stat().st_size:
                shutil.copy2(pck_mg, mac_gui)
                shutil.copy2(pck_mg, app_bin)
        if (NB_ROOT / "bin/neobyterx-macos-universal").is_file():
            shutil.copy2(NB_ROOT / "bin/neobyterx-macos-universal", NB_ROOT / "gui/macos/Neobyter.app/Contents/MacOS/neobyterx-macos-universal")
            shutil.copy2(NB_ROOT / "bin/neobyterx-macos-universal", NBV_ROOT / "gui/macos/NeobyterV.app/Contents/MacOS/neobyterx-macos-universal")

        # install packed top-level host executables (/home/nate/nb/neobyter and /home/nate/neobyterv/neobyterv)
        stub_host = td / "stub_host"
        run([
            "gcc", "-Os", "-s", "-Wl,-z,max-page-size=4096",
            "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            str(NB_ROOT / "neobyter_sfx_stub.c"), "-o", str(stub_host)
        ])
        for app, root_d, src_c, extra in [
            ("neobyter",  NB_ROOT,  NB_ROOT / "neobyter.c",   ["-ldl"]),
            ("neobyterv", NBV_ROOT, NBV_ROOT / "neobyterv.c", []),
        ]:
            raw_h = td / f"{app}_host_raw"
            run([
                "gcc", "-O3", "-s", "-Wl,-z,max-page-size=4096",
                "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                "-Werror=frame-larger-than=32768", "-pthread",
                str(src_c), "-o", str(raw_h), "-lm", *extra
            ])
            run([str(host_nbx), "--pack-exe", str(raw_h), str(stub_host), str(root_d / app)])

    write_sha256sums(NB_ROOT / "bin")
    write_sha256sums(NBV_ROOT / "bin")
    print("[pack] all cross-platform neobyter, neobyterx, neobyterv, & gui binaries packed and sha256sums written!", flush=True)


if __name__ == "__main__":
    main()
