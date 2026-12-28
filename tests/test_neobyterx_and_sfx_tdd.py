#!/usr/bin/env python3
# tdd red->green verification suite for neobyterx standalone extractor and
# neobyterx-backed self-extracting compact executable binaries.

import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

NB_DIR = Path("/home/nate/nb")
NBV_DIR = Path("/home/nate/neobyterv")
SCRATCH = Path("/mnt/n/scratch")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_cmd(argv, env=None, cwd=None, check=True):
    merged_env = os.environ.copy()
    merged_env["TMPDIR"] = str(SCRATCH)
    if env:
        merged_env.update(env)
    res = subprocess.run(
        [str(a) for a in argv],
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"command {argv} failed (rc={res.returncode}):\n"
            f"stdout={res.stdout.decode('utf-8', 'replace')}\n"
            f"stderr={res.stderr.decode('utf-8', 'replace')}"
        )
    return res


def test_3a_build_neobyterx_and_stub_compact_size():
    nbx_src = NB_DIR / "neobyterx.c"
    stub_src = NB_DIR / "neobyter_sfx_stub.c"
    assert nbx_src.is_file(), f"missing {nbx_src}"
    assert stub_src.is_file(), f"missing {stub_src}"

    nbx_bin = NB_DIR / "neobyterx"
    stub_bin = SCRATCH / "neobyter_sfx_stub_test"
    run_cmd([
        "gcc", "-Os", "-s", "-Wl,-z,max-page-size=4096",
        "-Wall", "-Wextra", "-Wpedantic", "-Werror",
        "-Werror=frame-larger-than=32768", str(nbx_src), "-o", str(nbx_bin), "-lm"
    ])
    run_cmd([
        "gcc", "-Os", "-s", "-Wl,-z,max-page-size=4096",
        "-Wall", "-Wextra", "-Wpedantic", "-Werror",
        "-Werror=frame-larger-than=32768", str(stub_src), "-o", str(stub_bin)
    ])

    nbx_sz = nbx_bin.stat().st_size
    stub_sz = stub_bin.stat().st_size
    stub_bin.unlink(missing_ok=True)

    assert nbx_sz < 131072, f"neobyterx binary too large: {nbx_sz} bytes"
    assert stub_sz < 32768, f"sfx launcher stub too large: {stub_sz} bytes"

    run_cmd([str(nbx_bin), "--test"])
    print(f"[PASS] 3a: neobyterx ({nbx_sz} B) and sfx stub ({stub_sz} B) built cleanly & passed --test")


def test_3b_neobyterx_extracts_real_nbz_archives_and_rejects_tamper():
    nbx_bin = NB_DIR / "neobyterx"
    nb_raw = SCRATCH / "neobyter_raw_3b"
    run_cmd([
        "gcc", "-O2", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
        "-Werror=frame-larger-than=32768", "-pthread",
        str(NB_DIR / "neobyter.c"), "-o", str(nb_raw), "-lm", "-ldl"
    ])

    td = Path(tempfile.mkdtemp(prefix="nbx_3b_", dir=str(SCRATCH)))
    try:
        # 1. single-file visual-vec .nbz archive extracted by neobyterx
        payload = bytearray()
        for y in range(64):
            for x in range(128):
                payload.append((128 + ((x * 3 + y * 5) & 63) - 32) & 0xFF)
        src_file = td / "sensor2d.bin"
        src_file.write_bytes(bytes(payload))

        arc_single = td / "sensor2d.bin.nbz"
        run_cmd([str(nb_raw), "-c", "--visual-vec", "-7", str(src_file), "-o", str(arc_single)])

        # test (-t) and list (-l) with neobyterx
        run_cmd([str(nbx_bin), "-t", str(arc_single)])
        rl = run_cmd([str(nbx_bin), "-l", str(arc_single)])
        assert b"8192" in rl.stdout or b"sensor2d.bin" in rl.stdout

        out_single = td / "restored_sensor2d.bin"
        run_cmd([str(nbx_bin), "-x", str(arc_single), "-o", str(out_single)])
        assert out_single.read_bytes() == bytes(payload)

        # 2. multi-file directory .nbz archive extracted by neobyterx
        src_dir = td / "proj"
        (src_dir / "sub").mkdir(parents=True)
        (src_dir / "hello.txt").write_bytes(b"neobyterx directory extraction check\n" * 40)
        (src_dir / "sub" / "nums.bin").write_bytes(bytes((i * 17) & 255 for i in range(5000)))

        arc_dir = td / "proj.nbz"
        run_cmd([str(nb_raw), "-c", "-3", "proj", "-o", str(arc_dir)], cwd=td)
        run_cmd([str(nbx_bin), "-t", str(arc_dir)])

        ext_dir = td / "ext_out"
        ext_dir.mkdir()
        run_cmd([str(nbx_bin), "-x", str(arc_dir), "-C", str(ext_dir)])
        assert (ext_dir / "proj" / "hello.txt").read_bytes() == (src_dir / "hello.txt").read_bytes()
        assert (ext_dir / "proj" / "sub" / "nums.bin").read_bytes() == (src_dir / "sub" / "nums.bin").read_bytes()

        # 3. bit-flip tamper must fail neobyterx -t / -x
        bad_arc = td / "tampered.nbz"
        bdata = bytearray(arc_single.read_bytes())
        bdata[len(bdata) // 2] ^= 0x20
        bad_arc.write_bytes(bytes(bdata))
        rt = run_cmd([str(nbx_bin), "-t", str(bad_arc)], check=False)
        assert rt.returncode != 0, "tampered archive should fail neobyterx -t"
        print("[PASS] 3b: neobyterx extracted single-file (--visual-vec) & multi-file directory .nbz archives bit-identically")
    finally:
        nb_raw.unlink(missing_ok=True)
        shutil.rmtree(td, ignore_errors=True)


def test_3c_self_extracting_executables_utilise_neobyterx():
    nbx_bin = NB_DIR / "neobyterx"
    td = Path(tempfile.mkdtemp(prefix="nbx_3c_", dir=str(SCRATCH)))
    try:
        nb_raw = td / "neobyter.raw"
        nbv_raw = td / "neobyterv.raw"
        stub_bin = td / "sfx_stub"

        run_cmd([
            "gcc", "-O3", "-s", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            "-Werror=frame-larger-than=32768", "-pthread",
            str(NB_DIR / "neobyter.c"), "-o", str(nb_raw), "-lm", "-ldl"
        ])
        run_cmd([
            "gcc", "-O3", "-s", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            "-Werror=frame-larger-than=32768", "-pthread",
            str(NBV_DIR / "neobyterv.c"), "-o", str(nbv_raw), "-lm"
        ])
        run_cmd([
            "gcc", "-Os", "-s", "-Wl,-z,max-page-size=4096",
            "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            "-Werror=frame-larger-than=32768",
            str(NB_DIR / "neobyter_sfx_stub.c"), "-o", str(stub_bin)
        ])

        # place packed binaries alongside neobyterx in an isolated bin dir with an empty cache
        iso_bin = td / "iso_bin"
        iso_cache = td / "iso_cache"
        iso_bin.mkdir()
        iso_cache.mkdir()
        shutil.copy2(nbx_bin, iso_bin / "neobyterx")
        os.chmod(iso_bin / "neobyterx", 0o755)

        nb_packed = iso_bin / "neobyter"
        nbv_packed = iso_bin / "neobyterv"
        run_cmd([str(nbx_bin), "--pack-exe", str(nb_raw), str(stub_bin), str(nb_packed)])
        run_cmd([str(nbx_bin), "--pack-exe", str(nbv_raw), str(stub_bin), str(nbv_packed)])

        raw_nb_sz = nb_raw.stat().st_size
        pck_nb_sz = nb_packed.stat().st_size
        raw_nbv_sz = nbv_raw.stat().st_size
        pck_nbv_sz = nbv_packed.stat().st_size

        assert pck_nb_sz * 100 < raw_nb_sz * 60, f"packed neobyter not small enough: {pck_nb_sz} vs {raw_nb_sz}"
        assert pck_nbv_sz * 100 < raw_nbv_sz * 58, f"packed neobyterv not small enough: {pck_nbv_sz} vs {raw_nbv_sz}"

        # execute packed neobyter and neobyterv directly; verify neobyterx populated iso_cache and ran full functionality!
        env = {"NEOBYTERX_CACHE_DIR": str(iso_cache), "PATH": f"{iso_bin}:/usr/bin:/bin"}
        rv1 = run_cmd([str(nb_packed), "--version"], env=env)
        assert b"neobyter" in rv1.stdout.lower()

        rv2 = run_cmd([str(nbv_packed), "--version"], env=env)
        assert b"neobyterv" in rv2.stdout.lower()

        cached_files = [p for p in iso_cache.iterdir() if p.is_file()]
        assert len(cached_files) == 2, f"expected 2 cached unpacked executables from neobyterx, got {cached_files}"
        cached_hashes = {sha256_bytes(p.read_bytes()) for p in cached_files}
        assert sha256_bytes(nb_raw.read_bytes()) in cached_hashes
        assert sha256_bytes(nbv_raw.read_bytes()) in cached_hashes

        # round-trip a real file using the packed self-extracting neobyter + standalone neobyterx!
        sample = td / "data.txt"
        sample.write_bytes(b"packed self-extracting neobyter + neobyterx integration!\n" * 100)
        sample_nbz = td / "data.txt.nbz"
        sample_out = td / "data.out"
        run_cmd([str(nb_packed), "-c", str(sample), "-o", str(sample_nbz)], env=env)
        run_cmd([str(iso_bin / "neobyterx"), "-x", str(sample_nbz), "-o", str(sample_out)], env=env)
        assert sample_out.read_bytes() == sample.read_bytes()

        # tamper test on packed executable payload -> must reject and refuse execution!
        bad_exe = iso_bin / "neobyter_corrupt"
        eb = bytearray(nb_packed.read_bytes())
        eb[len(eb) // 2] ^= 0x55
        bad_exe.write_bytes(bytes(eb))
        os.chmod(bad_exe, 0o755)
        iso_cache2 = td / "iso_cache2"
        iso_cache2.mkdir()
        rbad = run_cmd([str(bad_exe), "--version"], env={"NEOBYTERX_CACHE_DIR": str(iso_cache2), "PATH": f"{iso_bin}:/usr/bin:/bin"}, check=False)
        assert rbad.returncode != 0, "corrupted packed executable must fail sha-256 check in neobyterx!"
        assert list(iso_cache2.iterdir()) == [], "corrupted payload must never be committed to executable cache!"

        print(
            f"[PASS] 3c: packed executables via neobyterx: "
            f"neobyter {raw_nb_sz} -> {pck_nb_sz} B ({100.0*pck_nb_sz/raw_nb_sz:.1f}%), "
            f"neobyterv {raw_nbv_sz} -> {pck_nbv_sz} B ({100.0*pck_nbv_sz/raw_nbv_sz:.1f}%)"
        )
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    test_3a_build_neobyterx_and_stub_compact_size()
    test_3b_neobyterx_extracts_real_nbz_archives_and_rejects_tamper()
    test_3c_self_extracting_executables_utilise_neobyterx()
