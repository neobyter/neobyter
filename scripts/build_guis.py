#!/usr/bin/env python3
"""
builds native windows win32 explorer-integrated gui binaries (x86_64, arm64, x86)
and macos universal2 (arm64 + x86_64, 16 kib apple silicon aligned) neobyter.app
cocoa bundle + explorer/finder shellnew integration assets.
"""
import os
import shutil
import struct
import subprocess
import tempfile

NB_ROOT = "/home/nate/nb"
ZIG = "/mnt/n/scratch/zig-linux-aarch64-0.13.0/zig"
SCRATCH = "/mnt/n/scratch"


def run(cmd):
    env = os.environ.copy()
    env["TMPDIR"] = SCRATCH
    env["ZIG_GLOBAL_CACHE_DIR"] = f"{SCRATCH}/zig_cache"
    env["ZIG_LOCAL_CACHE_DIR"] = f"{SCRATCH}/zig_local_cache"
    p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"Build failed ({p.returncode}): {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")


def make_universal2(x64_path, arm64_path, out_path):
    d_x64 = open(x64_path, "rb").read()
    d_arm = open(arm64_path, "rb").read()
    align_bits = 14  # 16,384 bytes required by apple silicon arm64 macos
    align = 1 << align_bits
    off1 = align
    off2 = ((off1 + len(d_x64) + align - 1) // align) * align

    # cpu_type_x86_64 = 0x01000007 (sub 3), cpu_type_arm64 = 0x0100000c (sub 0)
    hdr = struct.pack(">II", 0xCAFEBABE, 2)
    hdr += struct.pack(">iiIII", 0x01000007, 3, off1, len(d_x64), align_bits)
    hdr += struct.pack(">iiIII", 0x0100000C, 0, off2, len(d_arm), align_bits)

    with open(out_path, "wb") as f:
        f.write(hdr)
        f.write(b"\x00" * (off1 - len(hdr)))
        f.write(d_x64)
        f.write(b"\x00" * (off2 - (off1 + len(d_x64))))
        f.write(d_arm)
    os.chmod(out_path, 0o755)


def main():
    os.makedirs(f"{NB_ROOT}/bin", exist_ok=True)
    src = f"{NB_ROOT}/neobyter_gui.c"

    win_targets = [
        ("x86_64-windows-gnu", f"{NB_ROOT}/bin/neobyter-gui-windows-x86_64.exe"),
        ("aarch64-windows-gnu", f"{NB_ROOT}/bin/neobyter-gui-windows-arm64.exe"),
        ("x86-windows-gnu", f"{NB_ROOT}/bin/neobyter-gui-windows-x86.exe"),
    ]
    for target, out_exe in win_targets:
        print(f"[build] Windows GUI -> {out_exe}", flush=True)
        run([
            ZIG, "cc", "-target", target, "-O3", "-s",
            "-Wall", "-Wextra", "-Wpedantic", "-Werror",
            src, "-Wl,--subsystem,windows",
            "-luser32", "-lgdi32", "-lcomctl32", "-lcomdlg32", "-lshell32", "-lole32", "-ladvapi32",
            "-o", out_exe,
        ])
        for ext in (".pdb", ".ilk"):
            p = out_exe[:-4] + ext
            if os.path.exists(p):
                os.remove(p)

    with tempfile.TemporaryDirectory(dir=SCRATCH) as td:
        m_x64 = f"{td}/nb_gui_x64"
        m_arm = f"{td}/nb_gui_arm64"
        for target, out_m in [("x86_64-macos", m_x64), ("aarch64-macos", m_arm)]:
            print(f"[build] macOS Cocoa slice ({target})...", flush=True)
            run([
                ZIG, "cc", "-target", target, "-O3",
                "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                src, "-pthread",
                "-o", out_m,
            ])

        app_dir = f"{NB_ROOT}/gui/macos/Neobyter.app/Contents"
        os.makedirs(f"{app_dir}/MacOS", exist_ok=True)
        os.makedirs(f"{app_dir}/Resources", exist_ok=True)
        uni_app_bin = f"{app_dir}/MacOS/Neobyter"
        make_universal2(m_x64, m_arm, uni_app_bin)
        shutil.copy2(uni_app_bin, f"{NB_ROOT}/bin/neobyter-gui-macos-universal")
        if os.path.isfile(f"{NB_ROOT}/bin/neobyter-macos-universal"):
            shutil.copy2(f"{NB_ROOT}/bin/neobyter-macos-universal", f"{app_dir}/MacOS/neobyter-cli")

        plist = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Neobyter</string>
  <key>CFBundleDisplayName</key><string>Neobyter Archive Folder Explorer</string>
  <key>CFBundleIdentifier</key><string>com.neobyter.archive-explorer</string>
  <key>CFBundleVersion</key><string>5.3.0</string>
  <key>CFBundleShortVersionString</key><string>5.3.0</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>Neobyter</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeName</key><string>Neobyter Archive Folder (.nbz)</string>
      <key>CFBundleTypeRole</key><string>Editor</string>
      <key>CFBundleTypeExtensions</key><array><string>nbz</string></array>
      <key>LSItemContentTypes</key><array><string>com.neobyter.nbz-archive-folder</string></array>
    </dict>
  </array>
  <key>UTExportedTypeDeclarations</key>
  <array>
    <dict>
      <key>UTTypeIdentifier</key><string>com.neobyter.nbz-archive-folder</string>
      <key>UTTypeDescription</key><string>Neobyter Archive Folder (.nbz)</string>
      <key>UTTypeConformsTo</key><array><string>public.data</string><string>public.archive</string></array>
      <key>UTTypeTagSpecification</key>
      <dict><key>public.filename-extension</key><array><string>nbz</string></array></dict>
    </dict>
  </array>
  <key>NSServices</key>
  <array>
    <dict>
      <key>NSMenuItem</key><dict><key>default</key><string>New .nbz Archive Folder</string></dict>
      <key>NSMessage</key><string>newNbzFolderService</string>
      <key>NSSendTypes</key><array><string>NSFilenamesPboardType</string></array>
    </dict>
    <dict>
      <key>NSMenuItem</key><dict><key>default</key><string>Mount .nbz Archive Directory</string></dict>
      <key>NSMessage</key><string>mountNbzService</string>
      <key>NSSendTypes</key><array><string>NSFilenamesPboardType</string></array>
    </dict>
  </array>
</dict>
</plist>
"""
        with open(f"{app_dir}/Info.plist", "w", encoding="utf-8") as fp:
            fp.write(plist)

    shell_dir = f"{NB_ROOT}/gui/shell-integration"
    os.makedirs(shell_dir, exist_ok=True)
    run([f"{NB_ROOT}/neobyter", "-q", "--export-shell-assets", shell_dir])
    print("[build] All Windows Win32 GUIs, macOS Universal2 Neobyter.app, and Explorer/Finder shell menus built!", flush=True)


if __name__ == "__main__":
    main()
