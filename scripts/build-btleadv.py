#!/usr/bin/env python3
"""Build BTLEAdvFixup.kext (Sequoia + -btlelegacy42) using pinned MacKernelSDK & Lilu."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import subprocess
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
NAME = "BTLEAdvFixup"
VERSION = "0.9.12"
IDENT = "org.forbiddenitlwm." + NAME
LILU_URL = "https://github.com/acidanthera/Lilu/releases/download/1.7.1/Lilu-1.7.1-DEBUG.zip"


def ensure_lilu(base: Path) -> Path:
    deps = base / "deps"
    deps.mkdir(parents=True, exist_ok=True)
    archive = deps / "Lilu-1.7.1-DEBUG.zip"
    if not archive.exists():
        tmp = archive.with_suffix(".zip.part")
        urllib.request.urlretrieve(LILU_URL, tmp)
        tmp.replace(archive)
    lilu_dir = base / "btleadv-lilu"
    lilu_kext = lilu_dir / "Lilu.kext"
    if not lilu_kext.exists():
        lilu_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive) as zf:
            for member in zf.infolist():
                if member.filename.startswith("Lilu.kext/"):
                    zf.extract(member, lilu_dir)
    return lilu_kext


def run(cmd: list[str], env: dict | None = None) -> None:
    subprocess.run([str(x) for x in cmd], check=True, env=env)


def flags(sdk: Path, lilu_res: Path, src_dir: Path, configuration: str) -> list[str]:
    opt = "-O1" if configuration == "Debug" else "-O2"
    dbg = "-g" if configuration == "Debug" else "-g0"
    out = [
        "xcrun", "clang++", "-arch", "x86_64", "-std=c++17", opt, dbg,
        "-fapple-kext", "-fno-exceptions", "-fno-rtti", "-fno-stack-protector",
        "-fno-builtin", "-fno-asynchronous-unwind-tables", "-mno-red-zone",
        "-nostdinc", "-DKERNEL", "-DKERNEL_PRIVATE", "-D__APPLE__", "-D__MACH__",
        "-DBTLEADV_SEQUOIA",
        "-I" + str(sdk / "Headers"),
        "-I" + str(lilu_res),
        "-I" + str(src_dir),
        "-mmacosx-version-min=10.6",
        "-DAPPLE_KEXT_ASSERTIONS=1", "-DDRIVER_PRIVATE", "-DAPPLE", "-DNeXT",
        "-fno-common", "-fasm-blocks", "-mmmx", "-msse", "-msse2", "-msse3",
        "-mssse3", "-mfpmath=sse", "-ftree-vectorize", "-fno-non-call-exceptions",
        "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-deprecated-declarations",
        "-Wno-vla", "-Wno-ossharedptr-misuse",
        "-fdebug-compilation-dir=.",
        "-ffile-prefix-map=" + str(ROOT) + "=/AirportItlwm-Continuity",
        "-ffile-prefix-map=" + str(sdk) + "=/MacKernelSDK",
        "-ffile-prefix-map=" + str(lilu_res) + "=/Lilu",
    ]
    if configuration == "Debug":
        out.append("-DDEBUG=1")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--configuration", choices=("Debug", "Release"), default="Debug")
    args = parser.parse_args()

    sdk = ROOT / "MacKernelSDK"
    if not sdk.is_dir():
        raise FileNotFoundError(f"Missing MacKernelSDK at {sdk}")

    bt_base = ROOT / "build" / "bluetooth"
    lilu_kext = ensure_lilu(bt_base)
    lilu_res = lilu_kext / "Contents" / "Resources"
    src_dir = ROOT / "bluetooth" / "BTLEAdvFixup"
    out = bt_base / "products" / "btleadv" / args.configuration
    objects_dir = out / "objects"
    objects_dir.mkdir(parents=True, exist_ok=True)

    base = flags(sdk, lilu_res, src_dir, args.configuration)
    objs = []
    for source in (src_dir / "kern_start.cpp", lilu_res / "Library" / "plugin_start.cpp"):
        obj = objects_dir / (source.stem + ".o")
        run(base + [f"-DPRODUCT_NAME={NAME}", f"-DMODULE_VERSION={VERSION}", "-c", str(source), "-o", str(obj)])
        objs.append(obj)

    bundle = out / f"{NAME}.kext"
    contents = bundle / "Contents"
    exe = contents / "MacOS" / NAME
    exe.parent.mkdir(parents=True, exist_ok=True)

    run(
        [
            "xcrun", "ld", "-arch", "x86_64", "-kext", "-undefined", "dynamic_lookup",
            "-no_fixup_chains", "-macos_version_min", "10.6",
            "-oso_prefix", str(out.resolve()) + "/",
            "-o", str(exe), *[str(o) for o in objs], str(sdk / "Library/x86_64/libkmod.a"),
        ],
        env=dict(os.environ, ZERO_AR_DATE="1"),
    )
    if args.configuration == "Release":
        run(["xcrun", "strip", "-S", str(exe)])

    libs = {
        k: "10.0.0"
        for k in (
            "com.apple.kpi.bsd",
            "com.apple.kpi.dsep",
            "com.apple.kpi.iokit",
            "com.apple.kpi.libkern",
            "com.apple.kpi.mach",
            "com.apple.kpi.unsupported",
        )
    }
    libs["as.vit9696.Lilu"] = "1.4.7"
    info = {
        "CFBundleIdentifier": IDENT,
        "CFBundleExecutable": NAME,
        "CFBundleName": NAME,
        "CFBundlePackageType": "KEXT",
        "CFBundleVersion": VERSION,
        "CFBundleShortVersionString": VERSION,
        "OSBundleCompatibleVersion": VERSION,
        "OSBundleRequired": "Root",
        "OSBundleLibraries": libs,
        "IOKitPersonalities": {
            IDENT: {
                "CFBundleIdentifier": IDENT,
                "IOClass": NAME,
                "IOMatchCategory": NAME,
                "IOProviderClass": "IOResources",
                "IOResourceMatch": "IOKit",
            }
        },
        "IntelSequoia24H326Profile": "btlelegacy42-sequoia-24H326",
    }
    (contents / "Info.plist").write_bytes(plistlib.dumps(info, sort_keys=False))

    syms = subprocess.check_output(["xcrun", "nm", str(exe)], text=True)
    assert " _kmod_info" in syms and " __realmain" in syms
    assert f"{NAME}_kern_start" in syms
    undefined = subprocess.check_output(["xcrun", "nm", "-u", str(exe)], text=True)
    assert "kern_start" not in undefined and "kern_stop" not in undefined
    print(f"built {bundle} sha256={hashlib.sha256(exe.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
