# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller --onedir build spec for GlassProxy mitmproxy sidecar (macOS + Windows)."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

import mitmproxy_rs

spec_dir = Path(SPECPATH).resolve()
engine_dir = spec_dir.parent
src_dir = engine_dir / "src"
mitmproxy_rs_hooks = Path(mitmproxy_rs.__file__).resolve().parent / "_pyinstaller"

datas = []
datas += collect_data_files("mitmproxy")
datas += collect_data_files("mitmproxy_rs")
datas += collect_data_files("certifi")

hiddenimports = []
hiddenimports += collect_submodules("glass_engine")
hiddenimports += collect_submodules("mitmproxy.addons")
hiddenimports += collect_submodules("mitmproxy.contentviews")
hiddenimports += collect_submodules("mitmproxy.proxy")
hiddenimports += collect_submodules("mitmproxy.net")
hiddenimports += collect_submodules("cryptography")
hiddenimports += [
    "glass_engine.hook_worker",
    "aiohttp",
    "aiohttp.web",
    "brotli",
    "backports.zstd",
    "h2",
    "hpack",
    "hyperframe",
    "wsproto",
    "OpenSSL",
    "sqlite3",
    "zlib",
    "gzip",
]

a = Analysis(
    [str(spec_dir / "entry.py")],
    pathex=[str(src_dir)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[str(mitmproxy_rs_hooks)],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tkinter",
        "_tkinter",
        "matplotlib",
        "numpy",
        "scipy",
        "pandas",
        "pytest",
        "httpx",
        "IPython",
        "urwid",
    ],
    noarchive=False,
)

# Exclude mitmproxy_macos's unused, executable-less macos-certificate-truster.app stub
# which breaks Apple codesign/notarization (GlassProxy uses its native Rust cert installer),
# while strictly preserving the upstream-signed Mitmproxy Redirector.app.tar archive.
a.datas = [
    entry
    for entry in a.datas
    if "macos-certificate-truster.app" not in str(entry[0])
    and "macos-certificate-truster.app" not in str(entry[1])
]
a.binaries = [
    entry
    for entry in a.binaries
    if "macos-certificate-truster.app" not in str(entry[0])
    and "macos-certificate-truster.app" not in str(entry[1])
]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="glass-engine",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="glass-engine",
)
