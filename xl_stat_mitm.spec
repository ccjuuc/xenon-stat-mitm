# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec: Windows onedir (folder) bundle for xl_stat_mitm."""

from PyInstaller.utils.hooks import collect_all, collect_data_files

block_cipher = None

datas = [
    ("decode_xl_stat_mitm.py", "."),
    ("host_map.json", "."),
    ("env_map.json", "."),
    ("browser_args.json", "."),
    ("XunleiBrowser_test_browser_args.json", "."),
    ("XunleiBrowser_online_browser_args.json", "."),
    ("decode_rules.json", "."),
    ("response_rules.json", "."),
]
binaries = []
hiddenimports = []

# Critical for mitmproxy TLS upstream verify (bundled datas often drop this).
try:
    import certifi

    datas += collect_data_files("certifi")
    datas += [(certifi.where(), "certifi")]
    datas += [(certifi.where(), ".")]  # also as _MEIPASS/cacert.pem fallback
except Exception:
    pass

for pkg in (
    "certifi",
    "mitmproxy",
    "mitmproxy_rs",
    "aioquic",
    "cryptography",
    "OpenSSL",
    "brotli",
    "zstandard",
    "h2",
    "h11",
    "wsproto",
    "kaitaistruct",
    "ldap3",
    "msgpack",
    "publicsuffix2",
    "pyparsing",
    "ruamel.yaml",
    "tornado",
    "urwid",
    "asgiref",
    "flask",
    "blinker",
    "jinja2",
    "markupsafe",
    "werkzeug",
    "itsdangerous",
    "click",
):
    try:
        d, b, h = collect_all(pkg)
        datas += d
        binaries += b
        hiddenimports += h
    except Exception:
        pass

a = Analysis(
    ["xl_stat_mitm.py"],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="xl_stat_mitm",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="xl_stat_mitm",
)
