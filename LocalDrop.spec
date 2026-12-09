# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['app\\main.py'],
    pathex=['.'],
    binaries=[],
    datas=[('app/gui/desktop.html', 'app/gui'), ('app/gui/install.html', 'app/gui'), ('app/gui/glass.css', 'app/gui'), ('app/gui/code-slots.js', 'app/gui'), ('app/gui/glass-surface.js', 'app/gui'), ('app/gui/themes', 'app/gui/themes'), ('logo-localdrops.svg', '.'), ('app/phone/jsqr.js', 'app/phone'), ('svg-animazioni', 'svg-animazioni')],
    hiddenimports=['webview'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='LocalDrop',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon='logo-localdrops.ico',
)
