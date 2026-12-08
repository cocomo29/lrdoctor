# Builds dist/lrdoctor.exe (single file, no Python needed on the target). Needs: pip install pyinstaller

from pathlib import Path

import PyInstaller.__main__

Root = Path(__file__).resolve().parent

PyInstaller.__main__.run([
    str(Root / "lrdoctor" / "__main__.py"),
    "--name", "lrdoctor",
    "--onefile",
    "--console",
    "--clean",
    "--noconfirm",
    "--paths", str(Root),
    "--icon", str(Root / "assets" / "lrdoctor.ico"),
    "--specpath", str(Root / "build"),
    "--workpath", str(Root / "build" / "work"),
    "--distpath", str(Root / "dist"),
])
