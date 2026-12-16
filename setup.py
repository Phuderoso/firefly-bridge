"""Build hook: copy scripts/channel-* into the package so the wheel ships them.

``scripts/`` stays the source of truth. The copies in
``firefly_bridge/_channel_scripts/`` are build artifacts and are git-ignored.
"""

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parent
SCRIPTS = ("channel-gh", "channel-keygen", "channel-knock", "channel-call", "channel-keygen-smoke")


class BuildPyWithChannelScripts(build_py):
    def run(self):
        super().run()
        dest = Path(self.build_lib) / "firefly_bridge" / "_channel_scripts"
        dest.mkdir(parents=True, exist_ok=True)
        for name in SCRIPTS:
            shutil.copy2(ROOT / "scripts" / name, dest / name)


setup(cmdclass={"build_py": BuildPyWithChannelScripts})
