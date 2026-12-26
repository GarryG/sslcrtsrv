# Platform-dependent default locations.
#
# POSIX: /etc/sslcrtsrv (config, keys) and /opt/sslcrtsrv (data).
# Windows (client only): %ProgramData%\sslcrtsrv and %ProgramData%\sslcrtsrv\data.

import os
import sys

IS_WINDOWS = sys.platform == "win32"


def config_dir(windows: bool = IS_WINDOWS) -> str:
    if windows:
        program_data = os.environ.get("ProgramData") or r"C:\ProgramData"
        return os.path.join(program_data, "sslcrtsrv")
    return "/etc/sslcrtsrv"


def data_dir(windows: bool = IS_WINDOWS) -> str:
    if windows:
        return os.path.join(config_dir(windows=True), "data")
    return "/opt/sslcrtsrv"


def default_client_config(windows: bool = IS_WINDOWS) -> str:
    return os.path.join(config_dir(windows), "client_config.json")
