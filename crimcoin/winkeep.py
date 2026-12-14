"""Keep CRIM COIN at full speed on Windows, even when minimised.

WHY MINING STOPPED / SLOWED WHEN THE WINDOW WAS MINIMISED
----------------------------------------------------------
1. Console "QuickEdit" mode. Clicking inside a console window (which easily
   happens when minimising or restoring it) starts a text selection. While a
   selection is active, Windows FREEZES every program that writes to that
   console. The miner prints a status line every 10 seconds, so its main loop
   froze on that print: no new block templates, no block submissions. Mining
   looked stopped until a key was pressed.
   FIX: disable_quickedit() switches QuickEdit off for our console.

2. Windows 11 power throttling ("efficiency mode" / EcoQoS). When a window is
   minimised or in the background, especially on a laptop on battery, Windows
   runs its processes on slow efficiency settings, so the hashrate collapses.
   FIX: disable_power_throttling() opts the node, the miner and every hashing
   worker process out of execution-speed throttling.

3. Idle sleep. With no keyboard or mouse input, Windows puts the PC to sleep,
   which stops everything.
   FIX: keep_awake() tells Windows the system is busy while mining
   (the screen can still turn off; closing a laptop lid can still sleep it).

All functions are safe no-ops on Linux and macOS.
"""

import ctypes
import sys

IS_WINDOWS = sys.platform.startswith("win")

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
STD_INPUT_HANDLE = -10
ENABLE_QUICK_EDIT_MODE = 0x0040
ENABLE_EXTENDED_FLAGS = 0x0080
PROCESS_POWER_THROTTLING_INFO = 4           # PROCESS_INFORMATION_CLASS.ProcessPowerThrottling
THROTTLE_EXECUTION_SPEED = 0x1
THROTTLE_IGNORE_TIMER_RESOLUTION = 0x4


class _PowerThrottlingState(ctypes.Structure):
    _fields_ = [("Version", ctypes.c_ulong),
                ("ControlMask", ctypes.c_ulong),
                ("StateMask", ctypes.c_ulong)]


def _kernel32():
    return ctypes.WinDLL("kernel32", use_last_error=True)


def keep_awake(on: bool = True) -> bool:
    """Stop Windows idle-sleeping while mining. Call from the long-lived mining thread."""
    if not IS_WINDOWS:
        return False
    try:
        k = _kernel32()
        k.SetThreadExecutionState.restype = ctypes.c_uint32
        k.SetThreadExecutionState.argtypes = [ctypes.c_uint32]
        flags = ES_CONTINUOUS | (ES_SYSTEM_REQUIRED if on else 0)
        return bool(k.SetThreadExecutionState(flags))
    except Exception:
        return False


def disable_quickedit() -> bool:
    """Stop console text-selection from freezing the program."""
    if not IS_WINDOWS:
        return False
    try:
        k = _kernel32()
        k.GetStdHandle.restype = ctypes.c_void_p
        k.GetStdHandle.argtypes = [ctypes.c_ulong]
        k.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        k.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        h = k.GetStdHandle(ctypes.c_ulong(STD_INPUT_HANDLE).value)
        mode = ctypes.c_uint32()
        if not k.GetConsoleMode(h, ctypes.byref(mode)):
            return False
        new = (mode.value | ENABLE_EXTENDED_FLAGS) & ~ENABLE_QUICK_EDIT_MODE
        return bool(k.SetConsoleMode(h, new))
    except Exception:
        return False


def disable_power_throttling() -> bool:
    """Opt this process out of Windows 11 efficiency-mode throttling."""
    if not IS_WINDOWS:
        return False
    try:
        k = _kernel32()
        k.GetCurrentProcess.restype = ctypes.c_void_p
        k.SetProcessInformation.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                            ctypes.c_void_p, ctypes.c_ulong]
        state = _PowerThrottlingState(1, THROTTLE_EXECUTION_SPEED | THROTTLE_IGNORE_TIMER_RESOLUTION, 0)
        return bool(k.SetProcessInformation(k.GetCurrentProcess(), PROCESS_POWER_THROTTLING_INFO,
                                            ctypes.byref(state), ctypes.sizeof(state)))
    except Exception:
        return False


def harden_console_process():
    """Everything a console program (node or miner) should do at start-up."""
    return {"quickedit_off": disable_quickedit(), "throttling_off": disable_power_throttling()}
