#!/usr/bin/env python3

"""Send keystrokes to a libvirt domain console.

Invariants:
- with --secret: input is read no-echo, stdin must be a tty, argv is not used
- without --secret: input is read with echo (input())
- with --edit: $EDITOR opens a temp file (preferred under /dev/shm); incompatible
  with positional text and with --secret; \\r\\n is normalized to \\n; \\n maps to Enter
- with --unsafe-argv: text is fully visible via /proc/<pid>/cmdline for the lifetime
  of the process; no wipe is attempted
- in --secret mode the effective libvirt URI (post-open) must be local
- harden_process runs before argument parsing to shrink the dumpable window
"""

import argparse
import ctypes
import ctypes.util
import getpass
import os
import re
import resource
import shlex
import subprocess
import sys
import tempfile
import time


SHIFT = "KEY_LEFTSHIFT"
ALTGR = "KEY_RIGHTALT"
PR_SET_DUMPABLE = 0x4
VIR_KEYCODE_SET_LINUX = 0x0
MCL_CURRENT = 0x1
MCL_FUTURE = 0x2

_LIBC = ctypes.CDLL(None)
_LIBC.free.argtypes = [ctypes.c_void_p]
_LIBC.free.restype = None

PUNCT_QWERTY = {
    " ": ["KEY_SPACE"],
    "-": ["KEY_MINUS"],
    "_": [SHIFT, "KEY_MINUS"],
    "=": ["KEY_EQUAL"],
    "+": [SHIFT, "KEY_EQUAL"],
    "[": ["KEY_LEFTBRACE"],
    "{": [SHIFT, "KEY_LEFTBRACE"],
    "]": ["KEY_RIGHTBRACE"],
    "}": [SHIFT, "KEY_RIGHTBRACE"],
    "\\": ["KEY_BACKSLASH"],
    "|": [SHIFT, "KEY_BACKSLASH"],
    ";": ["KEY_SEMICOLON"],
    ":": [SHIFT, "KEY_SEMICOLON"],
    "'": ["KEY_APOSTROPHE"],
    "\"": [SHIFT, "KEY_APOSTROPHE"],
    ",": ["KEY_COMMA"],
    "<": [SHIFT, "KEY_COMMA"],
    ".": ["KEY_DOT"],
    ">": [SHIFT, "KEY_DOT"],
    "/": ["KEY_SLASH"],
    "?": [SHIFT, "KEY_SLASH"],
    "`": ["KEY_GRAVE"],
    "~": [SHIFT, "KEY_GRAVE"],
    "!": [SHIFT, "KEY_1"],
    "@": [SHIFT, "KEY_2"],
    "#": [SHIFT, "KEY_3"],
    "$": [SHIFT, "KEY_4"],
    "%": [SHIFT, "KEY_5"],
    "^": [SHIFT, "KEY_6"],
    "&": [SHIFT, "KEY_7"],
    "*": [SHIFT, "KEY_8"],
    "(": [SHIFT, "KEY_9"],
    ")": [SHIFT, "KEY_0"],
}

LOWER_AZERTY = {
    "a": "KEY_Q",
    "z": "KEY_W",
    "e": "KEY_E",
    "r": "KEY_R",
    "t": "KEY_T",
    "y": "KEY_Y",
    "u": "KEY_U",
    "i": "KEY_I",
    "o": "KEY_O",
    "p": "KEY_P",
    "q": "KEY_A",
    "s": "KEY_S",
    "d": "KEY_D",
    "f": "KEY_F",
    "g": "KEY_G",
    "h": "KEY_H",
    "j": "KEY_J",
    "k": "KEY_K",
    "l": "KEY_L",
    "m": "KEY_SEMICOLON",
    "w": "KEY_Z",
    "x": "KEY_X",
    "c": "KEY_C",
    "v": "KEY_V",
    "b": "KEY_B",
    "n": "KEY_N",
}

UPPER_AZERTY = {ch.upper(): key for ch, key in LOWER_AZERTY.items()}

DIGIT_AZERTY = {
    "1": [SHIFT, "KEY_1"],
    "2": [SHIFT, "KEY_2"],
    "3": [SHIFT, "KEY_3"],
    "4": [SHIFT, "KEY_4"],
    "5": [SHIFT, "KEY_5"],
    "6": [SHIFT, "KEY_6"],
    "7": [SHIFT, "KEY_7"],
    "8": [SHIFT, "KEY_8"],
    "9": [SHIFT, "KEY_9"],
    "0": [SHIFT, "KEY_0"],
}

PUNCT_AZERTY = {
    " ": ["KEY_SPACE"],
    "&": ["KEY_1"],
    "é": ["KEY_2"],
    "\"": ["KEY_3"],
    "'": ["KEY_4"],
    "(": ["KEY_5"],
    "-": ["KEY_6"],
    "è": ["KEY_7"],
    "_": ["KEY_8"],
    "ç": ["KEY_9"],
    "à": ["KEY_0"],
    ")": ["KEY_MINUS"],
    "=": ["KEY_EQUAL"],
    "°": [SHIFT, "KEY_MINUS"],
    "+": [SHIFT, "KEY_EQUAL"],
    "^": ["KEY_LEFTBRACE"],
    "$": ["KEY_RIGHTBRACE"],
    "*": ["KEY_BACKSLASH"],
    "ù": ["KEY_APOSTROPHE"],
    ",": ["KEY_M"],
    "?": [SHIFT, "KEY_M"],
    ";": ["KEY_COMMA"],
    ".": [SHIFT, "KEY_COMMA"],
    ":": ["KEY_DOT"],
    "/": [SHIFT, "KEY_DOT"],
    "!": ["KEY_SLASH"],
    "@": [ALTGR, "KEY_0"],
    "#": [ALTGR, "KEY_3"],
    "{": [ALTGR, "KEY_4"],
    "[": [ALTGR, "KEY_5"],
    "|": [ALTGR, "KEY_6"],
    "`": [ALTGR, "KEY_7"],
    "\\": [ALTGR, "KEY_8"],
    "~": [ALTGR, "KEY_2"],
    "}": [ALTGR, "KEY_MINUS"],
    "]": [ALTGR, "KEY_EQUAL"],
}


def fail(msg: str) -> None:
    print(msg, file=sys.stderr)
    raise SystemExit(1)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser()
    p.add_argument("domain")
    p.add_argument("text", nargs="?")
    p.add_argument("-c", "--connect")
    p.add_argument("--secret", action="store_true")
    p.add_argument("--unsafe-argv", action="store_true")
    p.add_argument("--allow-plaintext-uri", action="store_true")
    p.add_argument("--edit", action="store_true")
    p.add_argument("--enter", action="store_true")
    p.add_argument("--layout", choices=["qwerty", "azerty"], default="qwerty")
    p.add_argument("--boot-wait", type=float, default=15.0)
    p.add_argument("--running-wait", type=float, default=0.0)
    p.add_argument("--key-delay", type=float, default=0.08)
    p.add_argument("--pre-key", action="append", default=[])
    return p.parse_args()


def harden_process() -> None:
    """Drop dumpability, zero core size, lock memory best-effort.

    Called as the first instruction of main, before parse_args, so the
    /proc/self/mem readable window is closed before argv handling.
    """
    resource.setrlimit(resource.RLIMIT_CORE, (0x0, 0x0))
    libc = ctypes.CDLL(None)
    libc.prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(PR_SET_DUMPABLE, 0x0, 0x0, 0x0, 0x0) != 0x0:
        fail("prctl set_dumpable failed")
    libc.mlockall.argtypes = [ctypes.c_int]
    libc.mlockall.restype = ctypes.c_int
    if libc.mlockall(MCL_CURRENT | MCL_FUTURE) != 0x0:
        print("warning: mlockall failed; secret may swap", file=sys.stderr)


def load_linux_keycodes() -> dict[str, int]:
    rx = re.compile(r"^\s*#define\s+(KEY_[A-Z0-9_]+)\s+((?:0x)?[0-9A-Fa-f]+)\b")
    for path in (
        "/usr/include/linux/input-event-codes.h",
        "/usr/include/linux/input.h",
    ):
        try:
            with open(path, encoding="ascii") as fd:
                keycodes: dict[str, int] = {}
                for line in fd:
                    ret = rx.match(line)
                    if ret is None:
                        continue
                    keycodes[ret.group(0x1)] = int(ret.group(0x2), 0x0)
                if keycodes:
                    return keycodes
        except FileNotFoundError:
            continue
    fail("linux input-event-codes.h not found")


def is_plaintext_uri(uri: str) -> bool:
    if "://" not in uri:
        return False
    scheme = uri.split("://", 0x1)[0x0]
    return "+tcp" in scheme


def is_local_uri(uri: str | None) -> bool:
    """True for None, schemeless paths, *+unix transports, or rest starting with /."""
    if uri is None:
        return True
    if "://" not in uri:
        return True
    scheme, rest = uri.split("://", 0x1)
    if "+unix" in scheme:
        return True
    return rest.startswith("/")


class LibvirtCtl:
    def __init__(
        self,
        uri: str | None,
        domain: str,
        pre_keys: list[str],
        *,
        secret: bool = False,
        allow_plaintext: bool = False,
    ):
        self.dom = None
        self.conn = None
        path = ctypes.util.find_library("virt") or "libvirt.so.0"
        self.lib = ctypes.CDLL(path)
        self._bind()
        try:
            uri_buf = None if uri is None else uri.encode()
            self.conn = self.lib.virConnectOpen(uri_buf)
            if not self.conn:
                fail("libvirt open failed")
            effective = self._effective_uri()
            if secret and not is_local_uri(effective):
                fail(f"--secret rejects non-local URI: {effective}")
            if (not allow_plaintext) and is_plaintext_uri(effective):
                fail(f"plaintext +tcp transport refused: {effective}; pass --allow-plaintext-uri")
            self.dom = self.lib.virDomainLookupByName(self.conn, domain.encode())
            if not self.dom:
                fail(f"unknown domain: {domain}")
            self.keycodes = load_linux_keycodes()
            for k in pre_keys:
                if k not in self.keycodes:
                    fail(f"unknown pre-key: {k}")
        except BaseException:
            self.close()
            raise

    def _effective_uri(self) -> str:
        ptr = self.lib.virConnectGetURI(self.conn)
        if not ptr:
            fail("virConnectGetURI failed")
        try:
            return ctypes.string_at(ptr).decode("utf-8")
        finally:
            _LIBC.free(ptr)

    def _bind(self) -> None:
        self.lib.virConnectOpen.argtypes = [ctypes.c_char_p]
        self.lib.virConnectOpen.restype = ctypes.c_void_p

        self.lib.virConnectClose.argtypes = [ctypes.c_void_p]
        self.lib.virConnectClose.restype = ctypes.c_int

        self.lib.virConnectGetURI.argtypes = [ctypes.c_void_p]
        self.lib.virConnectGetURI.restype = ctypes.c_void_p

        self.lib.virDomainLookupByName.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        self.lib.virDomainLookupByName.restype = ctypes.c_void_p

        self.lib.virDomainFree.argtypes = [ctypes.c_void_p]
        self.lib.virDomainFree.restype = ctypes.c_int

        self.lib.virDomainIsActive.argtypes = [ctypes.c_void_p]
        self.lib.virDomainIsActive.restype = ctypes.c_int

        self.lib.virDomainCreate.argtypes = [ctypes.c_void_p]
        self.lib.virDomainCreate.restype = ctypes.c_int

        self.lib.virDomainDestroy.argtypes = [ctypes.c_void_p]
        self.lib.virDomainDestroy.restype = ctypes.c_int

        self.lib.virDomainSendKey.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.c_int,
            ctypes.c_uint,
        ]
        self.lib.virDomainSendKey.restype = ctypes.c_int

    def close(self) -> None:
        if getattr(self, "dom", None):
            self.lib.virDomainFree(self.dom)
            self.dom = None
        if getattr(self, "conn", None):
            self.lib.virConnectClose(self.conn)
            self.conn = None

    def is_running(self) -> bool:
        ret = self.lib.virDomainIsActive(self.dom)
        if ret < 0x0:
            fail("libvirt isActive failed")
        return ret == 0x1

    def start(self) -> None:
        if self.lib.virDomainCreate(self.dom) < 0x0:
            fail("libvirt start failed")

    def destroy(self) -> None:
        if self.lib.virDomainDestroy(self.dom) < 0x0:
            fail("libvirt destroy failed")

    def send_keys(self, keys: list[str]) -> None:
        try:
            raw = [self.keycodes[key] for key in keys]
        except KeyError as exc:
            fail(f"unknown keycode name: {exc.args[0]}")
        arr = (ctypes.c_uint * len(raw))(*raw)
        if self.lib.virDomainSendKey(
            self.dom,
            VIR_KEYCODE_SET_LINUX,
            0x0,
            arr,
            len(raw),
            0x0,
        ) < 0x0:
            fail("libvirt sendKey failed")


def qwerty_keys(ch: str) -> list[str]:
    if "a" <= ch <= "z":
        return [f"KEY_{ch.upper()}"]
    if "A" <= ch <= "Z":
        return [SHIFT, f"KEY_{ch}"]
    if "0" <= ch <= "9":
        return [f"KEY_{ch}"]
    ret = PUNCT_QWERTY.get(ch)
    if ret is None:
        fail(f"unsupported character: {ch!r}")
    return ret


def azerty_keys(ch: str) -> list[str]:
    if ch in LOWER_AZERTY:
        return [LOWER_AZERTY[ch]]
    if ch in UPPER_AZERTY:
        return [SHIFT, UPPER_AZERTY[ch]]
    if ch in DIGIT_AZERTY:
        return DIGIT_AZERTY[ch]
    ret = PUNCT_AZERTY.get(ch)
    if ret is None:
        fail(f"unsupported character for azerty layout: {ch!r}")
    return ret


def char_keys(ch: str, layout: str) -> list[str]:
    if ch == "\n":
        return ["KEY_ENTER"]
    if layout == "azerty":
        return azerty_keys(ch)
    return qwerty_keys(ch)


def read_text(args: argparse.Namespace) -> bytearray:
    """Return the input as a bytearray so it can be wiped after use.

    --edit  : open $EDITOR on a temp file, return its content.
    --secret: prompt no-echo via getpass; require a tty.
    default : prompt with echo via input().
    Positional text requires --unsafe-argv.
    """
    if args.edit:
        return read_text_from_editor()
    if args.text is not None:
        if not args.unsafe_argv:
            fail("argv text disabled; omit text and use the prompt, or pass --unsafe-argv")
        return bytearray(args.text.encode("utf-8"))
    if args.secret:
        if not os.isatty(sys.stdin.fileno()):
            fail("stdin is not a tty; refusing to read secret")
        return bytearray(getpass.getpass("Text: ").encode("utf-8"))
    return bytearray(input("Text: ").encode("utf-8"))


def read_text_from_editor() -> bytearray:
    editor = os.environ.get("EDITOR", "vi")
    tmp_dir: str | None = "/dev/shm" if os.path.isdir("/dev/shm") else None
    if tmp_dir is None:
        print(
            "warning: /dev/shm unavailable; --edit content may hit disk",
            file=sys.stderr,
        )
    fd, path = tempfile.mkstemp(prefix="virsh_send_", suffix=".txt", dir=tmp_dir)
    os.close(fd)
    try:
        ret = subprocess.run(shlex.split(editor) + [path])
        if ret.returncode != 0x0:
            fail(f"editor exited with {ret.returncode}")
        with open(path, "rb") as f:
            data = bytearray(f.read().replace(b"\r\n", b"\n"))
        if not data.strip():
            fail("edit produced empty content")
        return data
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def send_text(
    ctl: LibvirtCtl,
    text: bytearray,
    pre_keys: list[str],
    key_delay: float,
    send_enter: bool,
    layout: str,
) -> None:
    s = text.decode("utf-8")
    for key in pre_keys:
        ctl.send_keys([key])
        time.sleep(key_delay)
    for ch in s:
        ctl.send_keys(char_keys(ch, layout))
        time.sleep(key_delay)
    if send_enter:
        ctl.send_keys(["KEY_ENTER"])


def main() -> int:
    harden_process()
    args = parse_args()

    if args.edit:
        if args.secret:
            fail("--edit incompatible with --secret")
        if args.text is not None:
            fail("--edit incompatible with positional text")

    if args.secret and args.unsafe_argv:
        fail("--unsafe-argv forbidden in secret mode")

    domain = args.domain
    text = read_text(args)
    if len(text) == 0x0:
        fail("empty text")

    ctl: LibvirtCtl | None = None
    try:
        ctl = LibvirtCtl(
            args.connect,
            domain,
            args.pre_key,
            secret=args.secret,
            allow_plaintext=args.allow_plaintext_uri,
        )

        cycle = 0x1
        while True:
            if not ctl.is_running():
                ctl.start()
                print(f"cycle {cycle}: started, wait {args.boot_wait:.2f}s")
                time.sleep(args.boot_wait)
            else:
                print(f"cycle {cycle}: running, wait {args.running_wait:.2f}s")
                time.sleep(args.running_wait)

            send_text(
                ctl,
                text,
                args.pre_key,
                args.key_delay,
                args.enter,
                args.layout,
            )
            print(f"cycle {cycle}: sent")

            ret = input("[r]esend [d]estroy+restart [q]uit: ").strip().lower()
            if ret in {"", "r", "resend"}:
                cycle += 0x1
                continue
            if ret in {"d", "destroy", "restart"}:
                if ctl.is_running():
                    ctl.destroy()
                cycle += 0x1
                continue
            if ret in {"q", "quit"}:
                return 0
            print("unknown action", file=sys.stderr)
    finally:
        if ctl is not None:
            ctl.close()
        for i in range(len(text)):
            text[i] = 0x0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
