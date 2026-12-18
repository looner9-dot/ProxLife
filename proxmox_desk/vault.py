"""Сохранение паролей и токенов Proxmox в системном хранилище.

macOS: Keychain через /usr/bin/security.
Windows: Credential Manager (advapi32).
Linux: secret-tool, если он есть.
Если системного хранилища нет, секрет остаётся в connections.json с правами 600.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

SERVICE = "ProxLife"


class VaultError(Exception):
    pass


class MacVault:
    """Связка ключей macOS. Пароль не попадает в файл и в вывод команд."""

    kind = "macos-keychain"

    @staticmethod
    def available() -> bool:
        return sys.platform == "darwin" and bool(shutil.which("security"))

    def _run(self, args: list[str], *, stdin: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["security", *args],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=15,
        )

    def get(self, account: str) -> str | None:
        done = self._run(["find-generic-password", "-s", SERVICE, "-a", account, "-w"])
        if done.returncode != 0:
            return None
        return done.stdout.rstrip("\r\n")

    def set(self, account: str, secret: str) -> None:
        # -U обновляет существующую запись. Секрет передаётся через stdin (-w без значения),
        # чтобы не светиться в списке процессов.
        # security спрашивает пароль дважды, если значение не передано аргументом.
        done = self._run(
            ["add-generic-password", "-U", "-s", SERVICE, "-a", account, "-w"],
            stdin=secret + "\n" + secret + "\n",
        )
        if done.returncode != 0:
            raise VaultError(done.stderr.strip() or "keychain write failed")

    def delete(self, account: str) -> None:
        self._run(["delete-generic-password", "-s", SERVICE, "-a", account])


class WindowsVault:
    """Credential Manager Windows через ctypes. Без сторонних модулей."""

    kind = "windows-credential-manager"

    @staticmethod
    def available() -> bool:
        return sys.platform == "win32"

    def _advapi(self):
        import ctypes

        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        return ctypes, advapi

    def _target(self, account: str) -> str:
        return f"{SERVICE}:{account}"

    def get(self, account: str) -> str | None:
        import ctypes

        ctypes_mod, advapi = self._advapi()

        class CREDENTIAL(ctypes.Structure):
            _fields_ = [
                ("Flags", ctypes.c_uint32),
                ("Type", ctypes.c_uint32),
                ("TargetName", ctypes.c_wchar_p),
                ("Comment", ctypes.c_wchar_p),
                ("LastWritten", ctypes.c_uint64),
                ("CredentialBlobSize", ctypes.c_uint32),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_byte)),
                ("Persist", ctypes.c_uint32),
                ("AttributeCount", ctypes.c_uint32),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", ctypes.c_wchar_p),
                ("UserName", ctypes.c_wchar_p),
            ]

        advapi.CredReadW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.POINTER(CREDENTIAL))]
        advapi.CredReadW.restype = ctypes.c_bool
        advapi.CredFree.argtypes = [ctypes.c_void_p]
        pointer = ctypes.POINTER(CREDENTIAL)()
        if not advapi.CredReadW(self._target(account), 1, 0, ctypes.byref(pointer)):
            return None
        try:
            cred = pointer.contents
            raw = ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize)
            return raw.decode("utf-16-le")
        finally:
            advapi.CredFree(pointer)

    def set(self, account: str, secret: str) -> None:
        import ctypes

        _mod, advapi = self._advapi()

        class CREDENTIAL(ctypes.Structure):
            _fields_ = [
                ("Flags", ctypes.c_uint32),
                ("Type", ctypes.c_uint32),
                ("TargetName", ctypes.c_wchar_p),
                ("Comment", ctypes.c_wchar_p),
                ("LastWritten", ctypes.c_uint64),
                ("CredentialBlobSize", ctypes.c_uint32),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_byte)),
                ("Persist", ctypes.c_uint32),
                ("AttributeCount", ctypes.c_uint32),
                ("Attributes", ctypes.c_void_p),
                ("TargetAlias", ctypes.c_wchar_p),
                ("UserName", ctypes.c_wchar_p),
            ]

        advapi.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIAL), ctypes.c_uint32]
        advapi.CredWriteW.restype = ctypes.c_bool
        blob = secret.encode("utf-16-le")
        buffer = ctypes.create_string_buffer(blob, len(blob))
        cred = CREDENTIAL()
        cred.Type = 1
        cred.TargetName = self._target(account)
        cred.Comment = "ProxLife Proxmox login"
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte))
        cred.Persist = 2  # CRED_PERSIST_LOCAL_MACHINE
        cred.UserName = "proxlife"
        if not advapi.CredWriteW(ctypes.byref(cred), 0):
            raise VaultError("credential manager write failed")

    def delete(self, account: str) -> None:
        _mod, advapi = self._advapi()
        advapi.CredDeleteW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        advapi.CredDeleteW(self._target(account), 1, 0)


class SecretToolVault:
    kind = "linux-secret-tool"

    @staticmethod
    def available() -> bool:
        return sys.platform.startswith("linux") and bool(shutil.which("secret-tool"))

    def _run(self, args: list[str], *, stdin: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(["secret-tool", *args], input=stdin, capture_output=True, text=True, timeout=15)

    def get(self, account: str) -> str | None:
        done = self._run(["lookup", "service", SERVICE, "account", account])
        if done.returncode != 0:
            return None
        return done.stdout.rstrip("\r\n")

    def set(self, account: str, secret: str) -> None:
        done = self._run(
            ["store", "--label", "ProxLife", "service", SERVICE, "account", account],
            stdin=secret,
        )
        if done.returncode != 0:
            raise VaultError(done.stderr.strip() or "secret-tool write failed")

    def delete(self, account: str) -> None:
        self._run(["clear", "service", SERVICE, "account", account])


def default_vault():
    """Системное хранилище секретов или None, если его нет/выключено."""
    mode = (os.environ.get("PROXLIFE_VAULT") or "auto").strip().lower()
    if mode in ("off", "file", "none", "0"):
        return None
    if sys.platform == "darwin" and MacVault.available():
        return MacVault()
    if sys.platform == "win32":
        return WindowsVault()
    if SecretToolVault.available():
        return SecretToolVault()
    return None
