"""Streaming authenticated encryption for NODO backups (scrypt + AES-256-GCM)."""
from __future__ import annotations

import os
import struct
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .config import secure_private_file

MAGIC = b"NODOBKP1"
CHUNK = 1024 * 1024
MIN_PASSPHRASE = 12
PASSPHRASE_ENV = "NODO_BACKUP_PASSPHRASE"


class BackupCryptoError(RuntimeError):
    pass


def _key(passphrase: str, salt: bytes) -> AESGCM:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
        raise BackupCryptoError(f"La frase de cifrado necesita al menos {MIN_PASSPHRASE} caracteres.")
    return AESGCM(Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode("utf-8")))


def _private_partial(target: Path):
    partial = target.with_name(f".{target.name}.{uuid.uuid4().hex}.partial")
    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    return partial, os.fdopen(fd, "wb")


def _publish(partial: Path, target: Path) -> None:
    secure_private_file(partial)
    if target.exists() or target.is_symlink():
        raise BackupCryptoError(f"No se sobrescribe un archivo existente: {target.name}")
    os.replace(partial, target)


def encrypt_file(source: Path, target: Path, passphrase: str) -> Path:
    salt, prefix = os.urandom(16), os.urandom(4)
    cipher = _key(passphrase, salt)
    partial, output = _private_partial(Path(target))
    try:
        with output, Path(source).open("rb") as stream:
            output.write(MAGIC + salt + prefix)
            counter, block = 0, stream.read(CHUNK)
            while True:
                following = stream.read(CHUNK)
                final = b"\x01" if not following else b"\x00"
                sealed = cipher.encrypt(prefix + struct.pack(">Q", counter), block, MAGIC + final)
                output.write(final + struct.pack(">I", len(sealed)) + sealed)
                if not following:
                    break
                counter, block = counter + 1, following
            output.flush()
            os.fsync(output.fileno())
        _publish(partial, Path(target))
    finally:
        partial.unlink(missing_ok=True)
    return Path(target)


def decrypt_file(source: Path, target: Path, passphrase: str) -> Path:
    """Publish ``target`` only if every chunk, including the last one, authenticates."""
    partial, output = _private_partial(Path(target))
    try:
        with output, Path(source).open("rb") as stream:
            header = stream.read(len(MAGIC) + 20)
            if len(header) != len(MAGIC) + 20 or not header.startswith(MAGIC):
                raise BackupCryptoError("El archivo no es un backup cifrado de NODO.")
            salt, prefix = header[8:24], header[24:]
            cipher, counter = _key(passphrase, salt), 0
            while True:
                frame = stream.read(5)
                if len(frame) != 5:
                    raise BackupCryptoError("Backup cifrado truncado.")
                final, length = frame[:1], struct.unpack(">I", frame[1:])[0]
                if length > CHUNK + 16:
                    raise BackupCryptoError("Bloque cifrado fuera de límite.")
                try:
                    output.write(cipher.decrypt(prefix + struct.pack(">Q", counter), stream.read(length), MAGIC + final))
                except InvalidTag as exc:
                    raise BackupCryptoError("Frase incorrecta o backup alterado.") from exc
                if final == b"\x01":
                    if stream.read(1):
                        raise BackupCryptoError("Hay datos sobrantes después del último bloque.")
                    break
                counter += 1
        _publish(partial, Path(target))
    finally:
        partial.unlink(missing_ok=True)
    return Path(target)
