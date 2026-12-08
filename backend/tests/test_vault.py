import sqlite3
import stat
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr

from miniforge.correlation import new_correlation_id
from miniforge.errors import TokenCollisionError, TokenNotFoundError, VaultDecryptionError, VaultKeyError
from miniforge.phi.types import PHIType
from miniforge.phi.vault import TokenVault

VALUE = "Rosalind Pemberton"


def test_store_and_resolve_round_trip(vault) -> None:
    corr = new_correlation_id()
    vault.store(corr, "[[PATIENT_NAME_1]]", PHIType.PATIENT_NAME, VALUE)
    vault.store(corr, "[[PATIENT_NAME_1]]", PHIType.PATIENT_NAME, VALUE)  # idempotent
    assert vault.resolve(corr, "[[PATIENT_NAME_1]]") == (PHIType.PATIENT_NAME, VALUE)


def test_cross_document_access_impossible(vault) -> None:
    a, b = new_correlation_id(), new_correlation_id()
    vault.store(a, "[[PATIENT_NAME_1]]", PHIType.PATIENT_NAME, VALUE)
    with pytest.raises(TokenNotFoundError):
        vault.resolve(b, "[[PATIENT_NAME_1]]")


def test_row_copied_to_another_document_fails_integrity(vault) -> None:
    a, b = new_correlation_id(), new_correlation_id()
    vault.store(a, "[[PATIENT_NAME_1]]", PHIType.PATIENT_NAME, VALUE)
    conn = sqlite3.connect(vault.path)
    conn.execute("INSERT INTO tokens SELECT ?, token, phi_type, ciphertext, created_at FROM tokens", (b,))
    conn.commit()
    conn.close()
    with pytest.raises(VaultDecryptionError):
        vault.resolve(b, "[[PATIENT_NAME_1]]")


def test_token_collision_rejected(vault) -> None:
    corr = new_correlation_id()
    vault.store(corr, "[[ID_1]]", PHIType.ID, "AA-111")
    with pytest.raises(TokenCollisionError) as exc:
        vault.store(corr, "[[ID_1]]", PHIType.ID, "BB-222")
    assert "AA-111" not in str(exc.value) and "BB-222" not in str(exc.value)


def test_values_encrypted_at_rest(vault) -> None:
    vault.store(new_correlation_id(), "[[PATIENT_NAME_1]]", PHIType.PATIENT_NAME, VALUE)
    raw = vault.path.read_bytes()
    assert VALUE.encode() not in raw and b"Pemberton" not in raw


def test_file_permissions(vault) -> None:
    assert stat.S_IMODE(vault.path.stat().st_mode) == 0o600
    assert stat.S_IMODE(vault.path.parent.stat().st_mode) == 0o700


def test_wrong_key_cannot_decrypt(vault, tmp_path: Path) -> None:
    corr = new_correlation_id()
    vault.store(corr, "[[PATIENT_NAME_1]]", PHIType.PATIENT_NAME, VALUE)
    other = TokenVault(vault.path, SecretStr(Fernet.generate_key().decode()))
    with pytest.raises(VaultDecryptionError) as exc:
        other.resolve(corr, "[[PATIENT_NAME_1]]")
    assert VALUE not in str(exc.value)
    other.close()


@pytest.mark.parametrize("key", [None, SecretStr(""), SecretStr("   "), SecretStr("not-a-fernet-key"),
                                 SecretStr("A" * 44)])
def test_missing_or_malformed_key_never_falls_back(tmp_path: Path, key) -> None:
    path = tmp_path / "state" / "vault.db"
    with pytest.raises(VaultKeyError):
        TokenVault(path, key)
    assert not path.exists()  # nothing created with an unusable key


@pytest.mark.parametrize("corr, token", [("not-a-uuid", "[[ID_1]]"), (None, "[[ID_1]]"),
                                         ("VALID", "ID_1"), ("VALID", "[[ID_1]]; DROP TABLE tokens")])
def test_inputs_validated(vault, corr, token) -> None:
    corr = new_correlation_id() if corr == "VALID" else corr
    with pytest.raises(ValueError):
        vault.resolve(corr, token)


def test_revoke_destroys_only_one_document(vault) -> None:
    a, b = new_correlation_id(), new_correlation_id()
    vault.store(a, "[[ID_1]]", PHIType.ID, "AA-111")
    vault.store(b, "[[ID_1]]", PHIType.ID, "BB-222")
    assert vault.revoke(a) == 1
    with pytest.raises(TokenNotFoundError):
        vault.resolve(a, "[[ID_1]]")
    assert vault.resolve(b, "[[ID_1]]")[1] == "BB-222"


def test_repr_has_no_values(vault) -> None:
    vault.store(new_correlation_id(), "[[PATIENT_NAME_1]]", PHIType.PATIENT_NAME, VALUE)
    assert "Pemberton" not in repr(vault)
