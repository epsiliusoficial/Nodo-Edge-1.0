from __future__ import annotations

from pathlib import Path

from scripts.secret_scan import scan_paths


def test_secret_with_example_digits_is_not_mistaken_for_placeholder(tmp_path: Path) -> None:
    root = tmp_path
    config = root / "service.ini"
    config.write_text("NODO_API_KEY=" + "sk-live-" + "1234567890-a-real-looking-secret-value\n", encoding="utf-8")

    findings = scan_paths([config], root)

    assert any("NODO_API_KEY" in item for item in findings)


def test_complete_placeholder_is_not_reported_as_real_credential(tmp_path: Path) -> None:
    root = tmp_path
    config = root / "service.ini"
    config.write_text("NODO_API_KEY=YOUR_API_KEY\nNODO_SMTP_PASSWORD=CHANGE_ME\n", encoding="utf-8")

    findings = scan_paths([config], root)

    assert findings == []


def test_opaque_provider_key_is_reported_even_if_it_contains_example_word(tmp_path: Path) -> None:
    root = tmp_path
    config = root / "notes.md"
    token = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz" + "0123456789" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    config.write_text(f"Example credential leaked: {token}\n", encoding="utf-8")

    findings = scan_paths([config], root)

    assert any("OpenAI API key" in item for item in findings)
