from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_claude_gateway_auto_installs_cloudflared_when_missing() -> None:
    batch = (ROOT / "run_claude_mcp_gateway.bat").read_text(encoding="utf-8")
    assert "scripts\\install_cloudflared.ps1" in batch
    assert "where cloudflared" in batch
    assert "%LOCALAPPDATA%\\NODO\\bin\\cloudflared.exe" in batch
    assert "powershell -NoLogo -NoProfile -ExecutionPolicy Bypass" in batch
    assert '"%CLOUDFLARED_EXE%" tunnel --url http://127.0.0.1:8766' in batch


def test_installer_downloads_only_official_cloudflare_release_and_checks_hash() -> None:
    installer = (ROOT / "scripts" / "install_cloudflared.ps1").read_text(encoding="utf-8")
    assert "https://api.github.com/repos/cloudflare/cloudflared/releases/latest" in installer
    assert "releases/download/" in installer
    assert "cloudflare/cloudflared" in installer
    assert "cloudflared-windows-amd64.exe" in installer
    assert "cloudflared-windows-386.exe" in installer
    assert "Get-FileHash" in installer
    assert "-Algorithm SHA256" in installer
    assert "No se instalara el archivo" in installer or "No se instalara" in installer
    assert "LOCALAPPDATA" in installer


def test_installer_has_no_admin_or_persistent_path_requirement() -> None:
    installer = (ROOT / "scripts" / "install_cloudflared.ps1").read_text(encoding="utf-8").lower()
    assert "localappdata" in installer
    assert "runas" not in installer
    assert "setx path" not in installer


def test_installer_never_executes_the_unknown_download_extension() -> None:
    installer = (ROOT / "scripts" / "install_cloudflared.ps1").read_text(encoding="utf-8")
    assert "$temp = Join-Path $env:TEMP" in installer
    assert '"nodo-cloudflared-{0}.exe"' in installer
    assert "& $candidateExe --version" in installer
    assert "& $temp --version" not in installer
    assert "cloudflared.installing.exe" in installer
    assert "candidateExe" in installer


def test_installer_checks_hash_before_running_the_exe_candidate() -> None:
    installer = (ROOT / "scripts" / "install_cloudflared.ps1").read_text(encoding="utf-8")
    assert installer.index("if ($actualHash -ne $expectedHash)") < installer.index("$candidateExe = Join-Path")
    assert installer.index("if ($candidateHash -ne $expectedHash)") < installer.index("& $candidateExe --version")
    assert "Remove-Item -LiteralPath $candidateExe" in installer


def test_claude_gateway_prefers_persistent_named_tunnel_and_preserves_quick_fallback() -> None:
    batch = (ROOT / "run_claude_mcp_gateway.bat").read_text(encoding="utf-8")
    assert "stable-tunnel.json" in batch
    assert "tunnel --config" in batch
    assert "setup_claude_mcp_stable_tunnel.bat" in batch
    assert "tunnel --url http://127.0.0.1:8766" in batch
    setup = (ROOT / "setup_claude_mcp_stable_tunnel.bat").read_text(encoding="utf-8")
    assert "setup_cloudflare_named_tunnel.ps1" in setup
    script = (ROOT / "scripts" / "setup_cloudflare_named_tunnel.ps1").read_text(encoding="utf-8")
    assert "cloudflared tunnel login" in script
    assert "cloudflared tunnel create" in script
    assert "cloudflared tunnel route dns" in script
    assert "stable-tunnel.json" in script
    assert "http://127.0.0.1:8766" in script
    assert "credentials-file" in script


def test_stable_tunnel_config_only_routes_the_loopback_mcp_gateway() -> None:
    script = (ROOT / "scripts" / "setup_cloudflare_named_tunnel.ps1").read_text(encoding="utf-8")
    assert "service: http://127.0.0.1:8766" in script
    assert "http_status:404" in script
    assert "127.0.0.1:8765" not in script
    assert "config.yml" in script


def test_stable_tunnel_metadata_reader_validates_saved_host_and_credentials() -> None:
    reader = (ROOT / "scripts" / "read_stable_tunnel.ps1").read_text(encoding="utf-8")
    assert "stable-tunnel.json" in reader
    assert "credentials_path" in reader
    assert "tunnel_id" in reader
    assert "hostname" in reader
