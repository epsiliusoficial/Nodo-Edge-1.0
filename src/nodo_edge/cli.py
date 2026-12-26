from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import zipfile
from pathlib import Path

import uvicorn

from .config import Settings
from . import __version__
from .connector_scaffold import create_connector_scaffold
from .plugins import ConnectorPackageInspector
from .signing import generate_keypair, revoke_trusted_key, sign_connector_package, trust_public_key
from .marketplace import ConnectorMarketplace
from .sandbox import OciSandbox, SandboxError
from .qa_sandbox import ProjectQASandbox
from .dev_workbench import DevelopmentWorkbench
from .mesh import MeshService, MeshError, mesh_https_transport
from .control_plane import build_heartbeat, generate_encrypted_node_identity, load_encrypted_node_identity
from .cloud_sync_client import CloudSyncPullClient, CloudSyncError, SnapshotRequired
from .agent_marketplace import AgentMarketplace, AgentMarketplaceError, sign_agent_card
from .agent_runtime import AgentRuntimeService, AgentBenchmarkService, AgentRuntimeError
from .cloud_recovery import CloudRecoveryManager, CloudRecoveryError
from .assurance import AssuranceService
from .continuity import ContinuityService, ContinuityError
from .changeguard import ChangeGuardService, ChangeGuardError, build_runtime_manifest
from .self_audit import SelfAuditService
from .storage import Store
from .connectors.mqtt import MQTTConnector
from .connectors.modbus_tcp import ModbusTCPConnector
from .simulator import DeviceSimulator
from .diagnostics import RuntimeDiagnostics
from .control_plane import ControlPlane
from .fleet_intelligence import FleetIntelligenceService
from .policy_engine import PolicyEngine
from .observability import ObservabilityService


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nodo-edge", description="NODO Edge local capability infrastructure")
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("serve", help="Start the local NODO API and dashboard")
    connector = subparsers.add_parser("connector", help="Create and inspect NODO connector packages")
    connector_sub = connector.add_subparsers(dest="connector_command", required=True)
    init = connector_sub.add_parser("init", help="Generate a read-only connector starter")
    init.add_argument("connector_id")
    init.add_argument("--name", default=None)
    init.add_argument("--path", default=None)
    init.add_argument("--force", action="store_true")
    inspect = connector_sub.add_parser("inspect", help="Inspect local connector packages without executing them")
    inspect.add_argument("--path", default=None)
    pin = connector_sub.add_parser("pin", help="Pin current package content hash for local change detection")
    pin.add_argument("connector_id")
    pin.add_argument("--path", default=None)
    sign = connector_sub.add_parser("sign", help="Sign a connector package using an Ed25519 publisher key")
    sign.add_argument("connector_id")
    sign.add_argument("--private-key", required=True)
    sign.add_argument("--public-key", required=True)
    sign.add_argument("--path", default=None)
    pack = connector_sub.add_parser("pack", help="Create a safe ZIP archive for marketplace import")
    pack.add_argument("connector_id")
    pack.add_argument("--path", default=None)
    pack.add_argument("--output", default=None)
    sbom = connector_sub.add_parser("sbom", help="Generate CycloneDX SBOM for a local package")
    sbom.add_argument("connector_id")
    sbom.add_argument("--path", default=None)

    marketplace = subparsers.add_parser("marketplace", help="Manage the local connector marketplace")
    market_sub = marketplace.add_subparsers(dest="market_command", required=True)
    market_sub.add_parser("list", help="List quarantine and catalog packages")
    market_import = market_sub.add_parser("import", help="Import a ZIP package into quarantine without executing it")
    market_import.add_argument("archive")
    market_promote = market_sub.add_parser("promote", help="Promote a signed trusted package into the local catalog")
    market_promote.add_argument("package_key")
    market_sbom = market_sub.add_parser("sbom", help="Generate CycloneDX SBOM for a marketplace package")
    market_sbom.add_argument("package_key")
    market_audit = market_sub.add_parser("audit", help="Audit exact-pinned dependencies against the local advisory feed")
    market_audit.add_argument("package_key")

    agent_market = subparsers.add_parser("agent-marketplace", help="Manage signed, declarative agent cards")
    agent_market_sub = agent_market.add_subparsers(dest="agent_market_command", required=True)
    agent_market_sub.add_parser("list", help="List agent cards in quarantine and local catalog")
    agent_import = agent_market_sub.add_parser("import", help="Import a signed JSON agent card into quarantine")
    agent_import.add_argument("card")
    agent_promote = agent_market_sub.add_parser("promote", help="Promote a trusted signed agent card to the local catalog")
    agent_promote.add_argument("package_key")
    agent_sign = agent_market_sub.add_parser("sign", help="Sign a declarative agent card JSON file")
    agent_sign.add_argument("card")
    agent_sign.add_argument("--private-key", required=True)
    agent_sign.add_argument("--output", default=None)

    agent_runtime = subparsers.add_parser("agent-runtime", help="Bind and execute signed agent adapters in the OCI sandbox")
    agent_runtime_sub = agent_runtime.add_subparsers(dest="agent_runtime_command", required=True)
    agent_runtime_sub.add_parser("status", help="Show sandbox-backed agent runtime bindings")
    agent_bind = agent_runtime_sub.add_parser("bind", help="Bind a promoted agent card to a trusted connector implementation")
    agent_bind.add_argument("agent_package_key")
    agent_bind.add_argument("connector_package_key")
    agent_run = agent_runtime_sub.add_parser("run", help="Execute an agent adapter inside the OCI sandbox")
    agent_run.add_argument("agent_package_key")
    agent_run.add_argument("--input-json", default="{}")
    agent_revoke = agent_runtime_sub.add_parser("revoke", help="Revoke an agent runtime binding")
    agent_revoke.add_argument("agent_package_key")
    agent_runs = agent_runtime_sub.add_parser("runs", help="List bounded agent runtime run metadata")
    agent_runs.add_argument("--agent-package-key", default=None)
    agent_runs.add_argument("--limit", type=int, default=50)
    agent_benchmark = agent_runtime_sub.add_parser("benchmark", help="Run deterministic JSON contract cases against a sandboxed agent")
    agent_benchmark.add_argument("agent_package_key")
    agent_benchmark.add_argument("--cases", required=True, help="JSON file containing up to 20 {case_id,input,expected} objects")
    agent_compare = agent_runtime_sub.add_parser("compare", help="Compare two runs of the same benchmark suite")
    agent_compare.add_argument("first_id")
    agent_compare.add_argument("second_id")

    identity = subparsers.add_parser("identity", help="Manage NODO connector publisher identities")
    identity_sub = identity.add_subparsers(dest="identity_command", required=True)
    keygen = identity_sub.add_parser("keygen", help="Generate an Ed25519 publisher keypair")
    keygen.add_argument("--private-key", default="publisher-ed25519-private.pem")
    keygen.add_argument("--public-key", default="publisher-ed25519-public.pem")
    trust = identity_sub.add_parser("trust", help="Trust a publisher public key locally")
    trust.add_argument("public_key")
    trust.add_argument("--trusted-dir", default=None)
    revoke = identity_sub.add_parser("revoke", help="Revoke a locally trusted publisher key")
    revoke.add_argument("key_id")
    revoke.add_argument("--reason", default="", help="Why the key is no longer trusted")
    revoke.add_argument("--trusted-dir", default=None)

    sandbox = subparsers.add_parser("sandbox", help="Manage the isolated OCI connector runtime")
    sandbox_sub = sandbox.add_subparsers(dest="sandbox_command", required=True)
    sandbox_sub.add_parser("status", help="Show real OCI sandbox availability")
    sandbox_sub.add_parser("build", help="Build the local connector sandbox image")
    sandbox_run = sandbox_sub.add_parser("run", help="Run a signed catalog connector in the OCI sandbox")
    sandbox_run.add_argument("package_key")
    sandbox_run.add_argument("--input-json", default="{}", help="JSON object supplied to handle(input)")

    cloud = subparsers.add_parser("cloud", help="Manage this node's identity for the local NODO Control Plane")
    cloud_sub = cloud.add_subparsers(dest="cloud_command", required=True)
    cloud_identity = cloud_sub.add_parser("identity", help="Generate a node identity and save its private key locally")
    cloud_identity.add_argument("--output", default="data/node-identity.json")
    cloud_heartbeat = cloud_sub.add_parser("heartbeat", help="Create a signed heartbeat JSON file; does not send it")
    cloud_heartbeat.add_argument("--identity", required=True, help="Node identity JSON created by cloud identity")
    cloud_heartbeat.add_argument("--seq", required=True, type=int, help="Strictly increasing sequence number")
    cloud_heartbeat.add_argument("--software-version", required=True)
    cloud_heartbeat.add_argument("--capabilities", default="telemetry.read", help="Comma-separated safe capability identifiers")
    cloud_heartbeat.add_argument("--status", choices=["healthy", "degraded"], default="healthy")
    cloud_heartbeat.add_argument("--config-version", type=int, default=0)
    cloud_heartbeat.add_argument("--output", required=True)
    cloud_sync_pull = cloud_sub.add_parser("sync-pull", help="Pull sanitized Control Plane changes into a local SQLite replica")
    cloud_sync_pull.add_argument("--url", required=True, help="Control Plane base URL; HTTPS required outside loopback")
    cloud_sync_pull.add_argument("--db", default="data/cloud-sync-replica.db", help="Local replica SQLite database")
    cloud_sync_pull.add_argument("--token-env", default="NODO_CLOUD_SYNC_TOKEN", help="Environment variable holding the read-only bearer token")
    cloud_sync_pull.add_argument("--org-id", default=None)
    cloud_sync_pull.add_argument("--site-id", default=None)
    cloud_sync_pull.add_argument("--limit", type=int, default=100)
    cloud_sync_pull.add_argument("--max-pages", type=int, default=10)
    cloud_backup = cloud_sub.add_parser("backup", help="Create, verify, list or restore local Cloud Sync replica backups")
    cloud_backup_sub = cloud_backup.add_subparsers(dest="cloud_backup_command", required=True)
    backup_create = cloud_backup_sub.add_parser("create", help="Create an atomic SQLite backup with a SHA-256 manifest")
    backup_create.add_argument("--db", default="data/cloud-sync-replica.db")
    backup_create.add_argument("--directory", default="data/cloud-backups")
    backup_create.add_argument("--keep", type=int, default=10)
    backup_list = cloud_backup_sub.add_parser("list", help="List and verify local replica backups")
    backup_list.add_argument("--db", default="data/cloud-sync-replica.db")
    backup_list.add_argument("--directory", default="data/cloud-backups")
    backup_verify = cloud_backup_sub.add_parser("verify", help="Verify a backup manifest, hash and SQLite integrity")
    backup_verify.add_argument("backup_file")
    backup_verify.add_argument("--db", default="data/cloud-sync-replica.db")
    backup_restore = cloud_backup_sub.add_parser("restore", help="Restore a verified backup; stop NODO before running")
    backup_restore.add_argument("backup_file")
    backup_restore.add_argument("--db", default="data/cloud-sync-replica.db")
    backup_restore.add_argument("--org-id", default=None)
    backup_restore.add_argument("--site-id", default=None)

    continuity = subparsers.add_parser("continuity", help="Create, verify or restore encrypted whole-node recovery points")
    continuity_sub = continuity.add_subparsers(dest="continuity_command", required=True)
    continuity_backup = continuity_sub.add_parser("backup", help="Create a full encrypted backup of the local NODO data directory")
    continuity_backup.add_argument("--output", default=None, help="Output .nodo-backup path (default: backups/NODO_Edge_<UTC timestamp>.nodo-backup)")
    continuity_backup.add_argument("--passphrase-env", default="NODO_BACKUP_PASSPHRASE", help="Environment variable containing the encryption passphrase")
    continuity_verify = continuity_sub.add_parser("verify", help="Decrypt and verify every file and SQLite database without restoring")
    continuity_verify.add_argument("backup_file")
    continuity_verify.add_argument("--passphrase-env", default="NODO_BACKUP_PASSPHRASE")
    continuity_restore = continuity_sub.add_parser("restore", help="Replace the data directory from a verified encrypted backup; NODO must be stopped")
    continuity_restore.add_argument("backup_file")
    continuity_restore.add_argument("--passphrase-env", default="NODO_BACKUP_PASSPHRASE")
    continuity_restore.add_argument("--yes", action="store_true", help="Confirm destructive replacement without an interactive prompt")

    self_audit = subparsers.add_parser("self-audit", help="Inspect local NODO dependencies, data permissions and SQLite integrity without modifying files")
    self_audit.add_argument("--max-files", type=int, default=1500)
    self_audit.add_argument("--max-entries", type=int, default=6000, help="Maximum files, directories and links to enumerate (100-40000)")

    assurance = subparsers.add_parser("assurance", help="Run NODO Assurance and verify its hash-linked report history")
    assurance.add_argument("--history", action="store_true", help="List recent report summaries instead of running a new report")
    assurance.add_argument("--verify-chain", action="store_true", help="Verify the local report hash chain")
    assurance.add_argument("--limit", type=int, choices=range(1, 101), default=10, help="Number of history items to list (1-100)")

    changeguard = subparsers.add_parser("changeguard", help="Capture sanitized configuration baselines and inspect drift")
    changeguard_sub = changeguard.add_subparsers(dest="changeguard_command", required=True)
    cg_capture = changeguard_sub.add_parser("capture", help="Save a sanitized runtime-configuration baseline")
    cg_capture.add_argument("--label", default="runtime-config")
    cg_list = changeguard_sub.add_parser("list", help="List recent configuration baselines")
    cg_list.add_argument("--limit", type=int, choices=range(1, 101), default=20)
    cg_compare = changeguard_sub.add_parser("compare", help="Compare two baselines without revealing raw values")
    cg_compare.add_argument("base_id")
    cg_compare.add_argument("target_id")
    changeguard_sub.add_parser("verify", help="Verify the snapshot hash chain")

    mesh = subparsers.add_parser("mesh", help="Manage signed NODO node-to-node exchange")
    mesh_sub = mesh.add_subparsers(dest="mesh_command", required=True)
    mesh_sub.add_parser("init", help="Create this node's encrypted Ed25519 identity")
    mesh_sub.add_parser("public-key", help="Display this node's public identity for peer enrollment")
    mesh_message = mesh_sub.add_parser("create-message", help="Create a signed telemetry.snapshot envelope")
    mesh_message.add_argument("--recipient", required=True)
    mesh_message.add_argument("--payload", required=True, help="Path to telemetry snapshot JSON")
    mesh_message.add_argument("--output", required=True)
    mesh_send = mesh_sub.add_parser("send", help="Send a signed envelope immediately to a remote HTTPS NODO inbox")
    mesh_send.add_argument("--url", required=True)
    mesh_send.add_argument("--message", required=True)
    mesh_sync = mesh_sub.add_parser("sync", help="Manage offline store-and-forward Mesh delivery")
    mesh_sync_sub = mesh_sync.add_subparsers(dest="mesh_sync_command", required=True)
    mesh_sync_sub.add_parser("status", help="Show the persistent Mesh outbox")
    mesh_enqueue = mesh_sync_sub.add_parser("enqueue", help="Queue an already-signed envelope for delayed HTTPS delivery")
    mesh_enqueue.add_argument("--url", required=True)
    mesh_enqueue.add_argument("--message", required=True)
    mesh_push = mesh_sync_sub.add_parser("push", help="Deliver due messages with retry and backoff")
    mesh_push.add_argument("--limit", type=int, default=10)
    qa_sandbox = subparsers.add_parser("qa-sandbox", help="Build and run Python project tests in an isolated OCI container")
    qa_sub = qa_sandbox.add_subparsers(dest="qa_sandbox_command", required=True)
    qa_sub.add_parser("status", help="Show the attested project QA sandbox status")
    qa_sub.add_parser("build", help="Build and attest the isolated QA image (requires a pinned base image digest)")
    qa_run = qa_sub.add_parser("run", help="Run a project's tests/ or qa/tests/ suite in the OCI sandbox")
    qa_run.add_argument("project_id")
    qa_run.add_argument("--target", choices=("tests", "qa/tests"), default="tests")

    return parser


def main() -> None:
    parser = _parser()
    args = parser.parse_args()
    if args.command == "continuity":
        settings = Settings.load()
        manager = ContinuityService(settings.data_dir)
        passphrase = os.getenv(args.passphrase_env, "")
        if not passphrase:
            passphrase = getpass.getpass("Contraseña de cifrado (mínimo 12 caracteres): ")
            if args.continuity_command == "backup":
                confirmation = getpass.getpass("Repetí la contraseña: ")
                if passphrase != confirmation:
                    raise SystemExit("Las contraseñas no coinciden.")
        try:
            if args.continuity_command == "backup":
                output = Path(args.output) if args.output else Path("backups") / ("NODO_Edge_" + __import__("time").strftime("%Y%m%dT%H%M%SZ", __import__("time").gmtime()) + ".nodo-backup")
                result = manager.create(output, passphrase)
            elif args.continuity_command == "verify":
                result = manager.verify(Path(args.backup_file), passphrase)
            else:
                if not args.yes:
                    confirmation = input("Esto reemplazará el directorio de datos actual. Escribí RESTAURAR para continuar: ").strip()
                    if confirmation != "RESTAURAR":
                        raise SystemExit("Restauración cancelada.")
                result = manager.restore(Path(args.backup_file), passphrase)
        except (ContinuityError, OSError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.continuity_command == "backup":
            print("Guardá la contraseña fuera del equipo respaldado: sin ella el backup no puede recuperarse.")
            print("Para consistencia entre todas las bases, detené NODO antes de crear el backup.")
        return
    if args.command == "self-audit":
        settings = Settings.load()
        project_root = Path(__file__).resolve().parents[2]
        try:
            result = SelfAuditService(project_root, settings.data_dir, max_files=args.max_files, max_entries=args.max_entries).report()
        except (OSError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        print("Self-Audit es de solo lectura: no corrige permisos ni ejecuta comandos.", file=sys.stderr)
        return
    if args.command == "assurance":
        if args.history and args.verify_chain:
            parser.error("--history and --verify-chain cannot be used together")
        settings = Settings.load()
        data_dir = settings.data_dir
        data_dir.mkdir(parents=True, exist_ok=True)
        store = Store(data_dir / "nodo.db")
        mqtt = MQTTConnector(store)
        modbus = ModbusTCPConnector(data_dir / "modbus-devices.json", store)
        diagnostics = RuntimeDiagnostics(store, data_dir, mqtt, DeviceSimulator(store), modbus)
        connector_marketplace = ConnectorMarketplace(data_dir, data_dir / "trusted_publishers")
        agent_marketplace = AgentMarketplace(data_dir / "agent-marketplace.db", data_dir / "trusted_publishers")
        sandbox = OciSandbox(connector_marketplace)
        agent_runtime = AgentRuntimeService(data_dir / "agent-runtime.db", agent_marketplace, sandbox)
        mesh = MeshService(data_dir)
        control_plane = ControlPlane(data_dir / "control-plane.db")
        fleet = FleetIntelligenceService(control_plane)
        governance_db = data_dir / "governance.db"
        policy_engine = PolicyEngine(governance_db, set())
        observability = ObservabilityService(governance_db)
        assurance_service = AssuranceService(
            data_dir / "assurance.db", diagnostics=diagnostics, store=store, sandbox=sandbox,
            connector_marketplace=connector_marketplace, agent_marketplace=agent_marketplace,
            agent_runtime=agent_runtime, mesh=mesh, fleet_intelligence=fleet,
            policy_engine=policy_engine, observability=observability, orchestrator=None,
        )
        if args.verify_chain:
            result = assurance_service.verify_history()
        elif args.history:
            result = {"reports": assurance_service.history(args.limit), "integrity": assurance_service.verify_history()}
        else:
            result = assurance_service.run()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command == "changeguard":
        settings = Settings.load()
        service = ChangeGuardService(settings.data_dir / "changeguard.db")
        try:
            if args.changeguard_command == "capture":
                result = service.create_snapshot(build_runtime_manifest(settings, __version__), label=args.label, created_by="local-cli")
            elif args.changeguard_command == "list":
                result = {"snapshots": service.list_snapshots(args.limit)}
            elif args.changeguard_command == "compare":
                result = service.compare(args.base_id, args.target_id)
            else:
                result = service.verify_history()
        except (ChangeGuardError, OSError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        print("ChangeGuard no muestra valores sensibles en las diferencias y no aplica cambios.")
        return
    if args.command == "agent-marketplace":
        settings = Settings.load()
        manager = AgentMarketplace(settings.data_dir / "agent-marketplace.db", settings.data_dir / "trusted_publishers")
        try:
            if args.agent_market_command == "list":
                result = manager.list_cards()
            elif args.agent_market_command == "import":
                path = Path(args.card)
                if path.stat().st_size > 64 * 1024:
                    raise AgentMarketplaceError("Agent card exceeds the 64 KiB limit.")
                result = manager.import_card(path.read_bytes())
            elif args.agent_market_command == "promote":
                result = manager.promote(args.package_key)
            else:
                source = Path(args.card)
                if source.stat().st_size > 64 * 1024:
                    raise AgentMarketplaceError("Agent card exceeds the 64 KiB limit.")
                card = json.loads(source.read_text(encoding="utf-8"))
                passphrase = getpass.getpass("Clave del publicador (vacía si la clave no está cifrada): ")
                signed = sign_agent_card(card, Path(args.private_key), passphrase.encode("utf-8") if passphrase else None)
                output = Path(args.output) if args.output else source.with_name(source.stem + ".signed.json")
                if output.exists():
                    raise FileExistsError("Output agent card already exists; choose a new path.")
                output.parent.mkdir(parents=True, exist_ok=True)
                descriptor = os.open(str(output), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    json.dump(signed, handle, ensure_ascii=False, indent=2)
                    handle.write("\n")
                result = {"signed": True, "output": str(output), "agent_id": signed["id"], "version": signed["version"], "execution_enabled": False}
        except (OSError, ValueError, TypeError, json.JSONDecodeError, AgentMarketplaceError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        print("NODO Agent Marketplace distribuye fichas declarativas firmadas; no ejecuta agentes ni se conecta a sus endpoints.")
        return
    if args.command == "agent-runtime":
        settings = Settings.load()
        agent_cards = AgentMarketplace(settings.data_dir / "agent-marketplace.db", settings.data_dir / "trusted_publishers")
        connector_market = ConnectorMarketplace(settings.data_dir, settings.data_dir / "trusted_publishers")
        sandbox_exec = OciSandbox(connector_market)
        runtime_service = AgentRuntimeService(settings.data_dir / "agent-runtime.db", agent_cards, sandbox_exec)
        benchmark_service = AgentBenchmarkService(settings.data_dir / "agent-benchmarks.db", runtime_service)
        try:
            if args.agent_runtime_command == "status":
                result = runtime_service.list_bindings()
            elif args.agent_runtime_command == "bind":
                result = runtime_service.bind(args.agent_package_key, args.connector_package_key, "local-cli-admin")
            elif args.agent_runtime_command == "run":
                payload = json.loads(args.input_json)
                result = runtime_service.run(args.agent_package_key, payload)
            elif args.agent_runtime_command == "revoke":
                result = {"revoked": runtime_service.revoke(args.agent_package_key), "agent_package_key": args.agent_package_key}
            elif args.agent_runtime_command == "runs":
                result = {"runs": runtime_service.list_runs(args.agent_package_key, args.limit)}
            elif args.agent_runtime_command == "benchmark":
                cases_path = Path(args.cases).expanduser()
                if cases_path.is_symlink() or not cases_path.is_file() or cases_path.stat().st_size > 512 * 1024:
                    raise AgentRuntimeError("Benchmark cases must be a regular non-symlink JSON file no larger than 512 KiB.")
                cases = json.loads(cases_path.read_text(encoding="utf-8"))
                result = benchmark_service.run(args.agent_package_key, cases)
            else:
                result = benchmark_service.compare(args.first_id, args.second_id)
        except (OSError, ValueError, TypeError, json.JSONDecodeError, AgentRuntimeError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.agent_runtime_command in {"bind", "run", "benchmark"}:
            print("El runtime solo ejecuta implementaciones firmadas dentro del OCI Sandbox atestado; no lanza un LLM ni accede a la red.")
        return
    if args.command == "identity":
        settings = Settings.load()
        if args.identity_command == "keygen":
            password = getpass.getpass("Clave de cifrado para la clave privada (mínimo 12 caracteres): ").encode("utf-8")
            confirmation = getpass.getpass("Repetí la clave: ").encode("utf-8")
            if password != confirmation:
                raise SystemExit("Las claves no coinciden.")
            try:
                result = generate_keypair(Path(args.private_key), Path(args.public_key), password)
            except (ValueError, FileExistsError) as exc:
                raise SystemExit(str(exc)) from exc
            print(json.dumps(result, ensure_ascii=False, indent=2))
            print("Guardá la clave privada fuera del proyecto y mantené una copia de recuperación segura.")
            return
        if args.identity_command == "trust":
            trusted_dir = Path(args.trusted_dir) if args.trusted_dir else settings.data_dir / "trusted_publishers"
            try:
                result = trust_public_key(Path(args.public_key), trusted_dir)
            except (OSError, ValueError, TypeError) as exc:
                raise SystemExit(str(exc)) from exc
            print(json.dumps(result, ensure_ascii=False, indent=2))
            print("Confiar en una clave autentica al publicador; no certifica que su código sea seguro.")
            return
        if args.identity_command == "revoke":
            trusted_dir = Path(args.trusted_dir) if args.trusted_dir else settings.data_dir / "trusted_publishers"
            try:
                result = revoke_trusted_key(args.key_id, trusted_dir, args.reason)
            except (OSError, ValueError) as exc:
                raise SystemExit(str(exc)) from exc
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return
    if args.command == "sandbox":
        settings = Settings.load()
        manager = ConnectorMarketplace(settings.data_dir, settings.data_dir / "trusted_publishers")
        executor = OciSandbox(manager)
        try:
            if args.sandbox_command == "status":
                result = executor.status()
            elif args.sandbox_command == "build":
                result = executor.build_image()
            else:
                payload = json.loads(args.input_json)
                if not isinstance(payload, dict):
                    raise ValueError("--input-json must be a JSON object.")
                result = executor.run_package(args.package_key, payload)
        except (OSError, ValueError, SandboxError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command == "qa-sandbox":
        settings = Settings.load()
        service = ProjectQASandbox(DevelopmentWorkbench().root, settings.data_dir)
        try:
            if args.qa_sandbox_command == "status":
                result = service.status()
            elif args.qa_sandbox_command == "build":
                result = service.build_image()
            else:
                result = service.run_pytest(args.project_id, target=args.target)
        except (OSError, ValueError, SandboxError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command == "cloud":
        try:
            if args.cloud_command == "backup":
                if args.cloud_backup_command == "create":
                    result = CloudRecoveryManager(Path(args.db)).create(Path(args.directory), args.keep)
                elif args.cloud_backup_command == "list":
                    result = {"backups": CloudRecoveryManager(Path(args.db)).list_backups(Path(args.directory))}
                elif args.cloud_backup_command == "verify":
                    result = CloudRecoveryManager(Path(args.db)).verify(Path(args.backup_file))
                else:
                    result = CloudRecoveryManager(Path(args.db)).restore(Path(args.backup_file), Path(args.db), args.org_id, args.site_id)
                print(json.dumps(result, ensure_ascii=False, indent=2))
                if args.cloud_backup_command == "restore":
                    print("Detené el servicio NODO antes de restaurar y reinicialo después.")
                return
            if args.cloud_command == "sync-pull":
                token = os.getenv(args.token_env, "").strip()
                if not token:
                    token = getpass.getpass("Token de solo lectura del Control Plane remoto: ")
                client = CloudSyncPullClient(Path(args.db).expanduser().resolve())
                result = client.pull(
                    args.url, token, org_id=args.org_id, site_id=args.site_id,
                    limit=args.limit, max_pages=args.max_pages,
                )
                print(json.dumps(result, ensure_ascii=False, indent=2))
                print("La réplica contiene solo eventos declarativos; no ejecuta comandos ni aplica configuraciones remotas.")
                return
            if args.cloud_command == "identity":
                output = Path(args.output).expanduser().resolve()
                output.parent.mkdir(parents=True, exist_ok=True)
                if output.exists():
                    raise FileExistsError("Node identity file already exists; it will not be overwritten.")
                passphrase = getpass.getpass("Clave para cifrar la identidad del nodo (mínimo 12 caracteres): ")
                confirmation = getpass.getpass("Repetí la clave: ")
                if passphrase != confirmation:
                    raise ValueError("Las claves no coinciden.")
                result = generate_encrypted_node_identity(passphrase)
                payload = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
                descriptor = os.open(str(output), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(payload)
                try:
                    output.chmod(0o600)
                except OSError:
                    pass
                print(json.dumps({"node_id": result["node_id"], "public_key_b64": result["public_key_b64"], "identity_file": str(output), "private_key_encrypted_at_rest": True}, ensure_ascii=False, indent=2))
                print("La clave privada está cifrada en el archivo. Guardá la contraseña por separado; nunca la envíes al Control Plane.")
                return
            identity_path = Path(args.identity).expanduser().resolve()
            if identity_path.stat().st_size > 4096:
                raise ValueError("Node identity file exceeds 4 KiB.")
            identity = json.loads(identity_path.read_text(encoding="utf-8"))
            if not isinstance(identity, dict) or not isinstance(identity.get("node_id"), str):
                raise ValueError("Node identity file is invalid.")
            passphrase = getpass.getpass("Clave de cifrado de la identidad del nodo: ")
            private_key_b64 = load_encrypted_node_identity(identity, passphrase)
            capabilities = [item.strip() for item in args.capabilities.split(",") if item.strip()]
            if len(capabilities) > 64:
                raise ValueError("At most 64 capabilities are permitted.")
            envelope = build_heartbeat(
                private_key_b64, identity["node_id"], args.seq,
                args.software_version, capabilities, status=args.status,
                health={"status": args.status, "checks": []}, config_version=args.config_version,
            )
            output = Path(args.output).expanduser().resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(envelope, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            try:
                output.chmod(0o600)
            except OSError:
                pass
            print(json.dumps({"node_id": envelope["node_id"], "seq": envelope["seq"], "signed": True, "output": str(output), "sent": False}, ensure_ascii=False, indent=2))
            print("El heartbeat está firmado, pero todavía no fue enviado. Usá HTTPS con certificado verificado para publicarlo en /api/cloud/heartbeat.")
            return
        except SnapshotRequired as exc:
            raise SystemExit(f"Snapshot completo requerido: {exc}") from exc
        except (OSError, ValueError, TypeError, KeyError, CloudSyncError, CloudRecoveryError) as exc:
            raise SystemExit(str(exc)) from exc
    if args.command == "mesh":
        settings = Settings.load()
        mesh_service = MeshService(settings.data_dir)
        try:
            if args.mesh_command == "init":
                password = getpass.getpass("Clave para cifrar la identidad Mesh (mínimo 12 caracteres): ").encode("utf-8")
                confirmation = getpass.getpass("Repetí la clave: ").encode("utf-8")
                if password != confirmation:
                    raise MeshError("Las claves no coinciden.")
                result = mesh_service.init_identity(password)
                print("Identidad creada. Guardá la clave cifrada y la contraseña en lugares separados.")
            elif args.mesh_command == "public-key":
                result = mesh_service.public_identity()
            elif args.mesh_command == "sync":
                if args.mesh_sync_command == "status":
                    result = {"status": mesh_service.status(), "outbox": mesh_service.list_outbox(100)}
                elif args.mesh_sync_command == "enqueue":
                    message_path = Path(args.message).resolve()
                    if message_path.stat().st_size > 20 * 1024:
                        raise MeshError("Mesh message file exceeds 20 KiB.")
                    envelope = json.loads(message_path.read_text(encoding="utf-8"))
                    result = mesh_service.enqueue_message(envelope, args.url)
                else:
                    result = mesh_service.send_outbox(mesh_https_transport, args.limit)
            elif args.mesh_command == "create-message":
                payload_path = Path(args.payload)
                if payload_path.stat().st_size > 16 * 1024:
                    raise MeshError("Mesh payload file exceeds 16 KiB.")
                payload = json.loads(payload_path.read_text(encoding="utf-8"))
                password = getpass.getpass("Clave de identidad Mesh: ").encode("utf-8")
                result = mesh_service.create_envelope(args.recipient, "telemetry.snapshot", payload, password)
                output = Path(args.output).expanduser().resolve()
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                result = {"message_id": result["message_id"], "output": str(output), "signed": True}
            else:
                # Preserve the legacy one-shot command, but route it through the same
                # signature, peer allow-list, durable outbox, HTTPS and lease checks.
                message_path = Path(args.message).resolve()
                if message_path.stat().st_size > 20 * 1024:
                    raise MeshError("Mesh message file exceeds 20 KiB.")
                envelope = json.loads(message_path.read_text(encoding="utf-8"))
                queued = mesh_service.enqueue_message(envelope, args.url)
                delivery = mesh_service.send_outbox(mesh_https_transport, limit=1)
                result = {"queue": queued, "delivery": delivery}
        except (OSError, ValueError, TypeError, MeshError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command == "marketplace":
        settings = Settings.load()
        manager = ConnectorMarketplace(settings.data_dir, settings.data_dir / "trusted_publishers")
        try:
            if args.market_command == "list":
                result = manager.list_packages()
            elif args.market_command == "import":
                result = manager.import_archive(Path(args.archive).read_bytes())
            elif args.market_command == "promote":
                result = manager.promote(args.package_key)
            elif args.market_command == "sbom":
                result = manager.sbom(args.package_key)
            else:
                result = manager.audit(args.package_key)
        except (OSError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command == "connector":
        if args.connector_command == "init":
            name = args.name or args.connector_id.replace("-", " ").title()
            path = Path(args.path) if args.path else Path("data") / "connectors" / args.connector_id
            created = create_connector_scaffold(args.connector_id, name, path, force=args.force)
            print(f"Conector inicial creado: {created}")
            print("Importante: NODO no ejecuta automáticamente el código del paquete.")
            return
        if args.connector_command == "inspect":
            root = Path(args.path) if args.path else Path("data") / "connectors"
            settings = Settings.load()
            inspector = ConnectorPackageInspector(root, settings.data_dir / "trusted_publishers")
            print(json.dumps(inspector.scan(), ensure_ascii=False, indent=2))
            return
        if args.connector_command == "pin":
            root = Path(args.path) if args.path else Path("data") / "connectors"
            settings = Settings.load()
            inspector = ConnectorPackageInspector(root, settings.data_dir / "trusted_publishers")
            print(json.dumps(inspector.pin(args.connector_id), ensure_ascii=False, indent=2))
            return
        if args.connector_command == "pack":
            root = Path(args.path) if args.path else Path("data") / "connectors"
            package = (root / args.connector_id).resolve()
            if package.parent != root.resolve() or not package.is_dir() or package.is_symlink():
                raise SystemExit("Connector package directory was not found safely.")
            output = Path(args.output) if args.output else Path(f"{args.connector_id}.zip")
            output = output.expanduser().resolve()
            if package == output or package in output.parents:
                raise SystemExit("The ZIP output must be outside the connector source directory.")
            output.parent.mkdir(parents=True, exist_ok=True)
            try:
                with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                    for item in sorted(package.rglob("*")):
                        if item.is_symlink():
                            raise ValueError(f"Symlink is not allowed: {item.relative_to(package)}")
                        if item.is_file() and not any(part in {"__pycache__", ".git", ".venv", "venv", "node_modules", "dist", "build"} for part in item.relative_to(package).parts):
                            archive.write(item, item.relative_to(package).as_posix())
            except (OSError, ValueError, zipfile.BadZipFile) as exc:
                output.unlink(missing_ok=True)
                raise SystemExit(str(exc)) from exc
            print(f"Paquete ZIP creado: {output}")
            print("El paquete debe firmarse con una identidad confiable antes de poder promoverse al catálogo. No se ejecutará automáticamente.")
            return
        if args.connector_command == "sbom":
            root = Path(args.path) if args.path else Path("data") / "connectors"
            settings = Settings.load()
            inspector = ConnectorPackageInspector(root, settings.data_dir / "trusted_publishers")
            result = inspector.inspect(args.connector_id)
            if result.get("status") in {"rejected", "invalid_manifest", "integrity_mismatch"}:
                raise SystemExit("Package failed structural inspection; SBOM generation refused.")
            from .sbom import generate_sbom
            print(json.dumps(generate_sbom(root / args.connector_id, result), ensure_ascii=False, indent=2))
            return
        if args.connector_command == "sign":
            root = Path(args.path) if args.path else Path("data") / "connectors"
            package_dir = root / args.connector_id
            private_path, public_path = Path(args.private_key), Path(args.public_key)
            password = None
            try:
                result = sign_connector_package(package_dir, private_path, public_path, password)
            except TypeError:
                password = getpass.getpass("Clave de cifrado de la clave privada: ").encode("utf-8")
                result = sign_connector_package(package_dir, private_path, public_path, password)
            except (OSError, ValueError) as exc:
                raise SystemExit(str(exc)) from exc
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return
    settings = Settings.load()
    if settings.host not in {"127.0.0.1", "localhost", "::1"} and not settings.allow_remote:
        raise SystemExit("NODO se limita a localhost. Configurá NODO_ALLOW_REMOTE=true solo tras revisar docs/SAFETY.md.")
    uvicorn.run("nodo_edge.api:app", host=settings.host, port=settings.port, reload=False, access_log=False)


if __name__ == "__main__":
    main()
