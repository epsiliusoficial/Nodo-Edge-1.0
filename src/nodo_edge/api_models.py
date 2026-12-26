"""Request models of the HTTP API (split out of ``api.py``)."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field
from .ai_providers import AIProvider, CloudProvider
from typing import Any, Literal


class ToolCall(BaseModel):
    arguments: dict[str, Any] = Field(default_factory=dict)
    include_media: bool = True
    model_config = ConfigDict(extra="forbid")


class ToolQualityFeedbackInput(BaseModel):
    tool_name: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.:-]{1,100}$")
    score: int = Field(strict=True, ge=1, le=5)
    issue_codes: list[Literal["incorrect", "incomplete", "unusable", "unexpected_format", "too_slow", "environment_gap", "missing_evidence", "runtime_mismatch", "provider_failure", "permission_blocked", "perceptual_quality", "integration_error", "resource_limit", "other"]] = Field(default_factory=list, max_length=3)
    model_config = ConfigDict(extra="forbid")


class CapabilityBenchmarkInput(BaseModel):
    domains: list[Literal["image", "web", "programming", "game", "2d", "3d", "cybersecurity", "education", "professional", "automation", "tool_assurance", "repair_cycle", "environment_readiness", "tool_evolution"]] | None = Field(default=None, max_length=14)
    model_config = ConfigDict(extra="forbid")


class ToolEvolutionBenchmarkInput(BaseModel):
    tool_names: list[str] | None = Field(default=None, min_length=1, max_length=100)
    model_config = ConfigDict(extra="forbid")


class ToolEvolutionCompareInput(BaseModel):
    reference_run_id: str = Field(pattern=r"^tevr_[a-f0-9]{16}$")
    candidate_run_id: str = Field(pattern=r"^tevr_[a-f0-9]{16}$")
    model_config = ConfigDict(extra="forbid")


class AlertInput(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    message: str = Field(min_length=1, max_length=2000)


















































class CredentialInput(BaseModel):
    label: str = Field(min_length=1, max_length=80)
    scopes: list[str] = Field(min_length=1, max_length=12)


class RemoteMcpCredentialInput(BaseModel):
    label: str = Field(default="NODO Claude Free MCP", min_length=1, max_length=80)
    model_config = ConfigDict(extra="forbid")










































class IntegrationCompatibilityInput(BaseModel):
    candidate_spec: dict[str, Any]
    model_config = ConfigDict(extra="forbid")






class RemoteMCPToolCallInput(BaseModel):
    arguments: dict[str, Any] = Field(default_factory=dict)
    confirm_execution: bool = False
    model_config = ConfigDict(extra="forbid")








































class NodiAssistInput(BaseModel):
    question: str = Field(min_length=1, max_length=1800)
    provider: AIProvider
    model: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$")
    section: str = Field(default="general", max_length=80, pattern=r"^[A-Za-z0-9#_.:-]{1,80}$")
    model_config = ConfigDict(extra="forbid")


class ViewcodeChangeInput(BaseModel):
    action: Literal["add", "remove", "improve", "refactor", "fix", "test", "document"]
    file_path: str = Field(min_length=1, max_length=240)
    summary: str = Field(min_length=1, max_length=500)
    before: str = Field(default="", max_length=24576)
    after: str = Field(min_length=1, max_length=24576)
    team_id: str | None = Field(default=None, max_length=64)
    model_config = ConfigDict(extra="forbid")


class ViewcodeDecisionInput(BaseModel):
    decision: Literal["approved", "rejected", "rolled_back"]
    note: str = Field(default="", max_length=500)
    model_config = ConfigDict(extra="forbid")


class AIExecutionFallbackInput(BaseModel):
    provider: AIProvider
    model: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$")
    model_config = ConfigDict(extra="forbid")


class AIExecutionInput(BaseModel):
    prompt: str = Field(min_length=1, max_length=65536)
    provider: AIProvider | Literal["auto"] = "auto"
    model: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$")
    system_prompt: str = Field(default="", max_length=16384)
    openai_api: Literal["responses", "chat_completions"] = "responses"
    output_format: Literal["text", "json"] = "text"
    required_terms: list[str] = Field(default_factory=list, max_length=12)
    forbidden_terms: list[str] = Field(default_factory=list, max_length=12)
    memory_project_id: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
    memory_query: str | None = Field(default=None, min_length=1, max_length=4000)
    memory_limit: int = Field(default=5, strict=True, ge=1, le=8)
    max_output_tokens: int = Field(default=2048, strict=True, ge=1, le=8192)
    timeout_seconds: int = Field(default=45, strict=True, ge=5, le=180)
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=96, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
    fallbacks: list[AIExecutionFallbackInput] = Field(default_factory=list, max_length=2)
    suite_id: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
    objective: Literal["balanced", "quality", "speed", "cost"] = "balanced"
    route_objective: Literal["balanced", "quality", "speed", "token_efficiency"] = "balanced"
    model_config = ConfigDict(extra="forbid")




class AIProviderCredentialInput(BaseModel):
    provider: CloudProvider
    api_key: str = Field(min_length=8, max_length=512)
    model_config = ConfigDict(extra="forbid")














class AIAdaptiveRouteInput(BaseModel):
    objective: Literal["balanced", "quality", "speed", "token_efficiency"] = "balanced"
    window_days: int = Field(default=90, strict=True, ge=1, le=365)
    model_config = ConfigDict(extra="forbid")


class AIWorkflowTaskInput(BaseModel):
    key: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
    role: str = Field(default="worker", min_length=1, max_length=48)
    prompt: str = Field(min_length=1, max_length=24576)
    system_prompt: str = Field(default="", max_length=8192)
    provider: AIProvider | Literal["auto"] = "auto"
    model: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$")
    suite_id: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
    objective: Literal["balanced", "quality", "speed", "cost"] = "balanced"
    openai_api: Literal["responses", "chat_completions"] = "responses"
    output_format: Literal["text", "json"] = "text"
    required_terms: list[str] = Field(default_factory=list, max_length=12)
    forbidden_terms: list[str] = Field(default_factory=list, max_length=12)
    fallbacks: list[AIExecutionFallbackInput] = Field(default_factory=list, max_length=2)
    depends_on: list[str] = Field(default_factory=list, max_length=12)
    priority: int = Field(default=3, strict=True, ge=1, le=5)
    estimated_duration_ms: int | None = Field(default=None, strict=True, ge=1, le=86400000)
    file_paths: list[str] = Field(default_factory=list, max_length=32)
    max_output_tokens: int = Field(default=1024, strict=True, ge=16, le=8192)
    timeout_seconds: int = Field(default=45, strict=True, ge=5, le=180)
    include_dependency_outputs: bool = True
    model_config = ConfigDict(extra="forbid")


class AIWorkflowExecuteInput(BaseModel):
    tasks: list[AIWorkflowTaskInput] = Field(min_length=1, max_length=12)
    max_parallel: int = Field(default=1, strict=True, ge=1, le=4)
    timeout_seconds: int = Field(default=180, strict=True, ge=10, le=300)
    fail_fast: bool = True
    max_cost_usd: float | None = Field(default=None, strict=True, gt=0, le=1000)
    reuse_identical_tasks: bool = False
    project_id: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
    reuse_project_results: bool = False
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=96, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
    model_config = ConfigDict(extra="forbid")






class StudioProjectCreateInput(BaseModel):
    project_id: str = Field(min_length=1, max_length=48, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
    project_type: Literal["web", "game2d", "game3d", "2d-art", "3d-scene"] = "game3d"
    description: str = Field(default="", max_length=500)
    model_config = ConfigDict(extra="forbid")


class StudioSceneCreateInput(BaseModel):
    scene_id: str = Field(min_length=1, max_length=48, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
    title: str = Field(min_length=1, max_length=120)
    dimension: Literal["2d", "3d"] = "3d"
    engine: Literal["generic", "godot4", "blender", "unreal5", "unity_urp", "threejs"] = "generic"
    model_config = ConfigDict(extra="forbid")


class StudioSceneEditInput(BaseModel):
    expected_version: int = Field(strict=True, ge=1)
    operations: list[dict[str, Any]] = Field(min_length=1, max_length=64)
    model_config = ConfigDict(extra="forbid")


class StudioAssetVariantInput(BaseModel):
    asset_id: str = Field(min_length=1, max_length=48, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
    source_path: str = Field(min_length=1, max_length=240)
    variant_type: Literal["material", "colorway", "lod", "platform", "lighting", "fx"] = "material"
    variant_name: str = Field(default="default", min_length=1, max_length=48)
    overrides: dict[str, Any] = Field(default_factory=dict)
    model_config = ConfigDict(extra="forbid")






class ApprovalDecisionInput(BaseModel):
    decision: Literal["approved", "rejected"]
    review_note: str = Field(default="", max_length=500)


class RuleInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    metric_key: str = Field(min_length=1, max_length=48)
    operator: Literal["gt", "gte", "lt", "lte", "eq"]
    threshold: float = Field(strict=True, allow_inf_nan=False)
    cooldown_seconds: int = Field(default=300, ge=10, le=86400, strict=True)


class RuleEnabledInput(BaseModel):
    enabled: bool


class AgentRuntimeBindingInput(BaseModel):
    agent_package_key: str = Field(min_length=12, max_length=110)
    connector_package_key: str = Field(min_length=7, max_length=100)
    model_config = ConfigDict(extra="forbid")


class AgentRuntimeRunInput(BaseModel):
    agent_package_key: str = Field(min_length=12, max_length=110)
    input: dict[str, Any] = Field(default_factory=dict)
    model_config = ConfigDict(extra="forbid")


class AgentBenchmarkInput(BaseModel):
    agent_package_key: str = Field(min_length=12, max_length=110)
    cases: list[dict[str, Any]] = Field(min_length=1, max_length=20)
    model_config = ConfigDict(extra="forbid")


class AgentBenchmarkCompareInput(BaseModel):
    first_id: str = Field(min_length=38, max_length=38)
    second_id: str = Field(min_length=38, max_length=38)
    model_config = ConfigDict(extra="forbid")








class ObjectivePlanInput(BaseModel):
    team_id: str = Field(min_length=21, max_length=21)
    goal: str = Field(min_length=12, max_length=2000)
    max_tasks: int = Field(default=7, strict=True, ge=2, le=8)
    ttl_hours: int = Field(default=72, strict=True, ge=1, le=168)
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=96)
    dependency_gate: Literal["completion", "acceptance"] = "completion"
    model_config = ConfigDict(extra="forbid")














class ObjectiveReviewInput(BaseModel):
    decision: Literal["approved", "rejected"]
    expected_revision: int = Field(strict=True, ge=1)
    note: str = Field(default="", max_length=500)
    model_config = ConfigDict(extra="forbid")














class ChangeGuardCaptureInput(BaseModel):
    label: str = Field(default="runtime-config", min_length=1, max_length=80)
    model_config = ConfigDict(extra="forbid")






class ChatBridgeExportInput(BaseModel):
    sections: list[Literal["system", "diagnostics", "assurance", "self_audit"]] = Field(
        max_length=8,
        default_factory=lambda: ["system", "diagnostics", "assurance"]
    )
    model_config = ConfigDict(extra="forbid")


class ChatBridgeRecommendationInput(BaseModel):
    category: Literal["security", "reliability", "performance", "quality", "observability", "governance", "maintenance", "other"]
    title: str = Field(min_length=1, max_length=120)
    summary: str = Field(min_length=1, max_length=1000)
    priority: Literal["low", "medium", "high", "critical"] = "medium"
    steps: list[str] = Field(default_factory=list, max_length=8)
    evidence_refs: list[str] = Field(default_factory=list, max_length=12)
    model_config = ConfigDict(extra="forbid")


class ChatBridgeImportInput(BaseModel):
    schema_version: Literal["nodo.chat-bridge.recommendations.v1"] = Field(alias="schema")
    export_id: str = Field(min_length=36, max_length=40)
    export_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    recommendations: list[ChatBridgeRecommendationInput] = Field(min_length=1, max_length=20)
    model_config = ConfigDict(extra="forbid")


class ChatBridgeReviewInput(BaseModel):
    decision: Literal["approved", "rejected"]
    expected_revision: int = Field(strict=True, ge=1)
    note: str = Field(default="", max_length=500)
    model_config = ConfigDict(extra="forbid")


class ChatGPTWebFreePlanInput(BaseModel):
    task: str = Field(min_length=1, max_length=1000)
    platform: Literal["chatgpt_free", "claude_web", "gemini_web", "generic"] = "chatgpt_free"
    access_mode: Literal["starter", "full"] = "starter"
    max_tools: int = Field(default=8, strict=True, ge=1, le=12)
    catalogue_budget_tokens: int | None = Field(default=None, strict=True, ge=512, le=30000)
    model_config = ConfigDict(extra="forbid")


class ChatGPTWebFreeSessionInput(BaseModel):
    platform: Literal["chatgpt_free", "claude_web", "gemini_web", "generic"] = "chatgpt_free"
    access_mode: Literal["starter", "full"] = "starter"
    task_hint: str | None = Field(default=None, max_length=1000)
    max_tools: int = Field(default=36, strict=True, ge=1, le=36)
    catalogue_budget_tokens: int | None = Field(default=None, strict=True, ge=512, le=30000)
    model_config = ConfigDict(extra="forbid")


class ChatGPTWebFreeToolRequestInput(BaseModel):
    call_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    tool: str = Field(min_length=1, max_length=80)
    arguments: dict[str, Any] = Field(default_factory=dict)
    model_config = ConfigDict(extra="forbid")


class ChatGPTWebFreeImportInput(BaseModel):
    schema_version: Literal["nodo.chatgpt-free.tool-requests.v1"] = Field(alias="schema")
    session_id: str = Field(min_length=36, max_length=36, pattern=r"^nwf_[a-f0-9]{32}$")
    requests: list[ChatGPTWebFreeToolRequestInput] = Field(min_length=1, max_length=8)
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class ChatGPTWebFreeTextImportInput(BaseModel):
    raw_text: str = Field(min_length=1, max_length=65536)
    model_config = ConfigDict(extra="forbid")


class ChatGPTWebFreeLocalAssistInput(BaseModel):
    task: str = Field(min_length=1, max_length=4000)
    provider: AIProvider = "ollama"
    model: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,127}$")
    confirm_external_provider: bool = False
    timeout_seconds: int = Field(default=45, strict=True, ge=5, le=180)
    max_output_tokens: int = Field(default=1024, strict=True, ge=128, le=2048)
    model_config = ConfigDict(extra="forbid")


class ChatGPTWebFreeExecuteInput(BaseModel):
    confirm: Literal[True]
    model_config = ConfigDict(extra="forbid")


class MeshPeerInput(BaseModel):
    node_id: str = Field(min_length=21, max_length=21)
    public_key: str = Field(min_length=40, max_length=128)
    allowed_message_types: list[str] = Field(default_factory=lambda: ["telemetry.snapshot"], min_length=1, max_length=1)




class DenyPolicyInput(BaseModel):
    tool: str = Field(default="*", min_length=1, max_length=64)
    principal: str = Field(default="*", min_length=1, max_length=120)
    reason: str = Field(min_length=1, max_length=300)
    model_config = ConfigDict(extra="forbid")


class PolicyEnabledInput(BaseModel):
    enabled: bool
    model_config = ConfigDict(extra="forbid")






class ContextShareInput(BaseModel):
    audience: list[str] = Field(max_length=20)
    model_config = ConfigDict(extra="forbid")






class KnowledgeShareInput(BaseModel):
    audience: list[str] = Field(max_length=20)
    model_config = ConfigDict(extra="forbid")




class ProjectKnowledgeGraphSyncInput(BaseModel):
    relation_limit: int = Field(default=100, strict=True, ge=1, le=100)
    memory_limit: int = Field(default=200, strict=True, ge=1, le=200)
    flow_limit: int = Field(default=50, strict=True, ge=1, le=50)
    runs_per_flow: int = Field(default=10, strict=True, ge=1, le=20)
    model_config = ConfigDict(extra="forbid")






class EvaluationObservedResponseInput(BaseModel):
    case_id: str = Field(min_length=1, max_length=64)
    selected_tool: str | None = Field(default=None, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    model_config = ConfigDict(extra="forbid")


class EvaluationObservedRunInput(BaseModel):
    suite_id: str = Field(min_length=1, max_length=64)
    responses: list[EvaluationObservedResponseInput] = Field(min_length=1, max_length=16)
    model_config = ConfigDict(extra="forbid")




class EvaluationCompareInput(BaseModel):
    first_run_id: str = Field(min_length=1, max_length=64)
    second_run_id: str = Field(min_length=1, max_length=64)
    model_config = ConfigDict(extra="forbid")




class FabricBenchmarkCompareInput(BaseModel):
    suite: str = Field(min_length=1, max_length=80)
    task_class: str = Field(min_length=1, max_length=80)
    objective: Literal["cost", "quality", "latency", "balanced"]
    model_config = ConfigDict(extra="forbid")


class FabricPatchInput(BaseModel):
    project_id: str = Field(min_length=1, max_length=48, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$")
    path: str = Field(min_length=1, max_length=240)
    expected_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    proposed_content: str = Field(max_length=131072)
    rationale: str = Field(min_length=1, max_length=1200)
    proposal_type: Literal["project_change", "superate_evolution"] = "project_change"
    model_config = ConfigDict(extra="forbid")








class FabricMemoryShareInput(BaseModel):
    project_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
    grantee_id: str = Field(pattern=r"^cred_[a-f0-9]{16}$")
    permission: Literal["read", "write"] = "read"
    ttl_days: int = Field(default=30, strict=True, ge=1, le=365)
    model_config = ConfigDict(extra="forbid")
















class CloudOrganizationInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    model_config = ConfigDict(extra="forbid")


class CloudSiteInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    region: str = Field(default="", max_length=80)
    model_config = ConfigDict(extra="forbid")


class CloudEnrollmentInviteInput(BaseModel):
    org_id: str = Field(min_length=20, max_length=20)
    site_id: str = Field(min_length=21, max_length=21)
    ttl_seconds: int = Field(default=900, strict=True, ge=300, le=86400)
    model_config = ConfigDict(extra="forbid")


class CloudEnrollInput(BaseModel):
    token: str = Field(min_length=20, max_length=160)
    node_id: str = Field(min_length=21, max_length=21)
    name: str = Field(min_length=1, max_length=100)
    public_key_b64: str = Field(min_length=40, max_length=128)
    software_version: str = Field(min_length=5, max_length=48)
    capabilities: list[str] = Field(default_factory=list, max_length=64)
    model_config = ConfigDict(extra="forbid")


class CloudHeartbeatInput(BaseModel):
    schema_name: Literal["nodo.control-plane.heartbeat.v1"] = Field(alias="schema")
    node_id: str = Field(min_length=21, max_length=21)
    seq: int = Field(strict=True, ge=1, le=9_223_372_036_854_775_000)
    issued_at: int = Field(strict=True, ge=1)
    status: Literal["healthy", "degraded"]
    software_version: str = Field(min_length=5, max_length=48)
    capabilities: list[str] = Field(max_length=64)
    config_version: int = Field(strict=True, ge=0, le=2_147_483_647)
    health: dict[str, Any]
    signature: str = Field(min_length=80, max_length=128)
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class CloudConfigInput(BaseModel):
    org_id: str = Field(min_length=20, max_length=20)
    config: dict[str, Any]
    model_config = ConfigDict(extra="forbid")


class CloudConfigAssignmentInput(BaseModel):
    node_ids: list[str] = Field(min_length=1, max_length=200)
    model_config = ConfigDict(extra="forbid")


class AhorroSettingsInput(BaseModel):
    enabled: bool
    mode: Literal["economy", "balanced", "quality"]
    auto_compact_results: bool
    compact_threshold_chars: int = Field(strict=True, ge=4000, le=100000)
    preview_items: int = Field(strict=True, ge=2, le=12)
    cache_ttl_seconds: int = Field(strict=True, ge=60, le=7200)
    provider_profile: Literal["auto", "claude", "kimi", "zai", "openai", "generic"] = "auto"
    context_budget_tokens: int = Field(default=24000, strict=True, ge=4096, le=1000000)
    reserved_output_tokens: int = Field(default=4000, strict=True, ge=512, le=200000)
    evidence_memory_enabled: bool = True
    evidence_ttl_seconds: int = Field(default=180, strict=True, ge=30, le=1800)
    prompt_feedback_enabled: bool = True
    response_cache_enabled: bool = True
    response_cache_ttl_seconds: int = Field(default=180, strict=True, ge=30, le=900)
    model_config = ConfigDict(extra="forbid")


class FederationAgentInput(BaseModel):
    agent_id: str = Field(min_length=9, max_length=46)
    public_key_b64: str = Field(min_length=40, max_length=128)
    label: str = Field(min_length=1, max_length=80)
    allowed_types: list[str] = Field(default_factory=lambda: ["agent.hello", "workflow.proposal"], min_length=1, max_length=3)
    model_config = ConfigDict(extra="forbid")


class FederationIdentityInput(BaseModel):
    label: str = Field(default="NODO local agent", min_length=1, max_length=80)
    allowed_types: list[Literal["agent.hello", "workflow.proposal", "context.proposal"]] = Field(
        default_factory=lambda: ["agent.hello", "workflow.proposal"], min_length=1, max_length=3
    )
    model_config = ConfigDict(extra="forbid")


class FederationEnvelopeInput(BaseModel):
    recipient_owner: str = Field(min_length=1, max_length=160)
    message_type: Literal["agent.hello", "workflow.proposal", "context.proposal"]
    payload: dict[str, Any]
    ttl_seconds: int = Field(default=300, strict=True, ge=30, le=300)
    model_config = ConfigDict(extra="forbid")


class FederationReviewInput(BaseModel):
    decision: Literal["accepted_for_review", "rejected"]
    model_config = ConfigDict(extra="forbid")


class TaskReadinessInput(BaseModel):
    task_type: Literal["general", "software", "web_app", "image", "audio", "video", "3d", "android", "data", "documents", "cybersecurity", "browser_e2e"]
    objective: str = Field(min_length=3, max_length=500)
    model_config = ConfigDict(extra="forbid")


