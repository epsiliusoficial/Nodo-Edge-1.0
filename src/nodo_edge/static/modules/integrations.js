// Integrations, events, AI apps and cloud.
(() => {
  const modules = (window.NodoModules ||= {});
  modules.integrations = (core) => {


























  function renderGovernance(policyData, contextData, federationAgents, federationInbox, obsSummary, obsSpans) {
    const panel = core.$('#governancePanel');
    const anyVisible = [policyData, contextData, federationAgents, federationInbox, obsSummary, obsSpans].some((value) => value !== null);
    panel.classList.toggle('hidden', !anyVisible);
    const policyCard = core.$('#policyRuleList').closest('.advanced-card');
    const contextCard = core.$('#contextItemList').closest('.advanced-card');
    const federationCard = core.$('#federatedAgentList').closest('.advanced-card');
    const obsCard = core.$('#obsSummary').closest('.advanced-card');
    policyCard.classList.toggle('hidden', policyData === null);
    contextCard.classList.toggle('hidden', contextData === null);
    federationCard.classList.toggle('hidden', federationAgents === null && federationInbox === null);
    obsCard.classList.toggle('hidden', obsSummary === null && obsSpans === null);
    core.setHtml(core.$('#policyRuleList'), (policyData?.rules || []).map((rule) => `<div class="advanced-list-row"><span><b>${core.safe(rule.effect.toUpperCase())} · ${core.safe(rule.tool)}</b><small>${core.safe(rule.principal)} · ${core.safe(rule.reason)}</small></span><span class="advanced-rule-actions"><button class="button button-secondary policy-toggle" data-rule="${core.safe(rule.rule_id)}" data-enabled="${rule.enabled ? 'true' : 'false'}" type="button">${rule.enabled ? 'Desactivar' : 'Activar'}</button><button class="button button-secondary policy-delete" data-rule="${core.safe(rule.rule_id)}" type="button">Eliminar</button></span></div>`).join('') || '<small>No hay reglas de denegación.</small>');
    core.setHtml(core.$('#contextItemList'), (contextData?.items || []).map((item) => `<div class="advanced-list-row"><span><b>${core.safe(item.namespace)} / ${core.safe(item.key)} · v${Number(item.version)}</b><small>Dueño: ${core.safe(item.owner)} · Destinatarios: ${core.safe((item.audience || []).join(', ') || 'privado')} · vence ${core.safe(core.formatTime(item.expires_at))}</small><small>${core.safe(JSON.stringify(item.value).slice(0, 150))}</small></span><button class="button button-secondary context-delete" data-context="${core.safe(item.context_id)}" type="button">Borrar</button></div>`).join('') || '<small>No hay contextos compartidos visibles.</small>');
    core.setHtml(core.$('#federatedAgentList'), (federationAgents?.agents || []).map((agent) => `<div class="advanced-list-row"><span><b>${core.safe(agent.label)} · ${core.safe(agent.agent_id)}</b><small>${core.safe(agent.key_id.slice(0, 20))}… · ${core.safe(agent.status)} · ${(agent.allowed_types || []).map(core.safe).join(', ')}</small></span>${agent.status === 'trusted' ? `<button class="button button-secondary federation-revoke" data-agent="${core.safe(agent.agent_id)}" type="button">Revocar</button>` : ''}</div>`).join('') || '<small>No hay agentes federados confiables.</small>');
    core.setHtml(core.$('#federationInboxList'), (federationInbox?.messages || []).map((message) => `<div class="advanced-list-row"><span><b>${core.safe(message.message_type)} · ${core.safe(message.agent_id)}</b><small>${core.safe(message.message_id)} · ${core.safe(message.review_status)} · FIRMADO</small><small>${core.safe(JSON.stringify(message.payload).slice(0, 120))}</small></span>${message.review_status === 'unreviewed' ? `<span class="advanced-rule-actions"><button class="button button-secondary federation-review" data-message="${core.safe(message.message_id)}" data-decision="accepted_for_review" type="button">Aceptar revisión</button><button class="button button-secondary federation-review" data-message="${core.safe(message.message_id)}" data-decision="rejected" type="button">Rechazar</button></span>` : ''}</div>`).join('') || '<small>No hay propuestas federadas pendientes.</small>');
    if (obsSummary) {
      core.$('#obsSpanCount').textContent = `${Number(obsSummary.span_count || 0).toLocaleString('es-AR')} registros en 60 min`;
      core.$('#obsSummary').textContent = `Errores: ${obsSummary.error_count} · Denegados: ${obsSummary.denied_count} · Latencia media: ${Number(obsSummary.average_duration_ms).toFixed(2)} ms · P95: ${Number(obsSummary.p95_duration_ms).toFixed(2)} ms · Retención: ${obsSummary.retention_limit}`;
    }
    core.setHtml(core.$('#obsTraceList'), (obsSpans?.spans || []).slice(0, 8).map((span) => `<div class="advanced-list-row"><span><b>${core.safe(span.operation)} · ${core.safe(span.status)}</b><small>${core.safe(span.actor)} · ${core.safe(span.trace_id.slice(0, 16))}… · ${Number(span.duration_ms).toFixed(2)} ms</small></span><strong>${core.safe(span.attributes?.route || span.attributes?.tool || '')}</strong></div>`).join('') || '<small>Sin trazas disponibles.</small>');
  }

  function renderKnowledgeAndEvaluation(nodesData, stats, suiteResponse, evaluationData) {
    const graphCard = core.$('#knowledgeNodeList').closest('.knowledge-card');
    const evalCard = core.$('#evaluationSuiteInfo').closest('.evaluation-card');
    graphCard.classList.toggle('hidden', nodesData === null || stats === null);
    evalCard.classList.toggle('hidden', suiteResponse === null && evaluationData === null);
    const graphPanel = graphCard.classList.contains('hidden') && evalCard.classList.contains('hidden');
    core.$('#knowledgeEvaluationPanel').classList.toggle('hidden', graphPanel);
    if (nodesData && stats) {
      const nodes = nodesData.nodes || [];
      core.$('#kgNodeCount').textContent = Number(stats.visible_nodes_sample || nodes.length).toLocaleString('es-AR');
      core.$('#kgEdgeCount').textContent = Number(stats.visible_edges || 0).toLocaleString('es-AR');
      core.setHtml(core.$('#knowledgeNodeList'), nodes.map((node) => `<article class="advanced-list-row"><span><b>${core.safe(node.name)} · ${core.safe(node.node_type)}</b><small>${core.safe(node.node_id)} · ${core.safe(node.visibility)} · v${Number(node.version)} · ${core.safe(node.owner)}</small><small>${core.safe(node.description || '')}</small></span><span class="advanced-rule-actions"><button class="button button-secondary kg-neighborhood" data-node="${core.safe(node.node_id)}" type="button">Explorar</button><button class="button button-secondary kg-share" data-node="${core.safe(node.node_id)}" type="button">Compartir</button><button class="button button-secondary kg-delete" data-node="${core.safe(node.node_id)}" type="button">Borrar</button></span></article>`).join('') || '<small>No hay nodos para esta búsqueda.</small>');
    }
    if (suiteResponse?.suite) {
      const suite = suiteResponse.suite;
      core.state.evaluationSuite = suite;
      core.$('#evaluationSuiteInfo').textContent = `${suite.name} · ${suite.version} · ${suite.tasks.length} tareas · ejecución del modelo: no invocada`;
      core.setHtml(core.$('#evaluationTaskList'), suite.tasks.map((task, index) => `<div class="advanced-list-row"><span><b>${index + 1}. ${core.safe(task.case_id)}</b><small>${core.safe(task.task)}</small></span></div>`).join(''));
    }
    if (evaluationData) {
      core.state.evaluationRuns = evaluationData.runs || [];
      core.setHtml(core.$('#evaluationRunList'), core.state.evaluationRuns.map((run) => `<div class="advanced-list-row"><span><b>${core.safe(run.run_id)} · ${Number(run.score).toFixed(2)}/100</b><small>${core.safe(run.principal)} · ${Number(run.case_count)} casos · ${core.safe(core.formatTime(run.created_at))} · ${core.safe(run.source)}</small></span></div>`).join('') || '<small>No hay evaluaciones registradas.</small>');
      core.$('#compareEvaluationsBtn').disabled = core.state.evaluationRuns.length < 2 || (core.state.evaluationRuns[0]?.source || 'agent_submitted') !== (core.state.evaluationRuns[1]?.source || 'agent_submitted');
    } else {
      core.state.evaluationRuns = [];
      core.setHtml(core.$('#evaluationRunList'), '<small>Sin acceso o sin evaluaciones registradas.</small>');
      core.$('#compareEvaluationsBtn').disabled = true;
    }
  }

  function renderCloud(overview, organizationsData, sitesData, nodesData) {
    const panel = core.$('#cloudControlPanel');
    const visible = [overview, organizationsData, sitesData, nodesData].some((item) => item !== null);
    panel.classList.toggle('hidden', !visible);
    if (!visible) return;
    const stats = overview || {};
    core.$('#cloudOrgCount').textContent = Number(stats.organizations || 0).toLocaleString('es-AR');
    core.$('#cloudSiteCount').textContent = Number(stats.sites || 0).toLocaleString('es-AR');
    core.$('#cloudOnlineCount').textContent = Number(stats.online_nodes || 0).toLocaleString('es-AR');
    core.$('#cloudStaleCount').textContent = Number(stats.stale_nodes || 0).toLocaleString('es-AR');
    core.$('#cloudDriftCount').textContent = Number(stats.config_drift_nodes || 0).toLocaleString('es-AR');
    core.state.cloudOrganizations = organizationsData?.organizations || [];
    core.state.cloudSites = sitesData?.sites || [];
    core.state.cloudNodes = nodesData?.nodes || [];
    core.setHtml(core.$('#cloudOrgList'), core.state.cloudOrganizations.map((org) => `<div class="advanced-list-row"><span><b>${core.safe(org.name)}</b><small>${core.safe(org.org_id)} · ${core.safe(org.status)}</small></span><button type="button" class="button button-secondary cloud-use-org" data-org="${core.safe(org.org_id)}">Usar ID</button></div>`).join('') || '<small>No hay organizaciones. Creá la primera.</small>');
    core.setHtml(core.$('#cloudSiteList'), core.state.cloudSites.map((site) => `<div class="advanced-list-row"><span><b>${core.safe(site.name)}</b><small>${core.safe(site.site_id)} · ${core.safe(site.org_id)} · ${core.safe(site.region || 'Sin región')}</small></span><button type="button" class="button button-secondary cloud-use-site" data-site="${core.safe(site.site_id)}" data-org="${core.safe(site.org_id)}">Usar IDs</button></div>`).join('') || '<small>No hay sitios registrados.</small>');
    core.$('#cloudNodeCount').textContent = `${core.state.cloudNodes.length} nodos`;
    core.setHtml(core.$('#cloudNodeList'), core.state.cloudNodes.map((node) => `<article class="workflow-row"><div class="workflow-copy"><div class="workflow-title"><b>${core.safe(node.name)}</b><span class="workflow-state ${node.presence === 'online' ? 'completed' : node.presence === 'revoked' ? 'failed' : 'running'}">${core.safe(node.presence)}</span>${node.config_drift ? '<span class="workflow-state failed">CONFIG DRIFT</span>' : ''}</div><p>${core.safe(node.node_id)} · ${core.safe(node.org_id)} / ${core.safe(node.site_id)}</p><small>Health: ${core.safe(node.health_status)} · Versión: ${core.safe(node.software_version)} · Secuencia: ${Number(node.last_seq)} · Último heartbeat: ${core.safe(node.last_seen_at || 'Nunca')}</small><small>Capacidades: ${core.safe((node.capabilities || []).join(', ') || '—')} · Config: reportada v${Number(node.reported_config_version)} / asignada v${Number(node.assigned_config_version || 0)}</small></div><div class="workflow-actions">${node.status === 'active' ? `<button type="button" class="button button-secondary cloud-revoke-node" data-node="${core.safe(node.node_id)}">Revocar</button>` : ''}</div></article>`).join('') || '<div class="empty-state">Todavía no hay nodos enrolados.</div>');
  }

  function renderFleet(report, syncStatus) {
    const panel = core.$('#cloudControlPanel');
    const summary = report?.summary || {};
    core.$('#fleetHealthy').textContent = Number(summary.healthy_nodes || 0).toLocaleString('es-AR');
    core.$('#fleetAttention').textContent = Number(summary.attention_nodes || 0).toLocaleString('es-AR');
    core.$('#fleetCritical').textContent = Number(summary.critical_nodes || 0).toLocaleString('es-AR');
    core.$('#fleetRiskAverage').textContent = `${Number(summary.average_risk_score || 0).toFixed(1)}/100`;
    const findings = report?.findings || [];
    core.setHtml(core.$('#fleetFindings'), findings.slice(0, 30).map((item) => `<div class="advanced-list-row"><span><b>${core.safe(item.title)}</b><small>${core.safe(item.node_name)} · ${core.safe(item.code)} · ${core.safe(item.message)}</small></span><span class="workflow-state ${item.severity === 'critical' ? 'failed' : item.severity === 'warning' ? 'running' : 'completed'}">${core.safe(item.severity)}</span></div>`).join('') || '<small>Sin hallazgos en la flota consultada.</small>');
    core.state.cloudSyncStatus = syncStatus || null;
    if (core.state.cloudSyncCursor === null && syncStatus) core.state.cloudSyncCursor = Math.max(Number(syncStatus.oldest_cursor || 0), Number(syncStatus.latest_cursor || 0) - 25);
    core.$('#cloudSyncCursorLabel').textContent = `Posición ${core.state.cloudSyncCursor ?? 0}`;
    renderCloudSyncEvents();
  }

  function renderCloudSyncEvents() {
    const events = core.state.cloudSyncEvents || [];
    core.$('#cloudSyncCursorLabel').textContent = `Posición ${core.state.cloudSyncCursor ?? 0}`;
    core.setHtml(core.$('#cloudSyncEvents'), events.slice(-40).reverse().map((item) => `<div class="advanced-list-row"><span><b>${core.safe(item.action)} · ${core.safe(item.entity_type)}</b><small>${core.safe(item.entity_id)} · ${core.safe(item.org_id)}${item.site_id ? ` / ${core.safe(item.site_id)}` : ''} · ${core.safe(item.occurred_at)}</small></span><span class="count-tag">#${Number(item.change_id)}</span></div>`).join('') || '<small>No hay cambios nuevos en este cursor.</small>');
  }

  async function loadCloudSyncChanges(reset = false) {
    if (reset) {
      const status = core.state.cloudSyncStatus || await core.api('/api/cloud/sync/status');
      core.state.cloudSyncCursor = Math.max(Number(status.oldest_cursor || 0), Number(status.latest_cursor || 0) - 25);
      core.state.cloudSyncEvents = [];
    }
    const cursor = Number(core.state.cloudSyncCursor || 0);
    const result = await core.api(`/api/cloud/sync/changes?cursor=${cursor}&limit=50`);
    if (result.snapshot_required) {
      core.state.cloudSyncEvents = [];
      core.state.cloudSyncCursor = Number(result.latest_cursor || 0);
      core.$('#cloudSyncMeta').textContent = 'El cursor venció por retención. Se requiere un snapshot verificable de /api/cloud/snapshot antes de continuar la sincronización.';
    } else {
      const seen = new Set(core.state.cloudSyncEvents.map((item) => Number(item.change_id)));
      for (const item of result.events || []) if (!seen.has(Number(item.change_id))) core.state.cloudSyncEvents.push(item);
      core.state.cloudSyncEvents = core.state.cloudSyncEvents.slice(-100);
      core.state.cloudSyncCursor = Number(result.next_cursor ?? cursor);
      core.$('#cloudSyncMeta').textContent = `${(result.events || []).length} cambios recibidos · ${result.has_more ? 'Hay más cambios disponibles.' : 'Al día en este cursor.'} · Snapshot requerido: no.`;
    }
    renderCloudSyncEvents();
    return result;
  }

  function renderChatBridge(status, proposals, integrity) {
    const panel = core.$('#chatBridgePanel');
    if (!status) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    core.state.chatBridge.status = status;
    core.state.chatBridge.proposals = proposals || [];
    core.$('#chatBridgeStatus').textContent = 'Web lista · ' + (status.openai_api_mode === 'configured' ? 'API lista' : 'API opcional');
    core.$('#chatBridgeApiState').textContent = status.openai_api_mode === 'configured' ? 'Configurada' : 'Sin configurar';
    core.$('#chatBridgeApiModel').textContent = core.safe(status.openai_model || '—');
    core.$('#chatBridgeApiDraftBtn').disabled = status.openai_api_mode !== 'configured' || !core.state.chatBridge.latestExport;
    core.$('#chatBridgeIntegrity').textContent = integrity?.valid
      ? `Cadena hash válida · ${Number(integrity.events_checked || 0)} eventos · SHA-256 ${core.safe((integrity.latest_hash || '').slice(0, 24))}…`
      : `Cadena hash: ${integrity ? 'integridad no válida' : 'sin verificación'}`;
    core.setHtml(core.$('#chatBridgeProposalList'), core.state.chatBridge.proposals.map((item) => {
      const steps = (item.steps || []).map((step) => `<li>${core.safe(step)}</li>`).join('');
      const refs = (item.evidence_refs || []).map((ref) => core.safe(ref)).join(' · ');
      const actions = item.status === 'pending_review' ? `<div class="chat-bridge-review-actions"><button class="button button-primary" type="button" data-chat-review="${core.safe(item.proposal_id)}" data-decision="approved" data-revision="${Number(item.revision)}">Aprobar como manual</button><button class="button button-secondary" type="button" data-chat-review="${core.safe(item.proposal_id)}" data-decision="rejected" data-revision="${Number(item.revision)}">Rechazar</button></div>` : '';
      const statusLabel = item.status === 'approved_manual_only' ? 'APROBADA · MANUAL' : item.status === 'rejected' ? 'RECHAZADA' : 'PENDIENTE';
      return `<article class="chat-bridge-proposal"><div class="chat-bridge-proposal-head"><div><b>${core.safe(item.title)}</b><small>${core.safe(item.category)} · ${core.safe(item.priority).toUpperCase()} · ${core.safe(item.proposal_id)}</small></div><span class="plugin-status">${statusLabel}</span></div><p>${core.safe(item.summary)}</p>${steps ? `<ol>${steps}</ol>` : ''}${refs ? `<small>Evidencia: ${refs}</small>` : ''}${item.review_note ? `<small>Revisión: ${core.safe(item.review_note)}</small>` : ''}${actions}</article>`;
    }).join('') || '<div class="empty-state">Todavía no hay recomendaciones importadas.</div>');
  }

  async function loadChatBridge() {
    const [status, proposalData, integrity] = await Promise.all([
      core.optionalApi('/api/chat-bridge/status'), core.optionalApi('/api/chat-bridge/proposals'),
      core.optionalApi('/api/chat-bridge/verify'),
    ]);
    renderChatBridge(status, proposalData?.proposals || [], integrity);
  }

    return {
      loadChatBridge, loadCloudSyncChanges, renderCloud, renderFleet, renderGovernance, renderKnowledgeAndEvaluation,
    };
  };
})();
