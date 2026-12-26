// Relay with AI web sites.
(() => {
  const modules = (window.NodoModules ||= {});
  modules.relay = (core) => {
  function renderWebFreeRelayProgress(session) {
    const sessionId = core.state.webFreeRelay.sessionId;
    const requests = session?.requests || [];
    const stages = [
      Boolean(core.state.webFreeRelay.package && sessionId),
      Boolean(sessionId && core.state.webFreeRelay.copiedSessionId === sessionId),
      requests.length > 0,
      requests.some(item => item.status === 'executed'),
      Boolean(sessionId && core.state.webFreeRelay.resultsCopiedSessionId === sessionId),
    ];
    const next = stages.findIndex(done => !done);
    document.querySelectorAll('[data-relay-step]').forEach(node => {
      const index = Number(node.dataset.relayStep) - 1;
      node.classList.toggle('is-done', Boolean(stages[index]));
      node.classList.toggle('is-active', index === (next < 0 ? stages.length - 1 : next));
    });
  }

  function renderWebFreeRelayExecutionBoard(session) {
    const host = core.$('#webFreeRelayExecutionBoard');
    if (!host) return;
    const requests = session?.requests || [];
    const counts = {
      pending: requests.filter((item) => item.status === 'pending_review').length,
      running: requests.filter((item) => item.status === 'executing').length,
      executed: requests.filter((item) => item.status === 'executed').length,
      failed: requests.filter((item) => item.status === 'failed').length,
    };
    const total = requests.length;
    const processed = counts.executed + counts.failed;
    const percent = total ? Math.round((processed / total) * 100) : 0;
    if (!total) {
      core.setHtml(host, '<div class="relay-execution-empty"><b>Monitor de llamadas</b><small>Cuando importes propuestas, vas a ver acá cuántas esperan aprobación, están ejecutándose, terminaron o fallaron.</small></div>');
      return;
    }
    core.setHtml(host, `
      <div class="relay-execution-head"><div><b>Monitor de llamadas</b><small>Estado consultado desde la sesión local de NODO.</small></div><span>${percent}% PROCESADAS</span></div>
      <div class="relay-execution-metrics">
        <div><b>${total}</b><small>TOTAL</small></div>
        <div><b>${counts.pending}</b><small>PENDIENTES</small></div>
        <div><b>${counts.running}</b><small>EN CURSO</small></div>
        <div><b>${counts.executed}</b><small>EJECUTADAS</small></div>
        <div><b>${counts.failed}</b><small>FALLIDAS</small></div>
      </div>
      <div class="relay-execution-track" role="progressbar" aria-label="Llamadas procesadas" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${percent}"><span data-css-width="${percent}"></span></div>
      <small class="relay-execution-note">${processed} de ${total} llamadas ya tuvieron un intento de ejecución. Las fallidas cuentan como procesadas, no como exitosas. Actualizá la sesión para consultar cambios externos.</small>`);
  }

  function renderWebFreeRelay(session) {
    core.state.webFreeRelay.session = session;
    const requests = session?.requests || [];
    renderWebFreeRelayExecutionBoard(session);
    core.$('#webFreeRelayMeta').textContent = session
      ? `Sesión ${session.session_id} · ${Number(session.tools_count)} herramientas · vence ${core.safe(session.expires_at)} · ${session.status.toUpperCase()}`
      : (core.state.webFreeRelay.package ? `Sesión ${core.state.webFreeRelay.sessionId} · catálogo listo` : 'No hay ninguna sesión activa. Las sesiones duran 2 horas.');
    core.$('#webFreeRelayImportBtn').disabled = !core.state.webFreeRelay.sessionId;
    core.$('#webFreeRelayPasteImportBtn').disabled = !core.state.webFreeRelay.sessionId;
    core.$('#webFreeRelayRefreshBtn').disabled = !core.state.webFreeRelay.sessionId;
    core.$('#webFreeRelayAssistBtn').disabled = !core.state.webFreeRelay.sessionId;
    core.$('#webFreeRelayDownloadCatalogBtn').disabled = !core.state.webFreeRelay.package;
    core.$('#webFreeRelayCopyCatalogBtn').disabled = !core.state.webFreeRelay.package;
    core.$('#webFreeRelayCopyPromptBtn').disabled = !core.state.webFreeRelay.package;
    core.$('#webFreeRelayCopyPackageBtn').disabled = !core.state.webFreeRelay.package;
    core.$('#webFreeRelayCopyOpenBtn').disabled = !core.state.webFreeRelay.package;
    core.$('#webFreeRelayDownloadResultsBtn').disabled = !session?.results_package?.results?.length;
    core.$('#webFreeRelayCopyResultsBtn').disabled = !session?.results_package?.results?.length;
    core.setHtml(core.$('#webFreeRelayCalls'), requests.map((item) => {
      const pending = item.status === 'pending_review';
      const status = ({ pending_review: 'PENDIENTE DE APROBACIÓN', executing: 'EJECUTANDO', executed: 'EJECUTADA', failed: 'FALLÓ' })[item.status] || core.safe(item.status);
      const args = core.safe(JSON.stringify(item.arguments || {}, null, 2));
      const output = item.status === 'executed' ? `<pre class="relay-result-json">${core.safe(JSON.stringify(item.result, null, 2))}</pre>` : item.status === 'failed' ? `<p class="relay-error">${core.safe(item.error || 'Error sin detalle')}</p>` : '';
      const execute = pending ? `<button class="button button-primary" type="button" data-web-relay-execute="${core.safe(item.request_id)}">Revisar y ejecutar</button>` : '';
      return `<article class="chat-bridge-proposal"><div class="chat-bridge-proposal-head"><div><b>${core.safe(item.tool)}</b><small>${core.safe(item.call_id)} · ${core.safe(item.request_id)}</small></div><span class="plugin-status">${status}</span></div><small>Argumentos propuestos</small><pre class="relay-result-json">${args}</pre>${output}<div class="chat-bridge-review-actions">${execute}</div></article>`;
    }).join('') || '<div class="empty-state">Todavía no hay llamadas importadas. Creá un catálogo, usalo en ChatGPT y después importá el JSON de solicitudes.</div>');
    core.$('#webFreeRelaySafety').textContent = `Sesión ${session?.status || (core.state.webFreeRelay.package ? 'activa' : 'sin crear')} · ${requests.length} llamadas · ${requests.filter((item) => item.status === 'pending_review').length} pendientes · ${requests.filter((item) => item.status === 'executed').length} ejecutadas. Cada ejecución vuelve a verificar la política y scopes de NODO.`;
    renderWebFreeRelayProgress(session);
  }

  function renderWebFreeRelayPlan(plan) {
    const host = core.$('#webFreeRelayPlanResult');
    const useButton = core.$('#webFreeRelayPlanPrepareBtn');
    if (!host || !useButton) return;
    core.state.webFreeRelay.plan = plan || null;
    useButton.disabled = !plan || !plan.selection?.matched;
    if (!plan) {
      core.setHtml(host, '<div class="empty-state">Describí una tarea y tocá “Diseñar mi plan de trabajo”. No se enviará nada a una IA ni se ejecutarán herramientas.</div>');
      return;
    }
    const usage = plan.usage_estimate || {};
    const tools = plan.tools || [];
    const steps = plan.steps || [];
    const stages = plan.stages || [];
    const approvals = plan.approval_points || [];
    const optimization = plan.optimization || {};
    const workflow = plan.workflow_graph || {};
    const scopes = plan.required_scopes || [];
    const money = plan.cost_estimate?.amount == null
      ? 'No calculable todavía'
      : `${core.safe(plan.cost_estimate.amount)} ${core.safe(plan.cost_estimate.currency || '')}`;
    const catalogueBudget = optimization.catalogue_budget || {};
    const catalogueBudgetNote = ['no_confident_match', 'no_task_hint'].includes(catalogueBudget.reason)
      ? `Límite de catálogo no aplicado (${catalogueBudget.reason}); afiná la tarea para evitar ocultar capacidades necesarias.`
      : `Catálogo estimado: ${Number(catalogueBudget.estimated_tokens ?? plan.selection?.catalogue_tokens_estimated ?? 0).toLocaleString()} / ${Number(catalogueBudget.budget_tokens ?? plan.selection?.catalogue_budget_tokens ?? 0).toLocaleString()} tokens. Ahorro estimado: ${Number(catalogueBudget.estimated_tokens_saved || 0).toLocaleString()} · ${Number(plan.selection?.tools_excluded_by_budget || 0)} herramienta(s) omitidas.`;
    const toolCards = tools.length ? tools.map((tool) => `
      <article class="relay-plan-tool">
        <div><b>${core.safe(tool.name)}</b><span class="relay-plan-risk ${tool.access === 'read_only' ? 'is-read' : 'is-privileged'}">${tool.access === 'read_only' ? 'SOLO LECTURA' : 'PERMISO ELEVADO'}</span></div>
        <p>${core.safe(tool.description || 'Herramienta disponible en el catálogo local.')}</p>
        <small>Permisos: ${core.safe((tool.required_scopes || []).join(', ') || 'No declarados')}</small>
        <small>Salida esperada: ${core.safe(tool.expected_output || 'Resultado según el contrato de la herramienta.')}</small>
      </article>`).join('') : '<div class="empty-state">No encontré coincidencias claras. NODO no inventa herramientas; al preparar la conexión conservará un catálogo más amplio para que puedas revisar.</div>';
    const stageCards = stages.map((stage) => {
      const deps = (stage.depends_on || []).map((id) => `Etapa ${String(id).replace('stage_', '')}`).join(', ');
      const stageTools = (stage.tools || []).join(', ');
      return `<article class="relay-plan-stage"><div class="relay-plan-stage-head"><span>ETAPA ${Number(stage.number) || ''}</span><span class="relay-plan-stage-state ${stage.tool_match === 'matched' ? 'is-matched' : 'is-unmatched'}">${stage.tool_match === 'matched' ? 'CAPACIDAD DETECTADA' : 'REVISAR CAPACIDADES'}</span></div><b>${core.safe(stage.title)}</b><small>${core.safe(stage.objective || '')}</small><small>Dependencias: ${core.safe(deps || 'Ninguna explícita')}</small><small>Herramientas: ${core.safe(stageTools || 'Sin coincidencia firme')}</small><small>${core.safe(stage.expected_output || '')}</small></article>`;
    }).join('') || '<div class="empty-state">No fue posible dividir la tarea en etapas fiables.</div>';
    const stepCards = steps.map((step) => `
      <div class="relay-plan-step"><span>${Number(step.number) || ''}</span><div><b>${core.safe(step.title)}</b><small>${core.safe(step.expected_output || '')}</small>${step.tools?.length ? `<small>Herramientas: ${core.safe(step.tools.join(', '))}</small>` : ''}</div></div>`).join('');
    const approvalCards = approvals.map((item) => `<div class="relay-plan-approval-point"><b>${core.safe(item.stage_id || 'Etapa')}</b><small>Se solicita aprobación local antes de cada llamada.</small><small>Herramientas: ${core.safe((item.tools || []).join(', '))}</small>${item.additional_privileged_review ? '<small class="is-privileged">Incluye permisos elevados: requiere revisión adicional.</small>' : ''}</div>`).join('') || '<p class="relay-plan-note">No hay herramientas asignadas a etapas; la vista previa no autoriza ni ejecuta acciones.</p>';

    core.setHtml(host, `
      <div class="relay-plan-overview">
        <div class="relay-plan-overview-title"><div><span class="eyebrow">PLAN · ${core.safe(plan.platform_label || 'IA')}</span><h5>${core.safe(plan.task || 'Tarea')}</h5></div><span class="relay-plan-status">VISTA PREVIA · NO EJECUTABLE</span></div>
        <div class="relay-plan-metrics">
          <div><small>Herramientas sugeridas</small><b>${Number(plan.selection?.tools_suggested || 0)}</b><span>de ${Number(plan.selection?.tools_total || 0)} disponibles</span></div>
          <div><small>Contexto estimado</small><b>${Number(usage.input_tokens_min || 0).toLocaleString()}–${Number(usage.input_tokens_max || 0).toLocaleString()}</b><span>tokens de entrada aprox.</span></div>
          <div><small>Coste monetario</small><b>${money}</b><span>No hay tarifa/modelo configurado</span></div>
          <div><small>Etapas detectadas</small><b>${Number(plan.selection?.subtasks_detected || 1)}</b><span>Ruta crítica: ${Number(workflow.critical_path_length || 1)} etapa(s)</span></div>
        </div>
        <p class="relay-plan-note">${core.safe(usage.label || 'Estimación orientativa; no es una medición del proveedor.')} No se realiza ninguna inferencia en esta etapa.</p>
        <p class="relay-plan-note">${core.safe(catalogueBudgetNote)}</p>
        <div class="relay-plan-section"><h6>Herramientas y permisos</h6><div class="relay-plan-tools">${toolCards}</div></div>
        <div class="relay-plan-section"><h6>Descomposición inteligente y dependencias</h6><div class="relay-plan-stages">${stageCards}</div><p class="relay-plan-note">Ruta crítica: ${core.safe((workflow.critical_path || []).map((id) => `Etapa ${String(id).replace('stage_', '')}`).join(' → ') || 'No determinada')}.</p></div>
        <div class="relay-plan-section"><h6>Secuencia general del relay</h6><div class="relay-plan-steps">${stepCards}</div></div>
        <div class="relay-plan-section"><h6>Puntos de aprobación humana</h6><div class="relay-plan-approvals">${approvalCards}</div></div>
        ${(optimization.notes || []).length ? `<div class="relay-plan-section"><h6>Optimizaciones detectadas</h6><ul>${optimization.notes.map(item => `<li>${core.safe(item)}</li>`).join('')}</ul></div>` : ''}
        <div class="relay-plan-section"><h6>Permisos agregados</h6><p class="relay-plan-scope-list">${scopes.length ? scopes.map(core.safe).join(' · ') : 'No se detectaron permisos específicos en las herramientas sugeridas.'}</p></div>
        <div class="relay-plan-section"><h6>Resultados que recibirás</h6><ul>${(plan.expected_outputs || []).map(item => `<li>${core.safe(item)}</li>`).join('')}</ul></div>
        ${(plan.warnings || []).length ? `<div class="relay-plan-warnings"><b>Antes de continuar</b><ul>${plan.warnings.map(item => `<li>${core.safe(item)}</li>`).join('')}</ul></div>` : ''}
        <p class="relay-plan-approval">NODO no ejecuta este plan. La IA solo propondrá llamadas; cada llamada se valida y requiere tu aprobación local antes de ejecutarse.</p>
      </div>`);
    useButton.disabled = !plan.selection?.matched;
    if (!plan.selection?.matched) {
      const note = document.createElement('p');
      note.className = 'relay-plan-approval';
      note.textContent = 'Para evitar enviar un catálogo enorme o herramientas elegidas al azar, afiná la descripción y volvé a diseñar el plan. También podés preparar una conexión manual desde el botón inferior.';
      host.querySelector('.relay-plan-overview')?.append(note);
    }
  }

  async function loadWebFreeRelayHistory() {
    const select = core.$('#webFreeRelayHistory');
    if (!select) return [];
    try {
      const result = await core.api('/api/chatgpt-free-relay/sessions?limit=12');
      const sessions = (result.sessions || []).filter(item => item.status === 'active' && Date.parse(item.expires_at) > Date.now());
      core.setHtml(select, sessions.length
        ? sessions.map(item => `<option value="${core.safe(item.session_id)}">${core.safe(item.platform || 'IA')} · ${core.safe(item.created_at || '')} · ${Number(item.tools_count || 0)} herramientas</option>`).join('')
        : '<option value="">No hay sesiones activas</option>');
      core.$('#webFreeRelayHistoryLoadBtn').disabled = sessions.length === 0;
      if (core.state.webFreeRelay.sessionId && sessions.some(item => item.session_id === core.state.webFreeRelay.sessionId)) select.value = core.state.webFreeRelay.sessionId;
      return sessions;
    } catch {
      core.setHtml(select, '<option value="">No se pudo cargar el historial</option>');
      core.$('#webFreeRelayHistoryLoadBtn').disabled = true;
      return [];
    }
  }

  async function refreshWebFreeRelay() {
    if (!core.state.webFreeRelay.sessionId) return;
    try {
      core.state.webFreeRelay.copiedSessionId = localStorage.getItem('nodo_web_free_relay_copied_session_id') === core.state.webFreeRelay.sessionId ? core.state.webFreeRelay.sessionId : null;
      core.state.webFreeRelay.resultsCopiedSessionId = localStorage.getItem('nodo_web_free_relay_results_session_id') === core.state.webFreeRelay.sessionId ? core.state.webFreeRelay.sessionId : null;
    } catch { core.state.webFreeRelay.copiedSessionId = null; core.state.webFreeRelay.resultsCopiedSessionId = null; }
    const result = await core.api(`/api/chatgpt-free-relay/sessions/${encodeURIComponent(core.state.webFreeRelay.sessionId)}`);
    if (result.package) {
      core.state.webFreeRelay.package = result.package;
      core.$('#webFreeRelayPrompt').value = result.prompt || '';
      core.$('#webFreeRelayDownloadCatalogBtn').disabled = false;
      core.$('#webFreeRelayCopyCatalogBtn').disabled = false;
      core.$('#webFreeRelayCopyPromptBtn').disabled = false;
      core.$('#webFreeRelayCopyPackageBtn').disabled = false;
      core.$('#webFreeRelayCopyOpenBtn').disabled = false;
    }
    renderWebFreeRelay(result);
    return result;
  }

  async function restoreWebFreeRelay() {
    if (!core.state.token || core.state.webFreeRelay.restoreAttempted) return;
    core.state.webFreeRelay.restoreAttempted = true;
    try {
      const sessions = await loadWebFreeRelayHistory();
      const storedSessionIsActive = sessions.some(item => item.session_id === core.state.webFreeRelay.sessionId);
      if (!core.state.webFreeRelay.sessionId || !storedSessionIsActive) core.state.webFreeRelay.sessionId = sessions[0]?.session_id || null;
      if (!core.state.webFreeRelay.sessionId) return;
      try { localStorage.setItem('nodo_web_free_relay_session_id', core.state.webFreeRelay.sessionId); } catch {}
      await refreshWebFreeRelay();
      await loadWebFreeRelayHistory();
      core.$('#webFreeRelayImportResult').textContent = 'Tu última sesión activa fue recuperada. Podés continuar sin preparar el catálogo otra vez.';
    } catch (error) {
      core.state.webFreeRelay.package = null;
      core.state.webFreeRelay.session = null;
      core.state.webFreeRelay.sessionId = null;
      try { localStorage.removeItem('nodo_web_free_relay_session_id'); } catch {}
      core.$('#webFreeRelayMeta').textContent = 'La sesión anterior ya no está disponible. Prepará una conexión nueva.';
    }
  }

  function downloadJson(filename, value) {
    const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a'); anchor.href = url; anchor.download = filename;
    document.body.appendChild(anchor); anchor.click(); anchor.remove(); URL.revokeObjectURL(url);
  }

  async function createWebFreeRelaySession({ demo = false, maxTools = 36, budgetTokens = null } = {}) {
    const taskHint = demo
      ? 'Diagnosticar salud del runtime, almacenamiento local, registro de herramientas y conectores'
      : (core.$('#webFreeRelayTaskHint').value.trim() || null);
    const payload = {
      platform: core.$('#webFreeRelayPlatform').value,
      access_mode: demo ? 'starter' : core.$('#webFreeRelayAccess').value,
      task_hint: taskHint,
      max_tools: Math.max(1, Math.min(36, Number(maxTools) || 36)),
    };
    if (Number.isInteger(Number(budgetTokens)) && Number(budgetTokens) >= 512 && Number(budgetTokens) <= 30000) {
      payload.catalogue_budget_tokens = Number(budgetTokens);
    }
    if (demo) {
      core.$('#webFreeRelayAccess').value = 'starter';
      core.$('#webFreeRelayTaskHint').value = taskHint;
    }
    const result = await core.api('/api/chatgpt-free-relay/sessions', { method: 'POST', body: JSON.stringify(payload) });
    core.state.webFreeRelay.package = result.package;
    core.state.webFreeRelay.sessionId = result.package.session_id;
    core.state.webFreeRelay.session = null;
    core.state.webFreeRelay.copiedSessionId = null;
    core.state.webFreeRelay.resultsCopiedSessionId = null;
    try {
      localStorage.setItem('nodo_web_free_relay_session_id', core.state.webFreeRelay.sessionId);
      localStorage.removeItem('nodo_web_free_relay_copied_session_id');
      localStorage.removeItem('nodo_web_free_relay_results_session_id');
    } catch {}
    core.$('#webFreeRelayPrompt').value = result.prompt;
    core.$('#webFreeRelayDownloadCatalogBtn').disabled = false;
    core.$('#webFreeRelayCopyCatalogBtn').disabled = false;
    core.$('#webFreeRelayCopyPromptBtn').disabled = false;
    core.$('#webFreeRelayCopyPackageBtn').disabled = false;
    core.$('#webFreeRelayCopyOpenBtn').disabled = false;
    core.$('#webFreeRelayImportBtn').disabled = false;
    core.$('#webFreeRelayPasteImportBtn').disabled = false;
    core.$('#webFreeRelayRefreshBtn').disabled = false;
    const budgetMessage = result.package?.catalogue_budget_applied
      ? `presupuesto aplicado: ${Number(result.package.catalogue_tokens_estimated || 0).toLocaleString()} tokens de catálogo estimados`
      : (budgetTokens ? `presupuesto no aplicado (${(result.package?.catalogue_budget_reason || 'sin coincidencia segura')}); revisá el catálogo amplio antes de enviarlo` : 'sin presupuesto de catálogo definido');
    core.$('#webFreeRelayImportResult').textContent = `Conexión lista: ${Number(result.tools_count)} de ${Number(result.tools_total_count || result.tools_count)} herramientas · ${result.task_filtered ? 'catálogo reducido para esta tarea' : 'catálogo completo'} · ${budgetMessage} · ${result.package.platform_label} · ${result.access_mode === 'starter' ? 'solo lectura' : 'modo avanzado'}.`;
    renderWebFreeRelay(null);
    await loadWebFreeRelayHistory();
    return result;
  }

  function buildRelayRepairPrompt(rejected) {
    const issues = (rejected || []).map(item => ({ call_id: item.call_id, tool: item.tool, problem: item.issue }));
    return `Corregí exclusivamente estas llamadas rechazadas por NODO. No inventes herramientas ni argumentos. Usá el catálogo original de esta conversación y respetá exactamente los inputSchema. Devolvé SOLO JSON válido con schema nodo.chatgpt-free.tool-requests.v1, session_id ${core.state.webFreeRelay.sessionId} y requests[]. No repitas llamadas que ya fueron importadas.

ERRORES DE VALIDACIÓN:
${JSON.stringify(issues, null, 2)}`;
  }

  async function importWebFreeRelayText(rawText, sourceLabel) {
    if (!core.state.webFreeRelay.sessionId) { core.toast('Prepará primero una conexión.'); return; }
    const normalized = String(rawText || '').trim();
    if (!normalized) throw new Error('Pegá la respuesta completa de la IA.');
    if (normalized.length > 64 * 1024) throw new Error('La respuesta supera el máximo local de 64 KiB. Pedile a la IA un paquete más pequeño (máximo 8 llamadas).');
    const result = await core.api(`/api/chatgpt-free-relay/sessions/${encodeURIComponent(core.state.webFreeRelay.sessionId)}/import-text`, { method: 'POST', body: JSON.stringify({ raw_text: normalized }) });
    const warnings = (result.warnings || []).join(' ');
    const rejected = result.rejected || [];
    core.$('#webFreeRelayCopyRepairBtn').disabled = rejected.length === 0;
    if (rejected.length) {
      core.$('#webFreeRelayRepairPrompt').value = buildRelayRepairPrompt(rejected);
      core.$('#webFreeRelayRepairPrompt').hidden = false;
    } else {
      core.$('#webFreeRelayRepairPrompt').hidden = true;
      core.$('#webFreeRelayRepairPrompt').value = '';
    }
    core.$('#webFreeRelayImportResult').textContent = `${result.imported_count} llamada(s) correctas importadas como pendientes desde ${sourceLabel}; ${result.rejected_count || 0} rechazadas. ${warnings} No se ejecutó ninguna. Revisá las pendientes abajo.`;
    await refreshWebFreeRelay();
    core.toast(`${result.imported_count} llamada(s) importadas; ${result.rejected_count || 0} rechazadas.`);
  }

    return {
      buildRelayRepairPrompt, createWebFreeRelaySession, downloadJson, importWebFreeRelayText, refreshWebFreeRelay,
      renderWebFreeRelayPlan, renderWebFreeRelayProgress, restoreWebFreeRelay,
    };
  };
})();
