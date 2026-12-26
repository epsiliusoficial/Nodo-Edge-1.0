// Assistant and its workflows.
(() => {
  const modules = (window.NodoModules ||= {});
  modules.assistant = (core) => {

  function assistantConfig() {
    const provider = core.$('#assistantProvider').value;
    const model = core.$('#assistantModel').value.trim();
    const objective = core.$('#assistantObjective').value;
    const routeObjective = objective === 'cost' ? 'token_efficiency' : objective;
    if (provider !== 'auto' && !model) throw new Error('Ingresá el identificador exacto del modelo configurado en el servidor.');
    return { provider, model: model || null, objective, routeObjective };
  }

  function updateAssistantProviderMode() {
    const automatic = core.$('#assistantProvider')?.value === 'auto';
    const modelField = document.querySelector('#assistantModel')?.closest('.model-field');
    const modelInput = core.$('#assistantModel');
    if (modelField) modelField.hidden = automatic;
    if (modelInput) { modelInput.required = !automatic; modelInput.disabled = automatic; }
    const note = core.$('#adaptiveRoutingNote');
    if (note) note.textContent = automatic
      ? 'NODO elegirá un modelo según tus ejecuciones reales. Necesita al menos tres ejecuciones completadas por modelo; no inventa mediciones ni estima precios en dólares.'
      : 'También podés elegir Auto para que NODO compare los resultados observados de tus propios modelos.';
  }

  function assistantMemoryConfig(query) {
    const projectId = core.$('#assistantProjectId')?.value.trim() || '';
    if (!projectId) return {};
    if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(projectId)) throw new Error('El ID de memoria debe ser un identificador de proyecto válido (1-64 caracteres).');
    return { memory_project_id: projectId, memory_query: String(query || '').trim().slice(0, 4000), memory_limit: 5 };
  }

  function assistantIcon(role) {
    if (role === 'assistant') return '<img class="assistant-brand-avatar" src="/static/nodo-mark.svg?v=1.0.0" alt="">';
    const icon = role === 'user' ? 'file' : 'shield';
    return `<svg class="ui-icon" aria-hidden="true"><use href="/static/icons.svg#icon-${icon}"></use></svg>`;
  }

  function addAssistantMessage(role, text, meta = '') {
    const thread = core.$('#assistantThread');
    const welcome = thread.querySelector('.workspace-welcome');
    if (welcome) welcome.remove();
    const article = document.createElement('article');
    article.className = `assistant-message ${role}`;
    const avatar = document.createElement('div'); avatar.className = 'message-avatar'; avatar.setAttribute('role', 'img'); avatar.setAttribute('aria-label', role === 'user' ? 'Tu mensaje' : role === 'system' ? 'Aviso de NODO' : 'Asistente NODO'); core.setHtml(avatar, assistantIcon(role));
    const content = document.createElement('div'); content.className = 'message-content';
    const body = document.createElement('div'); body.textContent = String(text ?? ''); content.appendChild(body);
    if (meta) { const note = document.createElement('small'); note.className = 'message-meta'; note.textContent = meta; content.appendChild(note); }
    article.append(avatar, content); thread.appendChild(article); thread.scrollTop = thread.scrollHeight;
    core.assistantState.messages.push({ role, content: String(text ?? '') });
    if (core.assistantState.messages.length > 30) core.assistantState.messages.splice(0, core.assistantState.messages.length - 30);
    return article;
  }

  function setAssistantBusy(value, label = '') {
    core.assistantState.busy = value;
    const send = core.$('#sendAssistantBtn');
    send.disabled = value;
    core.setHtml(send, value ? 'Procesando…' : '<svg class="ui-icon"><use href="/static/icons.svg#icon-send"></use></svg> Enviar');
    if (label) core.$('#workspaceTitle').textContent = label;
    else core.$('#workspaceTitle').textContent = 'Un espacio para pensar, planificar y ejecutar.';
  }

  function requestIdempotencyKey(prefix) {
    const suffix = (window.crypto && crypto.randomUUID) ? crypto.randomUUID().replaceAll('-', '') : `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 12)}`;
    return `${prefix}-${suffix}`.slice(0, 96);
  }

  async function sendAssistantMessage(event) {
    event?.preventDefault();
    if (core.assistantState.busy) return;
    const prompt = core.$('#assistantPrompt').value.trim();
    if (!prompt) return;
    let config, memoryConfig;
    try { config = assistantConfig(); memoryConfig = assistantMemoryConfig(prompt); } catch (error) { core.toast(error.message); return; }
    core.$('#assistantPrompt').value = '';
    addAssistantMessage('user', prompt);
    const history = core.assistantState.messages.slice(-9).map((item) => `${item.role === 'user' ? 'USUARIO' : 'ASISTENTE'}: ${item.content}`).join('\n\n');
    setAssistantBusy(true, 'NODO está preparando una respuesta…');
    const pending = addAssistantMessage('assistant', 'Procesando la solicitud con el proveedor configurado…', `${config.provider} · ${config.model}`);
    try {
      const result = await core.api('/api/ai/execute', { method: 'POST', body: JSON.stringify({
        prompt: history, provider: config.provider, model: config.model, objective: config.objective, route_objective: config.routeObjective,
        system_prompt: core.assistantSystem, max_output_tokens: 2400, timeout_seconds: 90,
        openai_api: 'responses', output_format: 'text', idempotency_key: requestIdempotencyKey('ui-chat'),
        ...memoryConfig
      }) });
      const completion = typeof result.completion === 'string' ? result.completion : 'El proveedor no devolvió un texto utilizable.';
      pending.querySelector('.message-content > div').textContent = completion;
      const status = result.delivery_status || result.run?.delivery_status || result.status || 'unknown';
      const gate = result.quality_gate?.accepted === true ? 'control estructural aprobado' : 'revisión de calidad requerida';
      const remembered = Number(result.memory_context?.used || 0);
      const usedProvider = result.run?.provider || config.provider;
      const usedModel = result.run?.model || config.model || 'selección adaptativa';
      const routeScore = result.adaptive_route?.selected?.score;
      const routeMeta = Number.isFinite(routeScore) ? ` · ruta ${routeScore}/100` : '';
      pending.querySelector('.message-meta').textContent = `${usedProvider} · ${usedModel} · ${status} · ${gate}${routeMeta}${memoryConfig.memory_project_id ? ` · ${remembered} recuerdos aplicados` : ''}`;
      core.assistantState.messages[core.assistantState.messages.length - 1].content = completion;
      if (result.delivery_status === 'needs_review') addAssistantMessage('system', 'La respuesta requiere revisión. El control estructural no equivale a una verificación semántica.', 'QUALITY GATE');
      core.$('#assistantThread').scrollTop = core.$('#assistantThread').scrollHeight;
    } catch (error) {
      const adaptiveBlocked = error.code === 'adaptive_route_needs_evidence';
      const failure = adaptiveBlocked
        ? 'Auto todavía no puede elegir un modelo: necesita al menos tres ejecuciones reales completadas por modelo. No voy a inventar una recomendación. Seleccioná un proveedor y el ID del modelo que ya tengas configurado, o ejecutá tareas reales para reunir evidencia.'
        : `No se pudo completar la inferencia: ${error.message}`;
      pending.querySelector('.message-content > div').textContent = failure;
      pending.classList.add('system');
      if (adaptiveBlocked) {
        const choose = document.createElement('button');
        choose.type = 'button'; choose.className = 'button button-secondary';
        choose.textContent = 'Elegir proveedor y modelo';
        choose.addEventListener('click', () => { core.$('#assistantProvider')?.focus(); core.$('#assistantProvider')?.scrollIntoView({ behavior: 'smooth', block: 'center' }); });
        pending.querySelector('.message-content').appendChild(choose);
      }
      core.assistantState.messages[core.assistantState.messages.length - 1] = { role: 'system', content: failure };
    } finally { setAssistantBusy(false); }
  }










  async function recommendAssistantRoute() {
    const button = core.$('#recommendAssistantRouteBtn');
    const target = core.$('#adaptiveRouteResult');
    if (!button || !target) return;
    button.disabled = true;
    button.textContent = 'Analizando…';
    target.replaceChildren();
    try {
      const objective = core.$('#assistantObjective').value === 'cost' ? 'token_efficiency' : core.$('#assistantObjective').value;
      const result = await core.api('/api/ai/routes/recommend', { method: 'POST', body: JSON.stringify({ objective, window_days: 90 }) });
      const summary = document.createElement('p');
      summary.className = 'adaptive-route-summary';
      summary.textContent = result.status === 'route_available'
        ? `Recomendación: ${result.selected.provider} · ${result.selected.model} (${result.selected.score}/100). Evidencia: ${result.selected.completed_samples} ejecuciones completadas.`
        : 'Todavía no hay suficientes resultados propios para elegir un modelo con confianza.';
      target.appendChild(summary);
      for (const item of (result.candidates || []).slice(0, 5)) {
        const row = document.createElement('div');
        row.className = `adaptive-route-row${item.eligible ? ' is-eligible' : ' is-pending'}`;
        const name = document.createElement('b');
        name.textContent = `${item.provider} · ${item.model}`;
        const detail = document.createElement('small');
        detail.textContent = item.eligible
          ? `Puntaje ${item.score}/100 · ${item.completed_samples} completadas · aceptación ${(item.accepted_rate * 100).toFixed(0)}% · ${item.median_latency_ms ?? '—'} ms · carga ${item.capacity_pressure == null ? 'sin dato' : `${Math.round(item.capacity_pressure * 100)}%`}`
          : `${item.completed_samples} de ${item.sample_count} completadas · ${item.exclusion_reason || 'sin evidencia suficiente'}`;
        row.append(name, detail);
        target.appendChild(row);
      }
      if (!result.candidates?.length) {
        const empty = document.createElement('small');
        empty.textContent = 'No hay ejecuciones anteriores para comparar. Probá primero un proveedor manualmente.';
        target.appendChild(empty);
      }
      if (result.objective === 'token_efficiency') {
        const note = document.createElement('small');
        note.textContent = 'La eficiencia usa tokens reportados como aproximación; no representa un costo monetario.';
        target.appendChild(note);
      }
    } catch (error) {
      const message = document.createElement('small');
      message.textContent = `No se pudo analizar la ruta: ${error.message}`;
      target.appendChild(message);
    } finally {
      button.disabled = false;
      button.textContent = 'Analizar mis modelos';
    }
  }

  async function loadAssistantProviders() {
    const ids = { openai: '#providerOpenaiStatus', anthropic: '#providerAnthropicStatus', ollama: '#providerOllamaStatus' };
    try {
      const result = await core.api('/api/ai/providers');
      for (const provider of result.providers || []) {
        const node = core.$(ids[provider.provider]); if (!node) continue;
        node.textContent = provider.configured ? 'Configurado' : 'No configurado';
        node.className = provider.configured ? 'status-ready' : 'status-missing';
      }
    } catch (error) {
      Object.values(ids).forEach(selector => { const node = core.$(selector); if (node) { node.textContent = error.status === 403 ? 'Sin permiso' : 'No disponible'; node.className = 'status-unknown'; } });
    }
  }

    return {
      loadAssistantProviders, recommendAssistantRoute, requestIdempotencyKey, sendAssistantMessage, updateAssistantProviderMode,
      };
  };
})();
