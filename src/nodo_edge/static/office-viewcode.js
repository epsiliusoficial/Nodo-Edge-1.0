(() => {
  'use strict';
  const $ = (selector, root = document) => root.querySelector(selector);
  const { setHtml } = window.NodoSecureRendering;
  const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[char]));
  const token = () => sessionStorage.getItem('nodo_token') || '';
  const request = async (path, options = {}) => {
    const response = await fetch(path, {
      ...options,
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token()}`, ...(options.headers || {}) },
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.detail || `HTTP ${response.status}`);
    return body;
  };
  const notify = (message) => {
    const toast = $('#toast');
    if (!toast) return;
    toast.textContent = message;
    toast.classList.add('is-visible');
    window.clearTimeout(notify.timer);
    notify.timer = window.setTimeout(() => toast.classList.remove('is-visible'), 2800);
  };
  const updateHomeMetric = (id, value, hint) => { const el = $(`#${id}`); if (el) el.textContent = String(value); const note = $(`#${id}Hint`); if (note && hint) note.textContent = hint; };

  function renderUniversalProviders() {
    const target = $('#universalAiProviders');
    if (!target) return;
    request('/api/ai/providers').then((data) => {
      const names = {
        openai: ['OpenAI', 'Responses y Chat Completions'],
        anthropic: ['Anthropic', 'Messages API'],
        ollama: ['Ollama', 'Inferencia local por loopback'],
        'openai-compatible': ['OpenAI-compatible', 'Gateway REST configurable por entorno'],
      };
      setHtml(target, (data.providers || []).map((provider) => {
        const meta = names[provider.provider] || [provider.provider, provider.protocol || 'Adaptador'];
        const ready = provider.configured ? 'Configurado' : 'No configurado';
        const cls = provider.configured ? 'provider-state is-ready' : 'provider-state';
        return `<article class="universal-provider"><div><b>${escapeHtml(meta[0])}</b><span>${escapeHtml(meta[1])}</span></div><i class="${cls}">${ready}</i><small>${escapeHtml(provider.credential_source || 'MCP / cliente externo')}</small></article>`;
      }).join('') || '<div class="empty-state">No se encontraron adaptadores.</div>');
    }).catch((error) => {
      setHtml(target, `<div class="empty-state">No se pudo leer el estado de los proveedores: ${escapeHtml(error.message)}</div>`);
    });
  }


  function $$(selector, root = document) { return [...root.querySelectorAll(selector)]; }

  function renderCodeFeed(data) {
    const events = data.events || [];
    $('#viewcodeEventCount').textContent = String(events.length);
    $('#viewcodeChangeCount').textContent = String(events.filter((item) => item.event_type === 'change.proposed').length);
    updateHomeMetric('homeMetricEvents', events.length, events.length ? 'Acciones visibles en Viewcode' : 'Todavía no hay eventos');
    $('#viewcodeCoverage').textContent = data.coverage || 'Cobertura de cambios informados por NODO.';
    if (!events.length) {
      setHtml($('#viewcodeFeed'), '<div class="empty-state">Todavía no hay acciones MCP/API registradas para esta credencial.</div>');
      return;
    }
    setHtml($('#viewcodeFeed'), events.map((event) => {
      const proposed = event.event_type === 'change.proposed';
      const decision = event.status === 'proposed' && proposed;
      const badge = event.status === 'approved' ? 'approved' : (event.status === 'rejected' || event.status === 'rolled_back' ? 'rejected' : (event.status === 'failed' || event.status === 'denied' ? 'failed' : 'observed'));
      const compare = proposed ? `<div class="viewcode-compare"><div><small>ANTES</small><pre>${escapeHtml(event.before || '(archivo nuevo)')}</pre></div><div><small>PROPUESTA</small><pre>${escapeHtml(event.after || '(eliminado)')}</pre></div></div>` : '';
      const actions = decision ? `<div class="viewcode-actions"><button class="button button-secondary" type="button" data-viewcode-decision="approved" data-event-id="${escapeHtml(event.event_id)}">Aprobar propuesta</button><button class="button button-danger" type="button" data-viewcode-decision="rejected" data-event-id="${escapeHtml(event.event_id)}">Rechazar</button></div>` : '';
      const validateChange = proposed && !['rejected', 'rolled_back'].includes(event.status) ? `<div class="viewcode-actions"><button class="button button-secondary" type="button" data-viewcode-validate data-event-id="${escapeHtml(event.event_id)}">Probar copia aislada</button><small>Valida hashes y sintaxis sin ejecutar código ni tocar tu proyecto.</small></div>` : '';
      const exportPatch = proposed && event.status === 'approved' ? `<div class="viewcode-actions"><button class="button button-secondary" type="button" data-viewcode-export-patch data-event-id="${escapeHtml(event.event_id)}">Descargar patch aprobado</button><small>Exporta la diferencia; no modifica archivos.</small></div>` : ''; 
      return `<article class="viewcode-event ${proposed ? 'is-change' : ''}"><div class="viewcode-event-head"><div><span class="viewcode-action">${escapeHtml(event.action)}</span><b>${escapeHtml(event.target || 'operación NODO')}</b></div><span class="viewcode-state ${badge}">${escapeHtml(event.status)}</span></div><p>${escapeHtml(event.summary)}</p><small class="viewcode-time">${escapeHtml(event.created_at)} · ${escapeHtml(event.event_id)}</small>${compare}${event.decision_note ? `<div class="viewcode-decision-note">${escapeHtml(event.decision_note)}</div>` : ''}${actions}${validateChange}${exportPatch}<details class="viewcode-integrity"><summary>Huella de integridad</summary><code>${escapeHtml(event.event_hash)}</code><small>Anterior: ${escapeHtml(event.previous_hash)}</small></details></article>`;
    }).join(''));
  }
  async function loadViewcode() {
    try { renderCodeFeed(await request('/api/viewcode/changes?limit=120')); }
    catch (error) { setHtml($('#viewcodeFeed'), `<div class="empty-state">No se pudo cargar Viewcode: ${escapeHtml(error.message)}</div>`); }
  }
  async function verifyViewcode() {
    try {
      const result = await request('/api/viewcode/verify');
      const state = $('#viewcodeChainState');
      state.textContent = result.valid ? `VÁLIDA · ${result.checked_events}` : 'ERROR';
      state.classList.toggle('is-invalid', !result.valid);
      notify(result.valid ? 'El historial de Viewcode está íntegro.' : `Integridad rota en ${result.failed_event || 'un evento'}.`);
    } catch (error) { notify(`No se pudo verificar: ${error.message}`); }
  }

  function loadAuthenticatedOfficeData() {
    if (!token()) return;
    renderUniversalProviders();
    loadViewcode();
  }
  window.addEventListener('nodo:authenticated', loadAuthenticatedOfficeData);
  window.addEventListener('nodo:logged-out', () => {
    if ($('#viewcodeFeed')) setHtml($('#viewcodeFeed'), '<div class="empty-state">Iniciá sesión para consultar Viewcode.</div>');
  });
  document.addEventListener('DOMContentLoaded', () => {
    if (token()) loadAuthenticatedOfficeData();
    $('#viewcodeRefresh')?.addEventListener('click', loadViewcode);
    $('#viewcodeVerify')?.addEventListener('click', verifyViewcode);
    $('#viewcodeFeed')?.addEventListener('click', async (event) => {
      const validateButton = event.target.closest('[data-viewcode-validate]');
      if (validateButton) {
        validateButton.disabled = true;
        try {
          const result = await request(`/api/viewcode/changes/${encodeURIComponent(validateButton.dataset.eventId)}/validate`, { method: 'POST', body: '{}' });
          const passed = (result.checks || []).filter((item) => item.status === 'passed').length;
          const failed = (result.checks || []).filter((item) => item.status === 'failed').length;
          const skipped = (result.checks || []).filter((item) => item.status === 'skipped').length;
          const note = `Validación ${result.status}: ${passed} correctas, ${failed} fallidas, ${skipped} omitidas. No se ejecutó código ni se modificó el proyecto.`;
          notify(note);
          await loadViewcode();
        } catch (error) { notify(`No se pudo validar la copia: ${error.message}`); }
        finally { validateButton.disabled = false; }
        return;
      }
      const exportButton = event.target.closest('[data-viewcode-export-patch]');
      if (exportButton) {
        exportButton.disabled = true;
        try {
          const response = await fetch(`/api/viewcode/changes/${encodeURIComponent(exportButton.dataset.eventId)}/patch`, {
            headers: { 'Authorization': `Bearer ${token()}` },
          });
          if (!response.ok) {
            const body = await response.json().catch(() => ({}));
            throw new Error(body.detail || `HTTP ${response.status}`);
          }
          const blob = await response.blob();
          const url = URL.createObjectURL(blob);
          const link = document.createElement('a');
          link.href = url;
          link.download = 'nodo-viewcode-approved.patch';
          document.body.append(link);
          link.click();
          link.remove();
          URL.revokeObjectURL(url);
          notify('Patch descargado. Revisalo antes de aplicarlo en tu proyecto.');
        } catch (error) { notify(`No se pudo exportar el patch: ${error.message}`); }
        finally { exportButton.disabled = false; }
        return;
      }
      const button = event.target.closest('[data-viewcode-decision]');
      if (!button) return;
      button.disabled = true;
      try {
        await request(`/api/viewcode/changes/${encodeURIComponent(button.dataset.eventId)}/decision`, { method: 'POST', body: JSON.stringify({ decision: button.dataset.viewcodeDecision, note: `Decisión desde Viewcode: ${button.dataset.viewcodeDecision}` }) });
        notify('Guardé tu decisión. Los archivos no se modificaron.');
        await loadViewcode();
      } catch (error) { button.disabled = false; notify(`No se pudo registrar la decisión: ${error.message}`); }
    });
  });
})();
