// Devices, tools, diagnostics and system status.
(() => {
  const modules = (window.NodoModules ||= {});
  modules.monitor = (core) => {
  function renderDevices(devices) {
    core.state.devices = devices;
    core.setHtml(core.$('#deviceList'), devices.map((device) => {
      const reading = device.latest_reading;
      const temperature = reading ? `${Number(reading.temperature).toFixed(1)}°` : '—';
      const hot = reading && Number(reading.temperature) >= Number(device.temperature_warning);
      return `<article class="device-row"><div class="device-symbol">${core.iconFor(device.kind)}</div><div class="device-info"><b>${core.safe(device.name)}</b><small>${core.safe(device.location)} · ${core.safe(device.id)}</small></div><div class="device-reading"><strong>${temperature}</strong><small>${reading ? core.formatTime(reading.recorded_at) : 'Esperando lectura'}</small></div><span class="device-status ${hot ? 'alert' : ''}" title="${hot ? 'Supera umbral' : 'En línea'}"></span></article>`;
    }).join('') || '<div class="empty-state">No hay dispositivos registrados.</div>');
  }

  function renderEvents(events) {
    core.state.events = events;
    core.setHtml(core.$('#eventList'), events.slice(0, 12).map((event) => `<div class="event-row"><span class="event-mark ${core.safe(event.level)}"></span><div class="event-body"><b>${core.safe(event.message)}</b><small>${core.safe(event.event_type)}</small></div><span class="event-time">${core.formatTime(event.created_at)}</span></div>`).join('') || '<div class="empty-state">Todavía no hay actividad.</div>');
  }

  function toolSearchTerms(query) {
    const normalized = core.normalizeToolSearch(query);
    const terms = new Set(normalized.split(/\s+/).filter(term => term.length > 1));
    for (const [alias, expansions] of Object.entries(core.TOOL_SEARCH_ALIASES)) {
      if (normalized.includes(alias)) expansions.forEach(term => terms.add(term));
    }
    return [...terms];
  }

  function renderTools(tools) {
    const rows = Array.isArray(tools) ? tools : [];
    core.toolCatalogState.rows = rows;
    core.$('#toolCount').textContent = rows.length;
    core.$('#toolBadge').textContent = `${rows.length} herramientas`;
    if (core.toolCatalogState.status.size) drawToolCatalog();
    loadToolStatus();
  }

  // What each tool has proved and whether this account can use it: the server decides both.
  async function loadToolStatus() {
    const [report] = await Promise.all([core.optionalApi('/api/tools/status').catch(() => null), core.visuals.load()]);
    if (!Array.isArray(report?.tools)) { drawToolCatalog(); return; }
    core.toolCatalogState.status = new Map(report.tools.map(item => [item.name, item]));
    core.toolCatalogState.statusLabels = report.labels || {};
    const blocked = core.$('[data-tool-filter="blocked"]');
    if (blocked) blocked.textContent = `No disponibles (${report.tools.filter(item => item.availability?.state !== 'available').length})`;
    drawToolCatalog();
    core.visuals.drawGallery(core.toolCatalogState.status);
  }

  const FIRST_CARDS = 6;
  let openFamily = '';
  document.addEventListener('click', event => {
    const family = event.target.closest('[data-tool-family]');
    const picture = event.target.closest('[data-gallery-tool]');
    if (family) {
      const { toolFamily } = family.dataset;
      openFamily = openFamily === toolFamily ? '' : toolFamily;
      drawToolCatalog();
      core.$(`.tool-family[data-tool-family="${toolFamily}"]`)?.focus();
    } else if (picture) {
      openFamily = '';
      core.$('#toolCatalogSearch').value = core.toolCatalogState.status.get(picture.dataset.galleryTool)?.title || '';
      drawToolCatalog();
    }
  });

  function toolMaturityMarkup(status) {
    if (!status) return '';
    const levels = Object.entries(core.toolCatalogState.statusLabels).map(([key, label]) =>
      `<li>${status.levels?.[key] ? 'Sí' : 'Pendiente'} · ${core.safe(label)}</li>`).join('');
    return `<ul class="tool-maturity" aria-label="Qué se comprobó de esta herramienta">${levels}</ul>`;
  }

  function drawToolCatalog() {
    const blockedView = core.toolCatalogState.filter === 'blocked';
    const rows = blockedView
      ? [...core.toolCatalogState.status.values()].filter(item => item.availability?.state !== 'available')
      : core.toolCatalogState.rows;
    const query = (core.$('#toolCatalogSearch')?.value || '').trim();
    const normalizedQuery = core.normalizeToolSearch(query);
    const searchTerms = toolSearchTerms(query);
    const filtered = rows.filter(tool => {
      const text = core.normalizeToolSearch(`${core.toolCatalogState.status.get(tool.name)?.title || ''} ${tool.name || ''} ${tool.description || ''}`);
      const searchMatch = !normalizedQuery || text.includes(normalizedQuery) || searchTerms.some(term => text.includes(term));
      const runtime = core.toolCatalogState.observed.get(tool.name);
      const hasObservations = Number(runtime?.calls || 0) > 0;
      const filterMatch = core.toolCatalogState.filter === 'favorites'
        ? core.toolCatalogState.favorites.has(tool.name)
        : core.toolCatalogState.filter === 'observed' ? hasObservations : true;
      return searchMatch && filterMatch;
    });
    const titled = tool => core.toolCatalogState.status.get(tool.name)?.title || String(tool.name || '');
    const alpha = (a, b) => titled(a).localeCompare(titled(b), 'es');
    const metric = (tool, key) => Number(core.toolCatalogState.observed.get(tool.name)?.[key] ?? -1);
    const score = tool => {
      const item = core.toolCatalogState.quality.get(tool.name);
      return item && Number(item.feedback_count || 0) > 0 ? Number(item.average_score ?? -1) : -1;
    };
    if (core.toolCatalogState.sort === 'used') filtered.sort((a, b) => metric(b, 'calls') - metric(a, 'calls') || alpha(a, b));
    else if (core.toolCatalogState.sort === 'success') filtered.sort((a, b) => {
      const ar = metric(a, 'calls'), br = metric(b, 'calls');
      const as = ar > 0 ? metric(a, 'successes') / ar : -1;
      const bs = br > 0 ? metric(b, 'successes') / br : -1;
      return bs - as || alpha(a, b);
    });
    else if (core.toolCatalogState.sort === 'rated') filtered.sort((a, b) => score(b) - score(a) || alpha(a, b));
    else if (core.toolCatalogState.sort === 'az') filtered.sort(alpha);
    const summary = core.$('#toolCatalogSummary');
    if (summary) summary.textContent = `${filtered.length.toLocaleString('es-AR')} de ${rows.length.toLocaleString('es-AR')} herramientas · ${core.toolCatalogState.favorites.size} guardadas`;
    const { FAMILIES, familyOf, iconOf, icon, art } = core.visuals;
    const counts = new Map(FAMILIES.map(family => [family.id, 0]));
    filtered.forEach(tool => { const id = familyOf(String(tool.name || '')).id; counts.set(id, counts.get(id) + 1); });
    if (!counts.get(openFamily)) openFamily = '';
    core.setHtml(core.$('#toolFamilies'), FAMILIES.filter(family => counts.get(family.id)).map(family =>
      `<button type="button" class="tool-family tone-${family.tone}" data-tool-family="${family.id}" aria-pressed="${family.id === openFamily}">${icon(family.icon)}<b>${core.safe(family.title)}</b><small>${counts.get(family.id)}</small></button>`).join(''));
    const drawTool = tool => {
      const name = String(tool.name || '');
      const title = titled(tool);
      const status = core.toolCatalogState.status.get(name);
      const text = String(tool.description || 'Herramienta disponible mediante MCP.');
      const short = text.split(/(?<=[.;])\s/)[0].replace(/;$/, '.');
      const head = mark => `${art(name, title)}<div class="tool-item-head"><span class="tool-plugin-mark tone-${familyOf(name).tone}" aria-hidden="true">${icon(iconOf(name))}</span><div><b>${core.safe(title)}</b></div><span class="tool-access-mark">${core.safe(mark)}</span></div><p>${core.safe(short)}</p>`;
      if (blockedView) {
        const { reason = '', how = '' } = status?.availability || {};
        return `<article class="tool-item">${head('No disponible')}<p class="tool-blocked-reason"><b>${core.safe(reason)}</b> ${core.safe(how)}</p></article>`;
      }
      const saved = core.toolCatalogState.favorites.has(name);
      const runtime = core.toolCatalogState.observed.get(name);
      const rating = core.toolCatalogState.quality.get(name);
      const calls = Number(runtime?.calls || 0);
      const errors = Number(runtime?.errors || 0);
      const facts = [
        calls > 0 && `${calls.toLocaleString('es-AR')} usos · ${Math.round(Number(runtime?.successes || 0) / calls * 100)}% con éxito${runtime?.p95_ms != null ? ` · p95 ${Math.round(Number(runtime.p95_ms))} ms` : ''}${errors ? ` · ${errors} errores` : ''}`,
        rating && `Evaluación ${Number(rating.average_score).toFixed(1)}/5 · ${Number(rating.feedback_count)} valoraciones`,
      ].filter(Boolean);
      return `<article class="tool-item">${head(core.TOOL_STAGES[status?.stage] || 'MCP')}${facts.length ? `<div class="tool-evidence" aria-label="Uso y calidad">${facts.map(fact => `<span>${core.safe(fact)}</span>`).join('')}</div>` : ''}<div class="tool-item-actions"><button type="button" class="tool-save-button ${saved ? 'is-saved' : ''}" data-tool-fav="${core.safe(name)}" aria-label="${saved ? 'Quitar de mi espacio' : 'Agregar a mi espacio'}: ${core.safe(title)}" aria-pressed="${saved}">${saved ? 'En mi espacio' : 'Agregar'}</button><button type="button" class="tool-rate-button" data-tool-rate="${core.safe(name)}" aria-label="Evaluar: ${core.safe(title)}">Evaluar</button><details class="tool-item-more"><summary aria-label="Detalles: ${core.safe(title)}">Detalles</summary><div class="tool-item-more-content"><p>${core.safe(text)}</p><code>${core.safe(name)}</code><button type="button" class="tool-copy-button" data-tool-copy="${core.safe(name)}">Copiar ID MCP</button>${toolMaturityMarkup(status)}</div></details></div></article>`;
    };
    // A long family starts with its first cards, unless the person chose it or is searching.
    const sections = FAMILIES.filter(family => counts.get(family.id) && (!openFamily || family.id === openFamily)).map(family => {
      const items = filtered.filter(tool => familyOf(String(tool.name || '')) === family);
      const shown = openFamily || normalizedQuery || items.length <= FIRST_CARDS + 3 ? items : items.slice(0, FIRST_CARDS);
      return `<section class="tool-group"><header><h4 class="tone-${family.tone}">${icon(family.icon)}${core.safe(family.title)}</h4><span>${items.length}</span></header><div class="tool-group-grid">${shown.map(drawTool).join('')}</div>${shown.length < items.length ? `<button type="button" class="button button-secondary tool-group-more" data-tool-family="${family.id}">Ver las ${items.length} de ${core.safe(family.title)}</button>` : ''}</section>`;
    }).join('');
    const issue = core.state.apiIssues.get('/api/tools');
    core.setHtml(core.$('#toolList'), sections || `<div class="empty-state">${issue ? `No se pudo cargar el catálogo: ${core.safe(issue.message)}` : core.toolCatalogState.filter === 'favorites' ? 'Todavía no agregaste herramientas a tu espacio. Buscá una y elegí Agregar.' : 'No hay coincidencias. Probá con otro término.'}</div>`);
  }

  let chartObserver = null;
  function drawChart(readings) {
    core.state.chart = readings;
    const canvas = core.$('#temperatureChart');
    if (!chartObserver && window.ResizeObserver) {
      // The panel may be hidden when data arrives: draw again at its real size.
      chartObserver = new ResizeObserver(() => { if (canvas.clientWidth && core.state.chart) drawChart(core.state.chart); });
      chartObserver.observe(canvas.parentElement);
    }
    const rect = canvas.getBoundingClientRect();
    if (!rect.width) return;
    const dpr = Math.max(1, window.devicePixelRatio || 1);
    const width = Math.max(300, Math.floor(rect.width * dpr));
    const height = Math.max(170, Math.floor(rect.height * dpr));
    canvas.width = width; canvas.height = height;
    const ctx = canvas.getContext('2d');
    const pad = { left: 39 * dpr, right: 13 * dpr, top: 12 * dpr, bottom: 24 * dpr };
    const plotW = width - pad.left - pad.right, plotH = height - pad.top - pad.bottom;
    ctx.clearRect(0, 0, width, height);
    const values = readings.map((item) => Number(item.temperature));
    const min = Math.min(15, ...values) - 3;
    const max = Math.max(95, ...values) + 3;
    const y = (v) => pad.top + ((max - v) / (max - min)) * plotH;
    const x = (i) => pad.left + (readings.length <= 1 ? plotW : (i / (readings.length - 1)) * plotW);
    ctx.font = `${12 * dpr}px system-ui, sans-serif`; ctx.fillStyle = '#a9b7d6'; ctx.strokeStyle = 'rgba(143,167,191,.13)'; ctx.lineWidth = 1 * dpr;
    for (let tick = 20; tick <= 100; tick += 20) {
      const yy = y(tick); ctx.beginPath(); ctx.moveTo(pad.left, yy); ctx.lineTo(width - pad.right, yy); ctx.stroke();
      ctx.fillText(String(tick), 5 * dpr, yy + 4 * dpr);
    }
    const thresholdY = y(82); ctx.setLineDash([4 * dpr, 4 * dpr]); ctx.strokeStyle = 'rgba(255,189,117,.75)'; ctx.beginPath(); ctx.moveTo(pad.left, thresholdY); ctx.lineTo(width - pad.right, thresholdY); ctx.stroke(); ctx.setLineDash([]);
    if (values.length) {
      const gradient = ctx.createLinearGradient(0, pad.top, 0, height - pad.bottom); gradient.addColorStop(0, 'rgba(104,216,219,.25)'); gradient.addColorStop(1, 'rgba(104,216,219,0)');
      ctx.beginPath(); values.forEach((v, i) => i ? ctx.lineTo(x(i), y(v)) : ctx.moveTo(x(i), y(v)));
      ctx.lineTo(x(values.length - 1), height - pad.bottom); ctx.lineTo(x(0), height - pad.bottom); ctx.closePath(); ctx.fillStyle = gradient; ctx.fill();
      ctx.beginPath(); values.forEach((v, i) => i ? ctx.lineTo(x(i), y(v)) : ctx.moveTo(x(i), y(v)));
      ctx.strokeStyle = '#5fd7f5'; ctx.lineWidth = 2 * dpr; ctx.lineJoin = 'round'; ctx.stroke();
      const lastX = x(values.length - 1), lastY = y(values[values.length - 1]); ctx.beginPath(); ctx.arc(lastX, lastY, 3.7 * dpr, 0, Math.PI * 2); ctx.fillStyle = '#a3ffff'; ctx.fill();
    }
    ctx.fillStyle = '#a9b7d6'; ctx.font = `${12 * dpr}px system-ui, sans-serif`;
    ctx.fillText('Historial reciente', pad.left, height - 5 * dpr);
  }

  function renderMqtt(status, devices) {
    const pill = core.$('#mqttStatusPill');
    const labels = { connected: 'CONECTADO', subscribing: 'SUSCRIBIENDO', connecting: 'CONECTANDO', not_configured: 'NO CONFIGURADO', dependency_missing: 'FALTA PAHO-MQTT', disconnected: 'DESCONECTADO', error: 'ERROR' };
    const label = labels[status.status] || String(status.status || 'DESCONOCIDO').toUpperCase();
    core.setHtml(pill, `<i></i> ${core.safe(label)}`);
    pill.classList.toggle('mqtt-online', status.connected === true);
    core.$('#mqttBroker').textContent = status.broker ? `${status.broker}:${status.port} · ${status.tls ? 'TLS' : 'local sin TLS'}` : 'Sin configurar';
    core.$('#mqttAccepted').textContent = Number(status.accepted_messages || 0).toLocaleString('es-AR');
    core.$('#mqttRejected').textContent = Number(status.rejected_messages || 0).toLocaleString('es-AR');
    core.$('#mqttDeviceCount').textContent = devices.length;
    const hints = {
      not_configured: 'El conector está disponible, pero desactivado. Configurá NODO_MQTT_BROKER y reiniciá NODO para conectarlo.',
      dependency_missing: 'Falta paho-mqtt. Ejecutá la instalación de dependencias y reiniciá NODO.',
      connected: 'Conectado y suscripto. NODO solo escucha telemetría bajo el namespace permitido; no publica comandos.',
      subscribing: 'Conectado al broker; esperando confirmación de la suscripción permitida.',
      connecting: 'NODO está intentando conectarse al broker. Revisá la configuración si el estado no cambia.',
      disconnected: 'El broker está configurado, pero NODO no está conectado. Revisá red, credenciales, TLS y ACLs.',
      error: core.safe(status.last_error || 'El conector informó un error. Revisá el log local de actividad.'),
    };
    core.$('#mqttHint').textContent = hints[status.status] || 'Estado de conexión no reconocido.';
    core.setHtml(core.$('#mqttDeviceList'), devices.map((device) => {
      const values = Object.entries(device.latest_normalized_values || device.latest_values || {}).slice(0, 4).map(([key, value]) => `<span class="mqtt-value"><small>${core.safe(key)}${device.latest_normalized_units?.[key] ? ` · ${core.safe(device.latest_normalized_units[key])}` : ''}</small><b>${core.safe(typeof value === 'number' ? Number(value).toFixed(2) : value)}</b></span>`).join('');
      return `<article class="mqtt-device-row"><div class="mqtt-device-id"><b>${core.safe(device.device_id)}</b><small>${core.safe(device.topic)}</small></div><div class="mqtt-values">${values || '<small>Sin valores</small>'}</div><div class="mqtt-device-meta"><b>${core.safe(device.latest_quality || device.last_quality)}</b><small>${core.formatTime(device.latest_received_at || device.last_seen_at)}</small></div></article>`;
    }).join('') || '<div class="empty-state">Todavía no hay dispositivos MQTT. Publicá el primer mensaje con el esquema NODO 1.0.</div>');
  }

  function renderScenarios(scenarios, runs) {
    core.state.scenarios = scenarios || [];
    core.setHtml(core.$('#scenarioList'), core.state.scenarios.map((item) => `
      <article class="scenario-card">
        <div class="scenario-card-copy"><b>${core.safe(item.title)}</b><small>${core.safe(item.description)}</small><span>${core.safe(item.device_id)} · ${Number(item.sample_count)} muestras · SOLO SIMULACIÓN</span></div>
        <button class="button button-secondary scenario-run-btn" type="button" data-scenario="${core.safe(item.id)}">Ejecutar</button>
      </article>`).join('') || '<div class="empty-state">No tenés permiso para consultar simulaciones o no hay escenarios disponibles.</div>');
    core.setHtml(core.$('#scenarioRuns'), (runs || []).slice(0, 5).map((run) => `<div class="scenario-run-row"><span><b>${core.safe(run.title)}</b><small>${core.formatTime(run.created_at)}</small></span><strong class="${run.result.threshold_crossed ? 'metric-warn' : 'metric-ok'}">${run.result.threshold_crossed ? 'UMBRAL' : 'NORMAL'}</strong></div>`).join('') || '<small>Sin ejecuciones registradas.</small>');
  }

  function renderPlugins(plugins) {
    const panel = core.$('#pluginRegistry');
    if (plugins === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    core.setHtml(core.$('#pluginList'), plugins.map((item) => {
      const status = item.status === 'inspected_untrusted' ? 'INSPECCIONADO · NO CONFIABLE' : core.safe(String(item.status || '').toUpperCase());
      const signature = item.publisher_signature || { status: 'unsigned' };
      const publisherStatus = ({ signature_valid: 'PUBLICADOR VERIFICADO', signature_untrusted: 'CLAVE SIN CONFIANZA', signature_revoked: 'CLAVE REVOCADA', signature_invalid: 'FIRMA INVÁLIDA', unsigned: 'SIN FIRMA' })[signature.status] || 'FIRMA DESCONOCIDA';
      const pinButton = item.declared_integrity === 'not_declared' && item.static_risk !== 'high' ? `<button class="button button-secondary pin-plugin" data-pin="${core.safe(item.package_id)}" type="button">Fijar huella</button>` : '';
      const findingText = (item.static_findings || []).length ? ` · ${(item.static_findings || []).length} hallazgos estáticos` : '';
      return `<article class="plugin-row">${core.visuals.logo(item.manifest?.name || item.package_id)}<div><b>${core.safe(item.manifest?.name || item.package_id)}</b><small>${core.safe(item.package_id)} · ${core.safe(item.manifest?.version || '—')}${core.safe(findingText)}</small></div><span class="plugin-status">${core.safe(status)} ${pinButton}</span><small class="plugin-hash">${core.safe(publisherStatus)} · ${signature.key_id ? `KEY ${core.safe(signature.key_id.slice(0, 16))}…` : 'sin identidad autenticada'} · ${item.content_sha256 ? `SHA-256 ${core.safe(item.content_sha256.slice(0, 18))}…` : core.safe((item.errors || []).join(' '))}</small></article>`;
    }).join('') || '<div class="empty-state">No hay paquetes locales. Copiá un paquete con manifest.json a data/connectors/ para inspeccionarlo.</div>');
  }

  function renderMarketplace(data, canManage, sandboxReady) {
    const panel = core.$('#marketplaceHub');
    if (data === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    core.$('.marketplace-upload').classList.toggle('hidden', !canManage);
    const renderItems = (items, promote) => (items || []).map((item) => {
      const key = item.package_key || `${item.package_id}@${item.version}`;
      const canPromote = canManage && promote && item.signature === 'signature_valid' && item.static_risk !== 'high' && item.compatibility?.status !== 'incompatible' && item.status !== 'integrity_mismatch';
      const canRun = canManage && !promote && sandboxReady && item.signature === 'signature_valid' && item.static_risk !== 'high' && item.compatibility?.status === 'compatible' && item.status !== 'integrity_mismatch';
      return `<article class="plugin-row">${core.visuals.logo(item.name || item.package_id)}<div><b>${core.safe(item.name || item.package_id)}</b><small>${core.safe(key)} · ${core.safe(item.status || item.lifecycle)} · SDK ${core.safe(item.compatibility?.status || 'unknown')}</small></div><span class="plugin-status">${core.safe(item.signature || 'unsigned')} ${canPromote ? `<button class="button button-secondary market-promote" data-promote="${core.safe(key)}" type="button">Promover</button>` : ''}</span><div class="market-package-actions"><button class="button button-secondary" data-sbom="${core.safe(key)}" type="button">SBOM</button><button class="button button-secondary" data-audit="${core.safe(key)}" type="button">Auditar</button>${canRun ? `<button class="button button-primary" data-run="${core.safe(key)}" type="button">Ejecutar aislado</button>` : ''}</div><small class="plugin-hash">${core.safe(item.static_risk || 'sin análisis')} · ${canRun ? 'OCI listo' : 'ejecución no disponible'}</small></article>`;
    }).join('') || '<div class="empty-state">Sin paquetes.</div>';
    core.setHtml(core.$('#marketplaceQuarantine'), renderItems(data.quarantine, true));
    core.setHtml(core.$('#marketplaceCatalog'), renderItems(data.catalog, false));
  }

  function renderAgentMarketplace(data, canManage) {
    const panel = core.$('#agentMarketplaceHub');
    if (data === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    core.$('.agent-marketplace-upload').classList.toggle('hidden', !canManage);
    const renderCards = (items, canPromote) => (items || []).map((item) => {
      const card = item.card || {};
      const promote = canManage && canPromote && item.lifecycle !== 'revoked'
        ? `<button class="button button-secondary agent-card-promote" data-agent-promote="${core.safe(item.package_key)}" type="button">Promover</button>` : '';
      const requested = (card.requested_scopes || []).join(', ') || 'sin scopes solicitados';
      const capabilities = (card.capabilities || []).join(', ') || 'sin capacidades declaradas';
      return `<article class="plugin-row"><div><b>${core.safe(card.name || item.agent_id)}</b><small>${core.safe(item.package_key)} · ${core.safe(item.lifecycle)}</small></div><span class="plugin-status">${promote}</span><small class="plugin-hash">${core.safe(card.description || '')}</small><small class="plugin-hash">Scopes solicitados: ${core.safe(requested)}</small><small class="plugin-hash">Capacidades: ${core.safe(capabilities)} · ${core.safe((card.interfaces || []).join('/'))} · KEY ${core.safe((item.key_id || '').slice(0, 16))}…</small></article>`;
    }).join('') || '<div class="empty-state">Sin fichas.</div>';
    core.setHtml(core.$('#agentCardsQuarantine'), renderCards(data.quarantine, true));
    core.setHtml(core.$('#agentCardsCatalog'), renderCards(data.catalog, false));
  }




  function renderAgentRuntime(data, runs, benchmarks, canManage) {
    const panel = core.$('#agentMarketplaceHub');
    const status = data?.sandbox || {};
    core.$('#agentRuntimeStatus').textContent = status.execution_enabled === true ? 'Entorno aislado listo' : 'Entorno aislado no disponible';
    core.$('#agentRuntimeRunButton').disabled = !(canManage && status.execution_enabled === true);
    ['#agentRuntimeBindForm', '#agentRuntimeRunForm', '#agentBenchmarkForm'].forEach((selector) => {
      const form = core.$(selector); if (form) form.classList.toggle('hidden', !canManage);
    });
    const bindings = data?.bindings || [];
    core.setHtml(core.$('#agentRuntimeBindings'), bindings.map((item) => `<article class="plugin-row"><div><b>${core.safe(item.agent_package_key)}</b><small>Implementation: ${core.safe(item.connector_package_key)} · ${core.safe(item.implementation_version || 'versión no disponible')} · publisher ${core.safe((item.publisher_key_id || '').slice(0, 12) || '—')}</small></div><span class="plugin-status">${core.safe(item.status)} · agent ${core.safe(item.agent_status)} · impl ${core.safe(item.implementation_status || 'unknown')}</span>${canManage && item.status === 'enabled' ? `<button type="button" class="button button-secondary" data-agent-runtime-revoke="${core.safe(item.agent_package_key)}">Revocar</button>` : ''}</article>`).join('') || '<div class="empty-state">No hay agentes vinculados.</div>');
    core.setHtml(core.$('#agentBenchmarkRuns'), (benchmarks?.runs || []).map((item) => `<article class="plugin-row"><div><b>${core.safe(item.agent_package_key)}</b><small>${core.safe(item.benchmark_id)} · ${core.safe(item.suite_sha256.slice(0, 16))}… · ${core.safe(item.connector_package_key || 'implementation unknown')} · image ${core.safe((item.sandbox_image_id || '').slice(0, 19) || 'n/a')}</small></div><span class="plugin-status">${core.safe(item.score)}% · ${core.safe(item.passed_cases)}/${core.safe(item.total_cases)}</span></article>`).join('') || '<div class="empty-state">Sin benchmarks registrados.</div>');
    if (runs && runs.runs && runs.runs.length) {
      const latest = runs.runs[0];
      core.$('#agentRuntimeResult').textContent = JSON.stringify(latest, null, 2);
    }
  }

  function renderModbus(status, devices, counts) {
    const panel = core.$('#modbusConnector');
    if (status === null || devices === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    const runtime = status.status || 'unknown';
    const pill = core.$('#modbusStatusPill');
    core.setHtml(pill, `<i></i> ${core.safe(runtime.replaceAll('_', ' ').toUpperCase())}`);
    pill.classList.toggle('mqtt-online', runtime === 'configured');
    core.$('#modbusConfigured').textContent = Number(status.configured_devices || 0).toLocaleString('es-AR');
    core.$('#modbusReadCount').textContent = (devices || []).filter((item) => item.last_reading).length.toLocaleString('es-AR');
    core.$('#modbusReadingCount').textContent = Number(counts?.modbus_readings || 0).toLocaleString('es-AR');
    if (runtime === 'error') core.$('#modbusHint').textContent = `Configuración no válida: ${status.last_error || 'revisá data/modbus-devices.json'}`;
    else if (runtime === 'not_configured') core.setHtml(core.$('#modbusHint'), 'Copiá <code>examples/modbus/devices.example.json</code> como <code>data/modbus-devices.json</code>, ajustá el mapa y reiniciá o recargá la configuración.');
    else core.$('#modbusHint').textContent = 'Los agentes solo pueden elegir un ID de dispositivo. Los hosts, registros y funciones se mantienen bajo control de la configuración local.';
    core.setHtml(core.$('#modbusDeviceList'), (devices || []).map((device) => {
      const reading = device.last_reading;
      const values = reading?.values || {};
      const summary = Object.entries(values).slice(0, 5).map(([key, value]) => `<span class="mqtt-value"><small>${core.safe(key)}</small><b>${core.safe(value)}${reading.units?.[key] ? ` ${core.safe(reading.units[key])}` : ''}</b></span>`).join('');
      return `<article class="mqtt-device-row modbus-device-row"><div class="mqtt-device-id"><b>${core.safe(device.name)}</b><small>${core.safe(device.device_id)} · ${Number(device.point_count)} puntos permitidos</small></div><div class="mqtt-values">${summary || '<small class="modbus-waiting">Sin lectura todavía</small>'}</div><div class="mqtt-device-meta"><b>${reading ? 'LEÍDO' : 'PENDIENTE'}</b><small>${reading ? core.formatTime(reading.received_at) : 'Lectura manual'}</small></div><button class="button button-secondary modbus-read-btn" type="button" data-modbus-read="${core.safe(device.device_id)}">Leer ahora</button></article>`;
    }).join('') || '<div class="empty-state">No hay dispositivos configurados. NODO no descubrirá hosts ni escaneará la red por su cuenta.</div>');
  }

  function renderCredentials(credentials) {
    const panel = core.$('#agentAccess');
    if (credentials === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    core.state.credentials = credentials || [];
    core.setHtml(core.$('#credentialList'), core.state.credentials.map((item) => `<div class="credential-row"><div><b>${core.safe(item.label)}</b><small>${core.safe(item.credential_id)} · ${core.safe(item.scopes.join(', '))}</small><small>Último uso: ${core.formatTime(item.last_used_at)} · ${core.safe(item.status)}</small></div>${item.status === 'active' ? `<button class="button button-secondary revoke-credential" data-credential="${core.safe(item.credential_id)}" type="button">Revocar</button>` : '<span class="plugin-status">REVOCADO</span>'}</div>`).join('') || '<small>No hay tokens de agentes creados.</small>');
  }

  function renderApprovals(requests) {
    const panel = core.$('#approvalQueue');
    if (requests === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    core.state.approvals = requests || [];
    core.setHtml(core.$('#approvalList'), core.state.approvals.map((item) => `
      <article class="approval-row">
        <div class="approval-copy">
          <div class="approval-title"><b>${core.safe(item.action_kind)}</b><span class="approval-status ${core.safe(item.status)}">${core.safe(item.status.toUpperCase())}</span></div>
          <p>${core.safe(item.reason)}</p>
          <small>${core.safe(item.request_id)} · ${core.safe(item.requester_name)} · ${core.formatTime(item.created_at)}${item.target_id ? ` · Objetivo: ${core.safe(item.target_id)}` : ''}</small>
        </div>
        <div class="approval-actions">
          <button class="button button-secondary approval-decision" data-approval="${core.safe(item.request_id)}" data-decision="approved" type="button">Aprobar</button>
          <button class="button button-secondary approval-decision reject" data-approval="${core.safe(item.request_id)}" data-decision="rejected" type="button">Rechazar</button>
        </div>
      </article>`).join('') || '<div class="empty-state">No hay solicitudes pendientes. Los agentes pueden pedir revisión mediante request_approval().</div>');
  }

  function renderAdvancedSystems(twins, trust, rules, replayRuns, mqttDevices) {
    const panel = core.$('#trustSystems');
    if (twins === null && trust === null && rules === null && replayRuns === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    core.$('#verifyTrustBtn').disabled = !trust;
    core.$('#ruleForm').querySelectorAll('input,select,button').forEach((item) => { item.disabled = !rules; });
    core.$('#replayForm').querySelectorAll('input,select,button').forEach((item) => { item.disabled = !replayRuns; });
    if (trust) {
      core.$('#trustStatus').textContent = trust.valid ? 'Cadena íntegra' : 'Integridad fallida';
      core.$('#trustStatus').className = trust.valid ? 'advanced-ok' : 'advanced-bad';
      core.$('#trustDetails').textContent = `${Number(trust.checked_records || 0).toLocaleString('es-AR')} registros verificados · base ${Number(trust.checkpoint_base_id || 0).toLocaleString('es-AR')}`;
    } else {
      core.$('#trustStatus').textContent = 'Sin permiso';
      core.$('#trustDetails').textContent = 'Necesita trust:read.';
      core.$('#verifyTrustBtn').disabled = true;
    }
    core.state.twins = twins?.twins || [];
    core.$('#twinCount').textContent = twins ? core.state.twins.length : '—';
    core.setHtml(core.$('#twinList'), twins ? core.state.twins.slice(0, 5).map((item) => `<div class="advanced-list-row"><span><b>${core.safe(item.device_id)}</b><small>${core.safe(item.source)} · ${core.safe(item.quality)}</small></span><strong class="${item.freshness === 'stale' ? 'metric-warn' : 'metric-ok'}">${core.safe(item.freshness.toUpperCase())}</strong></div>`).join('') || '<small>No hay dispositivos visibles.</small>' : '<small>Necesita twin:read.</small>');
    core.state.rules = rules?.rules || [];
    core.setHtml(core.$('#ruleList'), rules ? core.state.rules.map((item) => `<div class="advanced-list-row"><span><b>${core.safe(item.name)}</b><small>${core.safe(item.metric_key)} ${core.safe(item.operator)} ${core.safe(item.threshold)} · ${Number(item.cooldown_seconds)}s</small></span><span class="advanced-rule-actions"><button class="button button-secondary" type="button" data-rule-toggle="${core.safe(item.rule_id)}" data-enabled="${item.enabled ? 'true' : 'false'}">${item.enabled ? 'Pausar' : 'Activar'}</button><button class="button button-secondary" type="button" data-rule-delete="${core.safe(item.rule_id)}">Eliminar</button></span></div>`).join('') || '<small>No hay reglas creadas.</small>' : '<small>Necesita rules:read.</small>');
    const select = core.$('#replayDevice');
    if (mqttDevices) {
      const previous = select.value;
      core.setHtml(select, mqttDevices.map((item) => `<option value="${core.safe(item.device_id)}">${core.safe(item.device_id)}</option>`).join('') || '<option value="">Sin dispositivos MQTT</option>');
      if (mqttDevices.some((item) => item.device_id === previous)) select.value = previous;
    } else {
      core.setHtml(select, '<option value="">Sin permiso o sin dispositivos</option>');
    }
    const lastReplay = replayRuns?.runs?.[0];
    if (lastReplay) {
      const result = lastReplay.result || {};
      core.$('#replayResult').textContent = `${core.safe(lastReplay.device_id)} · ${core.safe(lastReplay.metric_key)} · n=${Number(result.sample_count || lastReplay.sample_count)} · media=${core.safe(result.mean)} · tendencia/muestra=${core.safe(result.trend_per_sample)}`;
    } else if (!replayRuns) core.$('#replayResult').textContent = 'Necesita replay:run.';
  }

  function renderDiagnostics(snapshot) {
    if (snapshot === null) { core.$('#diagnostics').classList.add('hidden'); return; }
    core.$('#diagnostics').classList.remove('hidden');
    const status = snapshot.overall_status || 'unknown';
    const pill = core.$('#diagnosticStatus');
    core.setHtml(pill, `<i></i> ${core.safe(status.toUpperCase())}`);
    pill.classList.toggle('mqtt-online', status === 'healthy');
    core.setHtml(core.$('#diagnosticChecks'), (snapshot.checks || []).map((check) => `<div class="diagnostic-check"><span class="diagnostic-dot ${core.safe(check.status)}"></span><div><b>${core.safe(check.id.toUpperCase())}</b><small>${core.safe(check.integrity || check.runtime_status || (check.free_percent !== undefined ? `${check.free_percent}% libre` : 'OK'))}</small></div><strong>${core.safe(check.status.toUpperCase())}</strong></div>`).join(''));
  }

  function renderToolReliability(payload, visibleTools = []) {
    const block = core.$('#toolReliabilityBlock');
    if (!block) return;
    if (!payload || !payload.persistent_intelligence) { block.classList.add('hidden'); return; }
    block.classList.remove('hidden');
    const contracts = payload.contract_quality || {};
    const contractSummary = contracts.summary || {};
    const catalogCount = Number(contractSummary.tool_count || payload.coverage?.visible_tools || visibleTools.length || 0);
    const evolutionTitle = core.$('#toolEvolutionTitle');
    if (evolutionTitle && catalogCount > 0) evolutionTitle.textContent = `Tool Evolution Lab · evolución individual · ${catalogCount.toLocaleString('es-AR')} herramientas`;
    const contractStatus = contracts.status || 'unavailable';
    const contractStatusNode = core.$('#toolContractQualityStatus');
    if (contractStatusNode) {
      contractStatusNode.textContent = contractStatus === 'complete' ? 'Completo' : contractStatus === 'needs_attention' ? 'Revisar' : 'No disponible';
      contractStatusNode.className = `count-tag ${contractStatus === 'complete' ? 'metric-ok' : 'metric-warn'}`;
      core.$('#toolContractComplete').textContent = `${Number(contractSummary.complete_contracts || 0)} / ${Number(contractSummary.tool_count || 0)}`;
      core.$('#toolContractSchemas').textContent = `${Number(contractSummary.valid_schemas || 0)} / ${Number(contractSummary.tool_count || 0)}`;
      core.$('#toolContractPolicies').textContent = `${Number(contractSummary.policy_mapped_tools || 0)} / ${Number(contractSummary.tool_count || 0)}`;
      core.$('#toolContractParameters').textContent = `${(Number(contractSummary.parameter_documentation_rate || 0) * 100).toFixed(0)}%`;
      const contractIssues = Array.isArray(contracts.issues) ? contracts.issues.slice(0, 5) : [];
      core.setHtml(core.$('#toolContractIssues'), contractIssues.length ? contractIssues.map((item) => `<div class="assurance-finding"><span class="diagnostic-dot warning"></span><div><b>${core.safe(item.tool)}</b><small>${core.safe(item.code)} · ${core.safe(item.message)}</small></div></div>`).join('') : '<div class="empty-state">No hay observaciones estáticas en los contratos visibles. Esto no reemplaza pruebas de ejecución.</div>');
    }
    const report = payload.persistent_intelligence;
    const coverage = report.coverage || {};
    const status = report.status || 'unavailable';
    const statusLabel = ({ degraded: 'DEGRADADO', attention: 'REVISAR', observing: 'OBSERVANDO', insufficient_data: 'SIN DATOS SUFICIENTES', unavailable: 'NO DISPONIBLE' })[status] || status.toUpperCase();
    core.$('#toolReliabilityStatus').textContent = statusLabel;
    core.$('#toolReliabilityStatus').className = `count-tag ${status === 'degraded' ? 'metric-warn' : status === 'attention' ? 'metric-warn' : 'metric-ok'}`;
    core.$('#toolReliabilityCoverage').textContent = `${Number(coverage.observed_tools_recent || 0)} / ${Number(coverage.visible_tools || 0)}`;
    core.$('#toolReliabilitySamples').textContent = Number(report.sample_count_in_baseline || 0).toLocaleString('es-AR');
    core.$('#toolReliabilityAlerts').textContent = Number((report.alerts || []).length).toLocaleString('es-AR');
    core.$('#toolReliabilitySubsystems').textContent = Number((report.subsystems || []).length).toLocaleString('es-AR');
    const alerts = Array.isArray(report.alerts) ? report.alerts.slice(0, 8) : [];
    core.setHtml(core.$('#toolReliabilityFindings'), alerts.length ? alerts.map((item) => `<div class="assurance-finding"><span class="diagnostic-dot ${item.severity === 'high' ? 'error' : 'warning'}"></span><div><b>${core.safe(item.tool)}</b><small>${core.safe(item.code)} · ${core.safe(item.recommendation || 'Revisar evidencia y ejecutar regresiones.')}</small></div><strong>${core.safe(String(item.severity || 'warning').toUpperCase())}</strong></div>`).join('') : '<div class="empty-state">No se detectaron regresiones con la evidencia disponible. Esto no certifica las herramientas que todavía no fueron usadas.</div>');
    const subsystems = Array.isArray(report.subsystems) ? report.subsystems.slice(0, 8) : [];
    core.setHtml(core.$('#toolReliabilitySubsystemList'), subsystems.length ? subsystems.map((item) => `<div class="assurance-check-row"><span><b>${core.safe(item.subsystem)}</b><small>${Number(item.observed_tools || 0)} herramientas · ${Number(item.recent_calls || 0)} llamadas · ${Number(item.recent_errors || 0)} errores</small></span><strong class="${Number(item.recent_error_rate || 0) > 0.1 ? 'metric-warn' : 'metric-ok'}">${(Number(item.recent_error_rate || 0) * 100).toFixed(1)}%</strong></div>`).join('') : '<div class="empty-state">Todavía no hay actividad agrupada.</div>');

    const quality = payload.quality_intelligence || {};
    const summary = quality.summary || {};
    const qualityStatus = quality.status || 'insufficient_data';
    const statusText = ({ insufficient_data: 'SIN EVALUACIONES', observed: 'EN OBSERVACIÓN', needs_improvement: 'MEJORAS PRIORITARIAS', unavailable: 'NO DISPONIBLE' })[qualityStatus] || qualityStatus.toUpperCase();
    core.$('#toolQualityStatus').textContent = statusText;
    core.$('#toolQualityStatus').className = `count-tag ${qualityStatus === 'needs_improvement' ? 'metric-warn' : qualityStatus === 'unavailable' ? 'metric-warn' : 'metric-ok'}`;
    core.$('#toolQualityRatedTools').textContent = Number(summary.rated_tools || 0).toLocaleString('es-AR');
    core.$('#toolQualityFeedbackCount').textContent = Number(summary.feedback_count || 0).toLocaleString('es-AR');
    core.$('#toolQualityAverage').textContent = summary.average_score == null ? '—' : `${Number(summary.average_score).toFixed(2)} / 5`;
    core.$('#toolQualityNeedsWork').textContent = Number(summary.tools_needing_improvement || 0).toLocaleString('es-AR');
    const qualityAlerts = Array.isArray(quality.alerts) ? quality.alerts.slice(0, 6) : [];
    core.setHtml(core.$('#toolQualityFindings'), qualityAlerts.length ? qualityAlerts.map(item => `<div class="assurance-finding"><span class="diagnostic-dot ${item.severity === 'high' ? 'error' : 'warning'}"></span><div><b>${core.safe(item.tool)}</b><small>${Number(item.average_score).toFixed(2)} / 5 · ${Number(item.feedback_count)} evaluaciones · ${core.safe((item.top_issues || []).map(issue => issue.label || issue.code).join(', ') || 'sin categoría repetida')}</small></div><strong>${core.safe(String(item.severity || 'warning').toUpperCase())}</strong></div>`).join('') : '<div class="empty-state">Todavía no hay evidencia suficiente para priorizar herramientas. Evaluá los resultados que realmente uses.</div>');

    const select = core.$('#toolQualityTool');
    if (select) {
      const previous = select.value;
      const rows = Array.isArray(visibleTools) ? [...visibleTools].filter(item => item && typeof item.name === 'string').sort((a, b) => a.name.localeCompare(b.name)) : [];
      core.setHtml(select, '<option value="">Seleccioná una herramienta…</option>' + rows.map(item => `<option value="${core.safe(item.name)}">${core.safe(item.name)}</option>`).join(''));
      if (rows.some(item => item.name === previous)) select.value = previous;
      else if (rows.length === 1) select.value = rows[0].name;
    }
    const observedRows = Array.isArray(payload.tools) ? payload.tools : [];
    core.toolCatalogState.observed = new Map(observedRows.filter(item => item && typeof item.tool === 'string').map(item => [item.tool, item]));
    const qualityRows = Array.isArray(quality.tools) ? quality.tools : [];
    core.toolCatalogState.quality = new Map(qualityRows.filter(item => item && typeof item.tool === 'string').map(item => [item.tool, item]));
    drawToolCatalog();
  }

  async function loadQaSandboxStatus() {
    const statusBox = core.$('#qaSandboxStatus');
    const pill = core.$('#qaSandboxStatusPill');
    const runButton = core.$('#qaSandboxRunBtn');
    if (!statusBox || !pill || !runButton) return;
    try {
      const status = await core.api('/api/dev/qa-sandbox/status');
      const ready = status.execution_enabled === true;
      core.setHtml(pill, `<i></i> ${core.safe(String(status.status || 'unknown').toUpperCase())}`);
      pill.classList.toggle('mqtt-online', ready);
      runButton.disabled = !ready;
      statusBox.textContent = `Runtime: ${status.runtime || 'no disponible'} · Imagen: ${status.image || '—'} · Ejecución: ${ready ? 'habilitada' : 'bloqueada'}
${status.reason || ''}
Aislamiento: red ${status.isolation?.network || '—'} · proyecto ${status.isolation?.project_mount || '—'} · memoria ${status.isolation?.memory || '—'}`;
    } catch (error) {
      core.setHtml(pill, '<i></i> NO DISPONIBLE');
      pill.classList.remove('mqtt-online');
      runButton.disabled = true;
      statusBox.textContent = `No se pudo consultar el sandbox QA: ${error.message}`;
    }
  }





  function renderSelfAudit(report) {
    const panel = core.$('#selfAuditPanel');
    if (report === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    const status = report.status || 'unknown';
    const pill = core.$('#selfAuditStatus');
    pill.className = `status-pill assurance-pill ${status === 'healthy' ? 'healthy' : status === 'critical' ? 'critical' : 'warning'}`;
    core.setHtml(pill, `<i></i> ${core.safe(status.replaceAll('_', ' ').toUpperCase())}`);
    const summary = report.summary || {};
    core.$('#selfAuditScore').textContent = Number.isFinite(Number(report.score)) ? `${Number(report.score)}/100` : '—';
    core.$('#selfAuditChecks').textContent = Number(summary.checks || 0).toLocaleString('es-AR');
    core.$('#selfAuditCritical').textContent = Number(summary.critical || 0).toLocaleString('es-AR');
    core.$('#selfAuditWarnings').textContent = Number(summary.warnings || 0).toLocaleString('es-AR');
    core.$('#selfAuditDatabases').textContent = Number(report.data_tree?.databases_checked || 0).toLocaleString('es-AR');
    const findings = report.findings || [];
    core.$('#selfAuditFindingCount').textContent = `${findings.length} hallazgos`;
    core.setHtml(core.$('#selfAuditFindings'), findings.slice(0, 60).map((item) => `<article class="assurance-finding ${core.safe(item.severity || 'info')}"><div class="assurance-finding-head"><b>${core.safe(item.title || item.code)}</b><span>${core.safe(String(item.severity || 'info').toUpperCase())}</span></div><p>${core.safe(item.message || '')}</p><small>${core.safe(item.recommendation || '')}</small></article>`).join('') || '<div class="empty-state">No se encontraron hallazgos en las comprobaciones ejecutadas.</div>');
    core.setHtml(core.$('#selfAuditChecksList'), (report.checks || []).map((item) => `<div class="assurance-check-row"><span class="assurance-dot ${item.status === 'error' ? 'error' : item.status === 'warning' || item.status === 'partial' ? 'warning' : item.status === 'ok' ? 'healthy' : 'info'}"></span><div><b>${core.safe(item.id || 'check')}</b><small>${core.safe(item.version || item.status || '')}</small></div><strong>${core.safe(String(item.status || 'unknown').toUpperCase())}</strong></div>`).join('') || '<div class="empty-state">Sin comprobaciones disponibles.</div>');
  }




  function renderAssurance(report) {
    const panel = core.$('#assurancePanel');
    if (report === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    const status = report.overall_status || 'unknown';
    const pill = core.$('#assuranceStatus');
    core.setHtml(pill, `<i></i> ${core.safe(status.toUpperCase())}`);
    pill.className = `status-pill assurance-pill ${core.safe(status)}`;
    core.$('#assuranceScore').textContent = Number.isFinite(Number(report.risk_score)) ? `${Number(report.risk_score)}/100` : '—';
    core.$('#assuranceBand').textContent = core.safe((report.risk_band || 'unknown').toUpperCase());
    const summary = report.summary || {};
    core.$('#assuranceChecks').textContent = Number(summary.checks_total || 0).toLocaleString('es-AR');
    core.$('#assuranceWarnings').textContent = Number(summary.warnings || 0).toLocaleString('es-AR');
    core.$('#assuranceErrors').textContent = Number(summary.errors || 0).toLocaleString('es-AR');
    core.$('#assuranceSources').textContent = Number(summary.sources_unavailable || 0).toLocaleString('es-AR');
    const chain = report.history_chain || {};
    core.$('#assuranceIntegrity').textContent = chain.valid === true
      ? `CADENA ÍNTEGRA · ${Number(chain.checked_reports || 0)} informes verificados · historial retenido y enlazado`
      : `INTEGRIDAD NO VERIFICADA · ${core.safe(chain.reason || 'sin datos')}`;
    core.$('#assuranceIntegrity').className = `assurance-integrity ${chain.valid === true ? 'valid' : 'invalid'}`;
    const findings = report.findings || [];
    core.$('#assuranceFindingCount').textContent = `${findings.length} hallazgos`;
    core.setHtml(core.$('#assuranceFindings'), findings.map((item) => `<article class="assurance-finding ${core.safe(item.severity || 'info')}"><div class="assurance-finding-head"><b>${core.safe(item.title || item.code)}</b><span>${core.safe((item.severity || 'info').toUpperCase())} · -${Number(item.risk_points || 0)}</span></div><p>${core.safe(item.impact || '')}</p><small>${core.safe(item.recommendation || '')}</small></article>`).join('') || '<div class="empty-state">No se encontraron hallazgos que requieran atención.</div>');
    const checks = report.checks || [];
    core.$('#assuranceCheckCount').textContent = `${checks.length} controles`;
    core.setHtml(core.$('#assuranceCheckList'), checks.map((item) => `<div class="assurance-check-row"><span class="assurance-dot ${core.safe(item.status || 'info')}"></span><div><b>${core.safe(item.id)}</b><small>${core.safe(item.summary || '')}</small></div><strong>${core.safe((item.status || 'info').toUpperCase())}</strong></div>`).join('') || '<div class="empty-state">No hay verificaciones disponibles.</div>');
    core.$('#assuranceHash').textContent = report.report_sha256 || '—';
    core.$('#assuranceGeneratedAt').textContent = report.generated_at ? core.formatTime(report.generated_at) : '—';
  }

  function renderSandbox(snapshot) {
    const panel = core.$('#sandboxPanel');
    if (snapshot === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    const status = snapshot.status || 'unknown';
    const pill = core.$('#sandboxStatusPill');
    core.setHtml(pill, `<i></i> ${core.safe(status.replaceAll('_', ' ').toUpperCase())}`);
    pill.classList.toggle('mqtt-online', status === 'ready');
    core.$('#sandboxRuntime').textContent = snapshot.runtime || 'No instalado';
    core.$('#sandboxImage').textContent = snapshot.image || '—';
    core.$('#sandboxAttestation').textContent = status === 'ready' ? 'Verificada' : (snapshot.image_attestation ? 'Revisar' : 'Ausente');
    core.$('#sandboxHint').textContent = snapshot.reason || 'Estado del entorno aislado no disponible.';
  }

  function renderMesh(status, identity, peers, messages, outbox, snapshots, canManage) {
    const panel = core.$('#meshPanel');
    if (status === null) { panel.classList.add('hidden'); return; }
    panel.classList.remove('hidden');
    const stateLabel = status.status || 'unknown';
    const pill = core.$('#meshStatusPill');
    core.setHtml(pill, `<i></i> ${core.safe(stateLabel.replaceAll('_', ' ').toUpperCase())}`);
    pill.classList.toggle('mqtt-online', stateLabel === 'ready');
    core.$('#meshNodeId').textContent = status.node_id || 'Identidad no creada';
    core.$('#meshPeerCount').textContent = Number(status.trusted_peers || 0).toLocaleString('es-AR');
    core.$('#meshMessageCount').textContent = Number(status.accepted_messages_7d || 0).toLocaleString('es-AR');
    core.$('#meshOutboxPending').textContent = Number(status.outbox_pending || 0).toLocaleString('es-AR');
    core.$('#meshOutboxDelivered').textContent = Number(status.outbox_delivered || 0).toLocaleString('es-AR');
    core.$('#meshSnapshotCount').textContent = Number(status.external_snapshot_heads || 0).toLocaleString('es-AR');
    core.$('#meshConflictCount').textContent = Number(status.snapshot_conflicts_visible || 0).toLocaleString('es-AR');
    core.$('#meshSyncWorker').textContent = status.background_sync_enabled ? `Automática · ${Number(status.background_sync_interval_seconds || 30)}s` : 'Manual';
    core.$('#meshPeerManager').classList.toggle('hidden', !canManage || !identity);
    if (identity) {
      core.setHtml(core.$('#meshIdentityBox'), `<b>Identidad pública para compartir:</b><br><code>${core.safe(identity.node_id)}</code><br><code>${core.safe(identity.public_key)}</code><small>La clave privada permanece local y cifrada.</small>`);
    } else {
      core.$('#meshIdentityBox').textContent = 'Identidad no configurada. Ejecutá nodo-edge mesh init desde la terminal y conservá la clave privada cifrada.';
    }
    core.setHtml(core.$('#meshPeerList'), (peers?.peers || []).map((peer) => `<article class="mesh-peer-row"><div><b>${core.safe(peer.node_id)}</b><small>${core.safe(peer.key_id?.slice(0, 24) || '')}… · ${(peer.allowed_message_types || []).map(core.safe).join(', ')} · ${peer.active ? 'ACTIVO' : 'REVOCADO'}</small></div>${canManage && peer.active ? `<button class="button button-secondary mesh-revoke" data-revoke-peer="${core.safe(peer.node_id)}" type="button">Revocar</button>` : ''}</article>`).join('') || '<div class="empty-state">No hay pares registrados.</div>');
    core.setHtml(core.$('#meshMessageList'), (messages?.messages || []).slice(0, 12).map((item) => `<article class="mesh-peer-row"><div><b>${core.safe(item.sender_id)} · ${core.safe(item.message_type)}</b><small>${core.safe(core.formatTime(item.received_at))} · ${core.safe(item.message_id.slice(0, 18))}… · ${core.safe(item.snapshot_state || 'legacy')} · DOMINIO EXTERNO</small></div></article>`).join('') || '<div class="empty-state">Todavía no hay mensajes externos aceptados.</div>');
    core.setHtml(core.$('#meshOutboxList'), (outbox?.outbox || []).slice(0, 12).map((item) => `<article class="mesh-peer-row"><div><b>${core.safe(item.status.toUpperCase())} · ${core.safe(item.recipient_id)}</b><small>${core.safe(item.message_id.slice(0, 18))}… · intentos ${Number(item.attempts)} · ${core.safe(item.last_error || item.next_attempt_at || '')}</small></div></article>`).join('') || '<div class="empty-state">No hay mensajes en cola. Usá `nodo-edge mesh sync enqueue`.</div>');
    core.setHtml(core.$('#meshSnapshotList'), (snapshots?.snapshots || []).slice(0, 12).map((item) => `<article class="mesh-peer-row"><div><b>${core.safe(item.sender_id)} · ${core.safe(item.device_id)}</b><small>${core.safe(item.snapshot_id)} · ${core.safe(item.observed_at)} · EXTERNO / NO CONFIABLE</small></div></article>`).join('') || '<div class="empty-state">No hay snapshots externos.</div>');
  }

    return {
      drawChart, drawToolCatalog, loadQaSandboxStatus, renderAdvancedSystems,
      renderAgentMarketplace, renderAgentRuntime, renderApprovals, renderAssurance, renderCredentials, renderDevices, renderDiagnostics, renderEvents, renderMarketplace, renderMesh,
      renderModbus, renderMqtt, renderPlugins, renderSandbox, renderScenarios, renderSelfAudit, renderToolReliability, renderTools, };
  };
})();
