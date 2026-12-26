// Superate, applications and skills.
(() => {
  const modules = (window.NodoModules ||= {});
  modules.superate = (core) => {






  async function refreshAppCatalog() {
    const target = core.$('#appCatalogResults');
    if (!target) return;
    core.setHtml(target, '<div class="empty-state">Consultando catálogo…</div>');
    const params = new URLSearchParams({ q: (core.$('#appCatalogQuery')?.value || '').trim(), limit: '80' });
    const category = core.$('#appCatalogCategory')?.value || '';
    if (category) params.set('category', category);
    try {
      const result = await core.api(`/api/apps/catalog?${params.toString()}`);
      core.$('#appCatalogCount').textContent = `${Number(result.total || 0).toLocaleString('es-AR')} aplicaciones coincidentes · ${result.items?.length || 0} visibles`;
      // Ready to use first, then the ones people recognise by their logo.
      const rank = (item) => (item.integration_status === 'adapter_required' ? 2 : 0) + (core.visuals.brandOf(item.name) ? 0 : 1);
      core.setHtml(target, [...(result.items || [])].sort((a, b) => rank(a) - rank(b)).map((item) => {
        const label = item.integration_status === 'native_bridge' ? 'Conexión propia de NODO' : item.integration_status === 'existing_pipeline' ? 'Flujo ya incluido' : 'Necesita un adaptador';
        return `<article class="app-catalog-item"><header>${core.visuals.logo(item.name || item.app_id)}<div><h4>${core.safe(item.name || item.app_id)}</h4><span class="app-state ${item.integration_status === 'adapter_required' ? '' : 'is-ready'}">${core.safe(label)}</span></div></header><p>${core.safe(item.note || '')}</p><div class="app-catalog-meta">${(item.connection_methods || []).map((method) => `<span>${core.safe(String(method).replaceAll('_', ' '))}</span>`).join('')}</div><details><summary aria-label="Qué permite: ${core.safe(item.name || item.app_id)}">Qué permite</summary><small>${core.safe((item.capabilities || []).join(' · '))}</small><small>${item.desktop_agent_fallback ? 'También se puede controlar por pantalla cuando el agente local está activo y autorizado.' : 'Requiere un adaptador compatible.'}</small></details></article>`;
      }).join('') || '<div class="empty-state">No se encontraron aplicaciones. Probá otro término o categoría.</div>');
    } catch (error) {
      core.setHtml(target, `<div class="empty-state">No se pudo cargar el catálogo: ${core.safe(error.message)}</div>`);
      core.toast(error.message);
    }
  }

  async function refreshSkillLibrary() {
    const target = core.$('#skillCatalogResults');
    if (!target) return;
    core.setHtml(target, '<div class="empty-state">Buscando playbooks…</div>');
    const params = new URLSearchParams({ q: (core.$('#skillCatalogQuery')?.value || '').trim(), limit: '36' });
    const domain = core.$('#skillCatalogDomain')?.value || '';
    if (domain) params.set('domain', domain);
    try {
      const result = await core.api(`/api/skills/catalog?${params.toString()}`);
      core.setHtml(target, (result.items || []).map((item) => `<article class="skill-catalog-item"><div class="app-catalog-meta"><span>${core.safe(item.domain || item.domain_id)}</span><span>${core.safe(String(item.risk_class || 'read').toUpperCase())}</span></div><h4>${core.safe(item.name)}</h4><p>${core.safe(item.summary)}</p><small>Necesita: ${core.safe((item.required_capabilities || []).join(' · '))}</small><button class="button button-secondary" type="button" data-skill-open="${core.safe(item.skill_id)}">Ver playbook</button></article>`).join('') || '<div class="empty-state">No hay coincidencias. Probá otro término o especialidad.</div>');
    } catch (error) {
      core.setHtml(target, `<div class="empty-state">No se pudo cargar la biblioteca: ${core.safe(error.message)}</div>`);
      core.toast(error.message);
    }
  }

  async function loadSkillLibraryMeta() {
    try {
      const result = await core.api('/api/skills/catalog/stats');
      core.$('#skillLibraryCount').textContent = `${Number(result.total_skills || 0).toLocaleString('es-AR')} guías`;
      const select = core.$('#skillCatalogDomain');
      if (select && select.options.length <= 1) {
        (result.domains || []).forEach((domain) => {
          const option = document.createElement('option');
          option.value = domain.id;
          option.textContent = `${domain.name} (${domain.skills})`;
          select.appendChild(option);
        });
      }
    } catch (error) { core.toast(`Biblioteca de skills: ${error.message}`); }
  }

  async function openSkillDetail(skillId) {
    const title = core.$('#skillDetailTitle');
    const body = core.$('#skillDetailBody');
    if (!title || !body) return;
    title.textContent = 'Cargando playbook…';
    body.textContent = '';
    try {
      const item = await core.api(`/api/skills/catalog/${encodeURIComponent(skillId)}`);
      title.textContent = item.name || skillId;
      core.$('#skillDetailRisk').textContent = `${String(item.risk_class || 'read').toUpperCase()} · ${core.safe(item.status || '')}`;
      core.setHtml(body, `<p>${core.safe(item.summary || '')}</p><p><b>Cuándo usar:</b> ${core.safe(item.when_to_use || '')}</p><div><b>Capacidades requeridas</b><div class="app-catalog-meta">${(item.required_capabilities || []).map((capability) => `<span>${core.safe(capability)}</span>`).join('')}</div></div><div><b>Procedimiento</b><ol>${(item.procedure || []).map((step) => `<li>${core.safe(step)}</li>`).join('')}</ol></div><div><b>Criterios de calidad</b><ul>${(item.quality_gates || []).map((gate) => `<li>${core.safe(gate)}</li>`).join('')}</ul></div><p><b>Control de seguridad:</b> ${core.safe(item.safety_gate || '')}</p><small>${core.safe(item.limitations || '')}</small>`);
    } catch (error) {
      title.textContent = 'No se pudo abrir la guía';
      body.textContent = error.message;
      core.toast(error.message);
    }
  }

    return {
      loadSkillLibraryMeta, openSkillDetail, refreshAppCatalog, refreshSkillLibrary,
      };
  };
})();
