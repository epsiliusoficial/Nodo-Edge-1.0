// Desktop and mobile device control.
(() => {
  const modules = (window.NodoModules ||= {});
  modules.devices = (core) => {
  async function requestDeviceAgentAction(action, args = {}) {
    const response = await core.api('/api/tools/dev_device_agent_execute/call', { method: 'POST', body: JSON.stringify({
      arguments: { action, arguments: args, confirmed: false }
    }) });
    if (response.status === 'pending_approval') {
      core.toast(`Solicitud detenida para aprobación · ${action}`);
      await refreshDeviceApprovals();
    } else if (action === 'desktop.adapters.catalog') {
      renderDeviceAdapterCatalog(response);
    } else {
      core.toast('El agente respondió sin crear una aprobación. Revisá el resultado.');
    }
    return response;
  }

  function selectedDeviceWindow() {
    const id = core.$('#deviceWindowSelect')?.value;
    return core.state.deviceWindows.find((item) => item.window_id === id) || null;
  }

  function renderDeviceWindows(result) {
    core.state.deviceWindows = Array.isArray(result.windows) ? result.windows : [];
    const select = core.$('#deviceWindowSelect');
    if (select) {
      core.setHtml(select, '<option value="">Seleccioná una ventana…</option>' + core.state.deviceWindows.map((item) => `<option value="${core.safe(item.window_id)}">${core.safe(item.title)} · PID ${Number(item.pid) || 0} · ${Number(item.bounds?.width) || 0}×${Number(item.bounds?.height) || 0}</option>`).join(''));
    }
    const enabled = Boolean(select?.value);
    ['deviceWindowInspect', 'deviceWindowFocus', 'deviceWindowClick'].forEach((id) => { const button = document.getElementById(id); if (button) button.disabled = !enabled; });
    core.$('#deviceWindowResult').textContent = `${core.state.deviceWindows.length} ventanas visibles · ${result.platform || 'sistema'}
${result.note || ''}
${result.semantic_accessibility || ''}`;
  }

  function renderDeviceWindowElements(result) {
    const target = core.$('#deviceWindowElements');
    if (!target) return;
    const rows = Array.isArray(result.elements) ? result.elements : [];
    core.setHtml(target, `<div class="device-context-result">${core.safe(result.accessibility_backend || 'sin backend')} · ${rows.length} controles${result.message ? ` · ${core.safe(result.message)}` : ''}</div>` + (rows.length ? rows.map((item) => {
      const selector = {};
      if (result.accessibility_backend === 'linux_atspi') {
        if (item.name) selector.name = item.name;
        if (item.description) selector.description = item.description;
        if (item.role) selector.role = item.role;
      } else {
        if (item.automation_id) selector.automation_id = item.automation_id;
        if (item.name) selector.name = item.name;
        if (item.control_type) selector.control_type = item.control_type;
      }
      return `<article class="device-context-element"><div><b>${core.safe(item.name || item.control_type || 'Control sin nombre')}</b><small>${core.safe(item.control_type || item.role || '')} · ${core.safe(item.automation_id || item.description || 'sin identificador')}</small></div><code>${core.safe(JSON.stringify(item.bounds || {}))}</code>${Object.keys(selector).length ? `<button class="button button-secondary" type="button" data-device-window-selector="${core.safe(JSON.stringify(selector))}">Seleccionar control</button>${item.editable || item.control_type === 'Edit' ? `<button class="button button-secondary" type="button" data-device-window-set-text="${core.safe(JSON.stringify(selector))}">Escribir texto</button>` : ''}` : ''}</article>`;
    }).join('') : '<small>No se devolvió árbol semántico. En Windows instalá pywinauto; en Linux instalá los bindings AT-SPI y activá accesibilidad en la sesión.</small>'));
  }

  function renderDeviceAndroidNodes(result) {
    const target = core.$('#deviceAndroidElements');
    if (!target) return;
    core.state.deviceAndroidNodes = Array.isArray(result.nodes) ? result.nodes : [];
    const clickable = core.state.deviceAndroidNodes.filter((node) => node.bounds && node.enabled && (node.clickable || node.focusable));
    core.setHtml(target, `<div class="device-context-result">${core.state.deviceAndroidNodes.length} nodos inspeccionados · hash ${core.safe(String(result.hierarchy_sha256 || '').slice(0, 16))}…</div>` + (clickable.length ? clickable.map((node) => {
      const selector = {};
      if (node.resource_id) selector.resource_id = node.resource_id;
      if (node.text) selector.text = node.text;
      if (node.content_desc) selector.content_desc = node.content_desc;
      return `<article class="device-context-element"><div><b>${core.safe(node.text || node.content_desc || node.class || 'Elemento')}</b><small>${core.safe(node.class || '')} · ${core.safe(node.resource_id || 'sin resource-id')}</small></div><code>${core.safe(JSON.stringify(node.bounds))}</code>${Object.keys(selector).length ? `<button class="button button-secondary" type="button" data-device-android-selector="${core.safe(JSON.stringify(selector))}">Tocar este elemento</button>${node.editable ? `<button class="button button-secondary" type="button" data-device-android-set-text="${core.safe(JSON.stringify(selector))}">Escribir texto</button>` : ''}` : ''}</article>`;
    }).join('') : '<small>No hay controles clicables con límites disponibles en la jerarquía actual.</small>'));
  }

  function renderDeviceAdapterCatalog(result) {
    const target = core.$('#deviceAdapterResult');
    if (!target) return;
    const items = Array.isArray(result.items) ? result.items : [];
    core.setHtml(target, `<b>${items.filter((item) => item.installed).length} / ${items.length} adaptadores detectados en ${core.safe(result.platform || 'este sistema')}</b><div class="device-adapter-grid">${items.map((item) => `<div class="device-adapter-item"><b>${core.safe(item.name)}</b><span class="device-adapter-status ${item.installed ? 'is-ready' : ''}">${item.installed ? 'INSTALADO' : item.platform_supported ? 'NO EN PATH' : 'NO DISPONIBLE EN ESTE OS'}</span><small><span>Vías posibles (no activadas): ${core.safe((item.integration_options || []).join(' · '))}</span></small></div>`).join('')}</div><small>${core.safe(result.note || '')}</small>`);
  }

  async function refreshDeviceAgentStatus() {
    const target = core.$('#deviceAgentResult');
    if (!target) return;
    target.textContent = 'Comprobando agente local…';
    try {
      const result = await core.api('/api/device-agent/status');
      const active = Boolean(result.reachable);
      core.$('#deviceAgentStatusTag').textContent = active ? 'Conectado' : result.configured ? 'Configurado, sin conexión' : 'Sin configurar';
      core.$('#deviceAgentStatusTag').classList.toggle('status-active', active);
      if (result.permissions) {
        core.$('#deviceAgentLaunchAllowed').checked = Boolean(result.permissions.app_launch);
        core.$('#deviceAgentDiscoveryAllowed').checked = Boolean(result.permissions.app_discovery);
        core.$('#deviceAgentGuiAllowed').checked = Boolean(result.permissions.gui_control);
        core.$('#deviceAgentMobileAllowed').checked = Boolean(result.permissions.mobile_control);
        core.$('#deviceAgentCommandAllowed').checked = Boolean(result.permissions.command_execution);
      }
      target.textContent = active
        ? `Agente ${result.agent_version || '—'} · ${result.platform || 'plataforma desconocida'}\nCapacidades: ${(result.capabilities || []).join(' · ')}\nPermisos activos: ${JSON.stringify(result.permissions || {})}`
        : `${result.configured ? 'La configuración existe, pero el agente no responde.' : 'El agente no está configurado.'}\n${result.error || ''}\nIniciá el proceso local con el comando indicado abajo.`;
    } catch (error) {
      core.$('#deviceAgentStatusTag').textContent = 'Error';
      target.textContent = error.message;
    }
  }

  async function refreshDeviceApprovals() {
    const list = core.$('#deviceApprovalList');
    const badge = core.$('#deviceApprovalCount');
    if (!list || !badge) return;
    try {
      const response = await core.api('/api/device-agent/approvals');
      const items = Array.isArray(response.approvals) ? response.approvals : [];
      const pending = items.filter(item => item.status === 'pending');
      badge.textContent = `${pending.length} pendientes`;
      badge.classList.toggle('status-warning', pending.length > 0);
      if (!items.length) {
        core.setHtml(list, '<div class="empty-state">No hay solicitudes pendientes. Las acciones sensibles se mostrarán aquí antes de ejecutarse.</div>');
        return;
      }
      core.setHtml(list, items.map(item => {
        const args = JSON.stringify(item.arguments || {}, null, 2);
        const pendingAction = item.status === 'pending';
        const result = item.result_preview ? `\n\nResumen del resultado:\n${JSON.stringify(item.result_preview, null, 2)}` : item.error ? `\n\nError: ${item.error}` : '';
        return `<article class="device-approval-item ${pendingAction ? 'is-pending' : ''}" data-device-approval="${core.safe(item.approval_id)}">
          <div class="device-approval-item-head"><div><span class="device-approval-state state-${core.safe(item.status)}">${core.safe(item.status === 'pending' ? 'Requiere revisión' : item.status)}</span><b>${core.safe(item.action)}</b><small>${core.safe(item.requested_at || '')} · vence ${core.safe(item.expires_at || '—')}</small></div><code>${core.safe(item.approval_id)}</code></div>
          <details class="device-approval-details" ${pendingAction ? 'open' : ''}><summary>Ver argumentos y resultado</summary><pre>${core.safe(args + result)}</pre></details>
          <p>${core.safe(item.note || '')}</p>
          ${pendingAction ? `<div class="device-approval-actions"><button type="button" class="button button-primary" data-device-approval-decision="approve" data-approval-id="${core.safe(item.approval_id)}">Aprobar y ejecutar</button><button type="button" class="button button-secondary" data-device-approval-decision="deny" data-approval-id="${core.safe(item.approval_id)}">Rechazar</button></div>` : ''}
        </article>`;
      }).join(''));
    } catch (error) {
      core.setHtml(list, `<div class="empty-state">No se pudo consultar la cola de aprobaciones: ${core.safe(error.message)}</div>`);
      if (error.status === 403) badge.textContent = 'Sin permiso';
      else badge.textContent = 'Sin conexión';
    }
  }

  async function resolveSelectedDeviceApproval(decision) {
    if (!core.selectedDeviceApproval?.id) return;
    const approval = { ...core.selectedDeviceApproval };
    const button = decision === 'approve' ? core.$('#deviceApprovalDialogApprove') : core.$('#deviceApprovalDialogDeny');
    if (button) button.disabled = true;
    try {
      const result = await core.api(`/api/device-agent/approvals/${encodeURIComponent(approval.id)}/decision`, {
        method: 'POST', body: JSON.stringify({ decision })
      });
      core.toast(decision === 'approve' ? `Acción aprobada · ${result.status}` : 'Solicitud rechazada. No se ejecutó.');
      if (decision === 'approve' && approval.action === 'desktop.window.list' && Array.isArray(result.result?.windows)) {
        renderDeviceWindows(result.result);
      }
      if (decision === 'approve' && approval.action === 'desktop.window.inspect') {
        renderDeviceWindowElements(result.result || {});
      }
      if (decision === 'approve' && approval.action === 'mobile.adb.devices' && Array.isArray(result.result?.devices)) {
        const devices = result.result.devices.filter((item) => item.state === 'device');
        const select = core.$('#deviceAndroidSerial');
        if (select) core.setHtml(select, '<option value="">Seleccioná un equipo autorizado…</option>' + devices.map((item) => `<option value="${core.safe(item.serial)}">${core.safe(item.serial)} · ${core.safe(item.description || 'Android')}</option>`).join(''));
        core.$('#deviceAndroidResult').textContent = `${devices.length} dispositivos autorizados. ${result.result.pairing_note || ''}`;
        core.$('#deviceAndroidInfo').disabled = !devices.length; core.$('#deviceAndroidInspect').disabled = !devices.length;
      }
      if (decision === 'approve' && approval.action === 'mobile.device.info') {
        core.$('#deviceAndroidResult').textContent = JSON.stringify(result.result || {}, null, 2);
      }
      if (decision === 'approve' && approval.action === 'mobile.ui.inspect') {
        renderDeviceAndroidNodes(result.result || {});
      }
      if (decision === 'approve' && approval.action === 'desktop.adapter.inspect') {
        core.$('#deviceAdapterResult').textContent = JSON.stringify(result.result || {}, null, 2);
      }
      if (decision === 'approve' && approval.action === 'desktop.adapter.open') {
        core.$('#deviceAdapterResult').textContent = JSON.stringify(result.result || {}, null, 2);
      }
      if (decision === 'approve' && approval.action === 'desktop.apps.installed' && Array.isArray(result.result?.apps)) {
        const installed = result.result.apps;
        const target = core.$('#deviceAgentInstalledApps');
        if (target) core.setHtml(target, installed.length
          ? `<div class="device-agent-apps-heading"><b>${installed.length} aplicaciones detectadas</b><small>Revisá nombre y ejecutable antes de registrar cualquiera.</small></div><div class="device-agent-app-grid">${installed.map(item => `<article class="device-agent-app"><div><b>${core.safe(item.name || item.app_id)}</b><small>${core.safe(item.version || item.executable_name || 'Versión no informada')} · ${core.safe(item.source || 'sistema')}</small></div><button type="button" class="button button-secondary" data-installed-app="${core.safe(item.app_id)}" data-app-name="${core.safe(item.name || item.app_id)}" data-app-path="${core.safe(item.executable_path || '')}">Seleccionar</button></article>`).join('')}</div>`
          : '<div class="empty-state">No se detectaron programas compatibles. Podés registrar manualmente un ejecutable.</div>');
      }
      core.closeApprovalDialog();
      await refreshDeviceApprovals();
    } catch (error) {
      core.toast(`No se pudo resolver la solicitud: ${error.message}`);
    } finally {
      if (button) button.disabled = false;
    }
  }

  function updateDeviceAdapterTargetHint() {
    const appId = core.$('#deviceAdapterId')?.value || '';
    const target = core.$('#deviceAdapterTarget');
    if (!target) return;
    target.disabled = appId === 'obs-studio';
    target.placeholder = appId === 'obs-studio' ? 'OBS Studio se abrirá sin destino'
      : appId === 'audacity' ? 'Archivo de audio .wav, .mp3, .flac u .ogg'
      : appId === 'jupyterlab' ? 'Ruta absoluta a un notebook .ipynb'
      : appId === 'chrome' || appId === 'firefox' || appId === 'edge' ? 'URL pública HTTP(S)'
      : 'Ruta absoluta de proyecto/documento o URL HTTP(S)';
  }

    return {
      refreshDeviceAgentStatus, refreshDeviceApprovals, requestDeviceAgentAction, resolveSelectedDeviceApproval,
      selectedDeviceWindow, updateDeviceAdapterTargetHint,
    };
  };
})();
