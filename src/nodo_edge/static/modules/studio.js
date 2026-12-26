// Code editor and visual studio.
(() => {
  const modules = (window.NodoModules ||= {});
  modules.studio = (core) => {
  function studioProjectId() { return core.$('#studioProjectSelect')?.value || ''; }

  function studioSceneId() { return (core.$('#studioSceneId')?.value || '').trim(); }

  function studioReport(value) {
    const output = core.$('#studioOutput');
    if (!output) return;
    output.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  }

  function studioRoute(projectId, sceneId = '') {
    return `/api/studio/projects/${encodeURIComponent(projectId)}/scenes/${encodeURIComponent(sceneId)}`;
  }

  async function loadStudioPanel() {
    const data = await core.optionalApi('/api/studio/projects');
    if (!data) {
      core.setHtml(core.$('#studioProjectSelect'), '<option value="">Sin acceso a studio:read o API no disponible</option>');
      core.$('#studioRootMeta').textContent = 'Revisá los permisos studio:* de la credencial.';
      return;
    }
    core.state.studio.projects = data.projects || [];
    const previous = studioProjectId();
    core.setHtml(core.$('#studioProjectSelect'), '<option value="">Seleccioná un proyecto…</option>' + core.state.studio.projects.map((p) => `<option value="${core.safe(p.project_id)}">${core.safe(p.project_id)} · ${Number(p.file_count || 0)} archivos</option>`).join(''));
    if (core.state.studio.projects.some((p) => p.project_id === previous)) core.$('#studioProjectSelect').value = previous;
    core.$('#studioRootMeta').textContent = `${core.state.studio.projects.length} proyecto(s) · ${core.safe(data.root || 'workspace local')}`;
    const productionSelect = core.$('#productionProjectSelect');
    if (productionSelect) {
      const chosen = productionSelect.value || previous;
      core.setHtml(productionSelect, core.$('#studioProjectSelect').innerHTML);
      if (core.state.studio.projects.some((item) => item.project_id === chosen)) productionSelect.value = chosen;
    }
    const codeSelect = core.$('#codeProjectSelect');
    if (codeSelect) {
      const codePrevious = core.state.codeEditor.projectId || codeSelect.value || previous;
      core.setHtml(codeSelect, '<option value="">Seleccioná un proyecto…</option>' + core.state.studio.projects.map((item) => `<option value="${core.safe(item.project_id)}">${core.safe(item.project_id)} · ${Number(item.file_count || 0)} archivos</option>`).join(''));
      if (core.state.studio.projects.some((item) => item.project_id === codePrevious)) codeSelect.value = codePrevious;
      else if (core.state.studio.projects.length) codeSelect.value = core.state.studio.projects[0].project_id;
      core.state.codeEditor.projectId = codeSelect.value || '';
      core.$('#codeEditorProjectMeta').textContent = data.root || 'Workspace local';
      if (core.state.codeEditor.projectId && core.state.codeEditor.projectId !== core.state.codeEditor.loadedProjectId) {
        core.state.codeEditor.loadedProjectId = core.state.codeEditor.projectId;
        loadCodeFiles().catch((error) => codeEditorStatus(error.message, 'error'));
      }
    }
  }

  function codeReadRoute(projectId, relativePath) {
    const encodedPath = String(relativePath).split('/').map((part) => encodeURIComponent(part)).join('/');
    return `/api/studio/projects/${encodeURIComponent(projectId)}/files/${encodedPath}`;
  }

  function codeEditorStatus(message, kind = 'neutral') {
    const target = core.$('#codeFileStatus');
    if (target) { target.textContent = String(message || ''); target.dataset.state = kind; }
  }

  function codeEditorLanguage(path) {
    const ext = String(path || '').split('.').pop().toLowerCase();
    const names = { js:'JAVASCRIPT', jsx:'JSX', ts:'TYPESCRIPT', tsx:'TSX', py:'PYTHON', html:'HTML', css:'CSS', scss:'SCSS', json:'JSON', md:'MARKDOWN', yml:'YAML', yaml:'YAML', toml:'TOML', sh:'SHELL', bat:'BATCH', ps1:'POWERSHELL', java:'JAVA', kt:'KOTLIN', rs:'RUST', go:'GO', c:'C', h:'C / HEADER', cpp:'C++', cs:'C#', php:'PHP', sql:'SQL', xml:'XML', svg:'SVG', txt:'TEXTO', ini:'INI', cfg:'CONFIG' };
    return names[ext] || (ext ? ext.toUpperCase().slice(0, 12) : 'TEXTO');
  }

  function codeEditorUpdate() {
    const editor = core.$('#codeFileEditor');
    const gutter = core.$('#codeLineNumbers');
    if (!editor || !gutter) return;
    const lines = Math.max(1, editor.value.split('\n').length);
    gutter.textContent = Array.from({ length: lines }, (_, index) => index + 1).join('\n');
    gutter.scrollTop = editor.scrollTop;
    const before = editor.value.slice(0, editor.selectionStart);
    const line = before.split('\n').length;
    const column = before.length - before.lastIndexOf('\n');
    core.$('#codeEditorPosition').textContent = `Ln ${line}, Col ${column}`;
    const hasFile = Boolean(core.state.codeEditor.path && core.state.codeEditor.projectId);
    core.$('#codeSaveFile').disabled = !hasFile || !core.state.codeEditor.dirty || core.state.codeEditor.loading;
    core.$('#codeDiscardChanges').disabled = !hasFile || !core.state.codeEditor.dirty || core.state.codeEditor.loading;
    core.$('#codeSendToChat').disabled = !hasFile || core.state.codeEditor.loading;
    core.$('#codeShowDiff').disabled = !hasFile || core.state.codeEditor.loading;
    core.$('#codeValidateFile').disabled = !hasFile || core.state.codeEditor.loading;
  }

  function renderCodeFileTree() {
    const root = core.$('#codeFileTree');
    if (!root) return;
    const query = (core.$('#codeFileSearch')?.value || '').trim().toLowerCase();
    const files = core.state.codeEditor.files.filter((file) => !query || String(file.path).toLowerCase().includes(query));
    if (!core.state.codeEditor.projectId) {
      core.setHtml(root, '<div class="empty-state">Seleccioná un proyecto para listar sus archivos.</div>');
      core.$('#codeFileCount').textContent = '0 archivos'; return;
    }
    if (!files.length) {
      core.setHtml(root, '<div class="empty-state">No hay archivos que coincidan con la búsqueda.</div>');
      core.$('#codeFileCount').textContent = `${core.state.codeEditor.files.length} archivos`; return;
    }
    const binary = new Set(['png','jpg','jpeg','webp','gif','ico','pdf','zip','glb','gltf','obj','fbx','mp3','wav','ogg','mp4','webm','sqlite','db','pyc','exe','dll']);
    core.setHtml(root, files.map((file) => {
      const ext = String(file.extension || '').replace(/^\./, '').toLowerCase();
      const unavailable = Number(file.size_bytes || 0) > 1_000_000 || binary.has(ext);
      const active = file.path === core.state.codeEditor.path ? ' is-active' : '';
      const size = Number(file.size_bytes || 0) < 1024 ? `${Number(file.size_bytes || 0)} B` : `${(Number(file.size_bytes || 0) / 1024).toFixed(1)} KB`;
      return `<button class="nodo-code-file${active}" type="button" data-code-open="${core.safe(file.path)}" ${unavailable ? 'disabled title="Archivo binario o demasiado grande para el editor de texto"' : ''}><span class="nodo-code-file-mark">${core.safe(ext.slice(0, 4).toUpperCase() || 'FILE')}</span><span class="nodo-code-file-copy"><b>${core.safe(file.path.split('/').pop())}</b><small>${core.safe(file.path)}</small></span><span class="nodo-code-file-size">${size}</span></button>`;
    }).join(''));
    core.$('#codeFileCount').textContent = `${core.state.codeEditor.files.length}${core.state.codeEditor.files.length >= 500 ? '+' : ''} archivos`;
  }

  async function loadCodeFiles(options = {}) {
    const projectId = (core.$('#codeProjectSelect')?.value || core.state.codeEditor.projectId || '').trim();
    if (!projectId) {
      core.state.codeEditor.files = []; core.state.codeEditor.projectId = '';
      renderCodeFileTree(); codeEditorStatus('Elegí un proyecto.', 'neutral'); return;
    }
    if (core.state.codeEditor.dirty && !options.force && !window.confirm('Tenés cambios sin guardar. ¿Descartar el borrador y actualizar los archivos?')) return;
    core.state.codeEditor.loading = true; codeEditorUpdate();
    try {
      const response = await core.api('/api/tools/dev_project_files/call', { method: 'POST', body: JSON.stringify({ arguments: { project_id: projectId, limit: 500 } }) });
      core.state.codeEditor.projectId = projectId;
      core.state.codeEditor.files = Array.isArray(response.files) ? response.files : [];
      core.state.codeEditor.dirty = false;
      if (options.keepOpen !== true) {
        core.state.codeEditor.path = ''; core.state.codeEditor.content = ''; core.state.codeEditor.baselineSha256 = '';
        core.$('#codeFileEditor').value = ''; core.$('#codeFileEditor').disabled = true;
        core.$('#codeFileName').textContent = 'Ningún archivo abierto'; core.$('#codeFileLanguage').textContent = 'Texto';
        codeEditorStatus(`Proyecto cargado · ${core.state.codeEditor.files.length} archivos`, 'success');
      }
      core.$('#codeEditorProjectMeta').textContent = projectId;
      renderCodeFileTree(); codeEditorUpdate();
    } catch (error) {
      core.state.codeEditor.files = []; renderCodeFileTree(); codeEditorStatus(error.message, 'error');
      throw error;
    } finally { core.state.codeEditor.loading = false; codeEditorUpdate(); }
  }

  async function openCodeFile(relativePath, options = {}) {
    const projectId = core.state.codeEditor.projectId || core.$('#codeProjectSelect')?.value;
    if (!projectId || !relativePath) throw new Error('Seleccioná un proyecto y un archivo.');
    if (core.state.codeEditor.dirty && relativePath !== core.state.codeEditor.path && !options.force && !window.confirm('Tenés cambios sin guardar. ¿Descartar el borrador y abrir otro archivo?')) return;
    core.state.codeEditor.loading = true; codeEditorStatus('Abriendo archivo seguro…', 'neutral'); codeEditorUpdate();
    try {
      const result = await core.api(codeReadRoute(projectId, relativePath));
      if (typeof result.content !== 'string' || typeof result.sha256 !== 'string') throw new Error('El servidor no devolvió contenido de texto y hash verificable.');
      core.state.codeEditor.projectId = projectId; core.state.codeEditor.path = relativePath;
      core.state.codeEditor.content = result.content; core.state.codeEditor.baselineSha256 = result.sha256; core.state.codeEditor.dirty = false;
      core.$('#codeFileEditor').value = result.content; core.$('#codeFileEditor').disabled = false;
      core.$('#codeFileName').textContent = relativePath; core.$('#codeFileLanguage').textContent = codeEditorLanguage(relativePath);
      codeEditorStatus(`${Number(result.size_bytes || 0).toLocaleString('es-AR')} bytes · SHA-256 ${result.sha256.slice(0, 12)}…`, 'success');
      renderCodeFileTree(); codeEditorUpdate();
    } catch (error) { codeEditorStatus(error.message, 'error'); throw error; }
    finally { core.state.codeEditor.loading = false; codeEditorUpdate(); }
  }

  async function saveCodeFile() {
    const { projectId, path, baselineSha256 } = core.state.codeEditor;
    const editor = core.$('#codeFileEditor');
    if (!projectId || !path || !editor || !core.state.codeEditor.dirty) return;
    const content = editor.value;
    if (new TextEncoder().encode(content).length > 1_000_000) throw new Error('El editor limita los guardados a 1 MB por archivo.');
    core.state.codeEditor.loading = true; codeEditorStatus('Verificando que el archivo no haya cambiado…', 'neutral'); codeEditorUpdate();
    try {
      const latest = await core.api(codeReadRoute(projectId, path));
      if (latest.sha256 !== baselineSha256) {
        codeEditorStatus('Conflicto: el archivo cambió desde que lo abriste. Recargalo y combiná los cambios antes de guardar.', 'error');
        throw new Error('El archivo cambió fuera de este editor. Se rechazó el guardado para no sobrescribir trabajo más reciente.');
      }
      const result = await core.api('/api/tools/dev_file_write/call', { method: 'POST', body: JSON.stringify({ arguments: { project_id: projectId, path, content, overwrite: true } }) });
      const readback = await core.api(codeReadRoute(projectId, path));
      if (readback.content !== content) throw new Error('El contenido guardado no coincide con la lectura de verificación.');
      core.state.codeEditor.content = content; core.state.codeEditor.baselineSha256 = readback.sha256; core.state.codeEditor.dirty = false;
      codeEditorStatus(`Guardado y verificado · ${Number(result.size_bytes || new TextEncoder().encode(content).length).toLocaleString('es-AR')} bytes · SHA-256 ${readback.sha256.slice(0, 12)}…`, 'success');
      await loadCodeFiles({ keepOpen: true });
      core.toast('Archivo guardado y verificado.');
    } catch (error) { if (!core.$('#codeFileStatus').textContent.startsWith('Conflicto:')) codeEditorStatus(error.message, 'error'); throw error; }
    finally { core.state.codeEditor.loading = false; codeEditorUpdate(); }
  }

  function discardCodeChanges() {
    if (!core.state.codeEditor.path || !core.state.codeEditor.dirty) return;
    core.$('#codeFileEditor').value = core.state.codeEditor.content;
    core.state.codeEditor.dirty = false; codeEditorStatus('Borrador descartado. El archivo en disco no cambió.', 'neutral'); codeEditorUpdate();
  }

  async function searchCodeProjectContent() {
    const projectId = core.state.codeEditor.projectId || core.$('#codeProjectSelect')?.value;
    const query = (core.$('#codeContentSearch')?.value || '').trim();
    const target = core.$('#codeContentSearchResults');
    if (!projectId) return core.toast('Seleccioná un proyecto para buscar.');
    if (!query) { core.setHtml(target, '<small>Escribí un término para buscar en el contenido.</small>'); return; }
    const button = core.$('#codeContentSearchButton');
    if (button) { button.disabled = true; button.textContent = 'Buscando…'; }
    core.setHtml(target, '<small>Buscando en archivos de texto del proyecto…</small>');
    try {
      const result = await core.api('/api/tools/dev_project_search/call', { method: 'POST', body: JSON.stringify({ arguments: { project_id: projectId, query, limit: 100 } }) });
      const matches = Array.isArray(result.matches) ? result.matches : [];
      if (!matches.length) {
        core.setHtml(target, `<small>Sin coincidencias · ${Number(result.files_scanned || 0)} archivos revisados${result.truncated ? ' · búsqueda truncada' : ''}.</small>`);
        return;
      }
      core.setHtml(target, `<div class="nodo-code-search-meta">${matches.length} coincidencia(s) · ${Number(result.files_scanned || 0)} archivos revisados${result.truncated ? ' · límite alcanzado' : ''}</div>` + matches.map((match) => `<button type="button" class="nodo-code-search-hit" data-code-search-path="${core.safe(match.path)}" data-code-search-line="${Number(match.line) || 1}"><b>${core.safe(match.path)}</b><small>Línea ${Number(match.line) || 1}</small><code>${core.safe(match.snippet || '')}</code></button>`).join(''));
    } catch (error) {
      core.setHtml(target, `<small class="is-error">${core.safe(error.message)}</small>`);
      core.toast(error.message);
    } finally {
      if (button) { button.disabled = false; button.textContent = 'Buscar'; }
    }
  }

  async function previewCodeDiff() {
    const editor = core.$('#codeFileEditor');
    const panel = core.$('#codeDiffPanel');
    if (!editor || !core.state.codeEditor.path || !panel) return;
    const button = core.$('#codeShowDiff');
    if (button) { button.disabled = true; button.textContent = 'Comparando…'; }
    try {
      const result = await core.api('/api/tools/dev_file_diff/call', { method: 'POST', body: JSON.stringify({ arguments: {
        project_id: core.state.codeEditor.projectId, path: core.state.codeEditor.path,
        proposed_content: editor.value, expected_sha256: core.state.codeEditor.baselineSha256
      } }) });
      core.$('#codeDiffSummary').textContent = `+${Number(result.additions || 0)} / −${Number(result.deletions || 0)} · ${result.expected_sha256_matches ? 'base sin cambios externos' : 'el archivo cambió fuera del editor'}`;
      core.$('#codeDiffContent').textContent = result.diff || 'No hay diferencias entre el borrador y el archivo guardado.';
      panel.hidden = false;
      if (!result.expected_sha256_matches) codeEditorStatus('Conflicto detectado: el archivo en disco cambió desde que abriste este borrador.', 'error');
    } catch (error) { codeEditorStatus(error.message, 'error'); core.toast(error.message); }
    finally { if (button) { button.disabled = false; button.textContent = 'Ver diff'; } }
  }

  async function validateCodeFile() {
    const editor = core.$('#codeFileEditor');
    if (!editor || !core.state.codeEditor.path) return;
    const button = core.$('#codeValidateFile');
    if (button) { button.disabled = true; button.textContent = 'Validando…'; }
    try {
      const result = await core.api('/api/tools/dev_file_validate/call', { method: 'POST', body: JSON.stringify({ arguments: { path: core.state.codeEditor.path, content: editor.value } }) });
      if (!result.supported) {
        codeEditorStatus(result.message || 'No hay un validador disponible para este formato.', 'warning');
      } else if (result.valid) {
        codeEditorStatus(`Sintaxis válida · ${result.validator} · borrador sin ejecutar`, 'success');
      } else {
        const details = (result.diagnostics || []).join(' ').slice(0, 360);
        const location = result.location?.line ? ` · línea ${result.location.line}` : '';
        codeEditorStatus(`Error de sintaxis${location}: ${details}`, 'error');
      }
    } catch (error) { codeEditorStatus(error.message, 'error'); core.toast(error.message); }
    finally { if (button) { button.disabled = false; button.textContent = 'Validar'; } }
  }

  function sendCodeContextToChat() {
    if (!core.state.codeEditor.path) return;
    const body = core.$('#codeFileEditor').value.slice(0, 6500);
    const note = `Trabajá sobre el proyecto local «${core.state.codeEditor.projectId}». Archivo abierto: «${core.state.codeEditor.path}». Analizá el código y proponé cambios concretos; no afirmes que guardaste el archivo.\n\nContenido actual (puede estar truncado a 6500 caracteres):\n\n${body}`;
    const prompt = core.$('#assistantPrompt');
    if (prompt) prompt.value = note.slice(0, 11900);
    window.location.hash = '#assistantWorkspace';
    window.setTimeout(() => prompt?.focus(), 80);
  }

  function bindCodeEditorEvents() {
    core.$('#codeProjectSelect')?.addEventListener('change', async (event) => {
      const next = event.currentTarget.value;
      if (core.state.codeEditor.dirty && !window.confirm('Tenés cambios sin guardar. ¿Cambiar de proyecto y descartarlos?')) { event.currentTarget.value = core.state.codeEditor.projectId; return; }
      core.state.codeEditor.projectId = next; core.state.codeEditor.loadedProjectId = next;
      await loadCodeFiles({ force: true });
    });
    core.$('#codeProjectRefresh')?.addEventListener('click', () => loadCodeFiles({ keepOpen: true }).then(() => core.toast('Lista de archivos actualizada.')).catch((error) => core.toast(error.message)));
    core.$('#codeFileSearch')?.addEventListener('input', renderCodeFileTree);
    core.$('#codeContentSearchButton')?.addEventListener('click', searchCodeProjectContent);
    core.$('#codeContentSearch')?.addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); searchCodeProjectContent(); } });
    core.$('#codeContentSearchResults')?.addEventListener('click', async (event) => {
      const hit = event.target.closest('[data-code-search-path]');
      if (!hit) return;
      const line = Math.max(1, Number(hit.dataset.codeSearchLine) || 1);
      try {
        await openCodeFile(hit.dataset.codeSearchPath);
        const editor = core.$('#codeFileEditor');
        const starts = [0];
        for (let index = 0; index < editor.value.length; index++) if (editor.value[index] === '\n') starts.push(index + 1);
        const position = starts[Math.min(line - 1, starts.length - 1)];
        editor.focus(); editor.setSelectionRange(position, position);
        editor.scrollTop = Math.max(0, (line - 4) * 19);
        codeEditorUpdate();
      } catch (error) { core.toast(error.message); }
    });
    core.$('#codeShowDiff')?.addEventListener('click', previewCodeDiff);
    core.$('#codeValidateFile')?.addEventListener('click', validateCodeFile);
    core.$('#codeDiffClose')?.addEventListener('click', () => { core.$('#codeDiffPanel').hidden = true; });
    core.$('#codeFileTree')?.addEventListener('click', (event) => {
      const button = event.target.closest('[data-code-open]');
      if (!button || button.disabled) return;
      openCodeFile(button.dataset.codeOpen).catch((error) => core.toast(error.message));
    });
    core.$('#codeFileEditor')?.addEventListener('input', () => {
      core.state.codeEditor.dirty = core.$('#codeFileEditor').value !== core.state.codeEditor.content;
      codeEditorStatus(core.state.codeEditor.dirty ? 'Cambios sin guardar' : 'Sin cambios', core.state.codeEditor.dirty ? 'warning' : 'success'); codeEditorUpdate();
    });
    core.$('#codeFileEditor')?.addEventListener('scroll', () => { const gutter = core.$('#codeLineNumbers'); if (gutter) gutter.scrollTop = core.$('#codeFileEditor').scrollTop; });
    core.$('#codeFileEditor')?.addEventListener('click', codeEditorUpdate);
    core.$('#codeFileEditor')?.addEventListener('keyup', codeEditorUpdate);
    core.$('#codeFileEditor')?.addEventListener('keydown', (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') { event.preventDefault(); saveCodeFile().catch((error) => core.toast(error.message)); return; }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'g') {
        event.preventDefault(); const requested = Number(window.prompt('Ir a la línea:', '1'));
        if (Number.isInteger(requested) && requested > 0) {
          const starts = [0]; for (let index = 0; index < event.currentTarget.value.length; index++) if (event.currentTarget.value[index] === '\n') starts.push(index + 1);
          const position = starts[Math.min(requested - 1, starts.length - 1)]; event.currentTarget.focus(); event.currentTarget.setSelectionRange(position, position); codeEditorUpdate();
        }
        return;
      }
      if (event.key === 'Tab' && !event.shiftKey) {
        event.preventDefault(); const input = event.currentTarget; const start = input.selectionStart, end = input.selectionEnd;
        input.setRangeText('  ', start, end, 'end'); input.dispatchEvent(new Event('input', { bubbles: true }));
      }
    });
    core.$('#codeSaveFile')?.addEventListener('click', () => saveCodeFile().catch((error) => core.toast(error.message)));
    core.$('#codeDiscardChanges')?.addEventListener('click', discardCodeChanges);
    core.$('#codeSendToChat')?.addEventListener('click', sendCodeContextToChat);
    window.addEventListener('keydown', (event) => {
      if (!(event.ctrlKey || event.metaKey) || event.altKey) return;
      const key = event.key.toLowerCase();
      if (key === 'p') { event.preventDefault(); core.$('#codeFileSearch')?.focus(); core.$('#codeFileSearch')?.select(); }
      if (key === 'f' && event.shiftKey) { event.preventDefault(); core.$('#codeContentSearch')?.focus(); core.$('#codeContentSearch')?.select(); }
    });
  }

  function productionLoadExample() {
    const name = core.$('#productionToolSelect')?.value;
    const data = core.productionExamples[name];
    if (data) core.$('#productionToolArguments').value = JSON.stringify(data, null, 2);
  }

  async function productionRunTool() {
    const projectId = core.$('#productionProjectSelect')?.value || studioProjectId();
    const toolName = core.$('#productionToolSelect')?.value;
    if (!projectId || !toolName) throw new Error('Seleccioná un proyecto y una herramienta.');
    const args = JSON.parse(core.$('#productionToolArguments').value || '{}');
    if (!args || Array.isArray(args) || typeof args !== 'object') throw new Error('Los argumentos deben ser un objeto JSON.');
    args.project_id = projectId;
    core.$('#productionToolStatus').textContent = 'Ejecutando…';
    core.$('#productionToolOutput').textContent = 'Validando argumentos y permisos…';
    const result = await core.api(`/api/tools/${encodeURIComponent(toolName)}/call`, { method: 'POST', body: JSON.stringify({ arguments: args }) });
    core.$('#productionToolOutput').textContent = JSON.stringify(result, null, 2);
    core.$('#productionToolStatus').textContent = 'Completado';
    core.toast(`${toolName}: operación completada`);
  }

  function studioCanvasPoint(node, nodes, width, height, dimension) {
    const values = dimension === '2d' ? [Number(node.position?.[0] || 0), Number(node.position?.[1] || 0)] : [Number(node.position?.[0] || 0), Number(node.position?.[2] || 0)];
    const xs = nodes.map((item) => Number(item.position?.[0] || 0));
    const ys = nodes.map((item) => Number(item.position?.[dimension === '2d' ? 1 : 2] || 0));
    const minX = Math.min(-10, ...xs), maxX = Math.max(10, ...xs), minY = Math.min(-10, ...ys), maxY = Math.max(10, ...ys);
    const spanX = Math.max(20, maxX - minX), spanY = Math.max(20, maxY - minY);
    const x = 52 + ((values[0] - minX) / spanX) * (width - 104);
    const y = height - 44 - ((values[1] - minY) / spanY) * (height - 88);
    return { x, y };
  }

  function renderStudioScene(scene) {
    const canvas = core.$('#studioSceneViewport');
    const ctx = canvas?.getContext('2d');
    if (!ctx) return;
    const width = canvas.width, height = canvas.height;
    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = '#07121e'; ctx.fillRect(0, 0, width, height);
    ctx.strokeStyle = 'rgba(125,158,187,.12)'; ctx.lineWidth = 1;
    for (let x = 30; x < width; x += 40) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, height); ctx.stroke(); }
    for (let y = 20; y < height; y += 40) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(width, y); ctx.stroke(); }
    if (!scene?.nodes?.length) {
      ctx.fillStyle = '#8298ad'; ctx.font = '20px sans-serif'; ctx.fillText('Estudio de escenas · Cargá una escena', 32, 52);
      core.setHtml(core.$('#studioNodeList'), '<span class="empty-state">No hay nodos para mostrar.</span>');
      return;
    }
    const visible = scene.nodes.filter((node) => node.visible !== false);
    const selectedNode = scene.nodes.find((node) => node.id === core.state.studio.selectedNodeId);
    if (selectedNode) {
      ['X', 'Y', 'Z'].forEach((axis, index) => {
        const input = core.$(`#studioPos${axis}`);
        if (input && document.activeElement !== input) input.value = Number(selectedNode.position?.[index] || 0);
      });
    }
    const pos = new Map(visible.map((node) => [node.id, studioCanvasPoint(node, visible, width, height, scene.dimension)]));
    // Parent links are shown as hierarchy hints, not evaluated engine transforms.
    ctx.strokeStyle = 'rgba(107,215,220,.55)'; ctx.lineWidth = 2;
    for (const node of visible) {
      const parent = pos.get(node.parent_id), point = pos.get(node.id);
      if (parent && point) { ctx.beginPath(); ctx.moveTo(parent.x, parent.y); ctx.lineTo(point.x, point.y); ctx.stroke(); }
    }
    for (const node of visible) {
      const point = pos.get(node.id); if (!point) continue;
      const selected = node.id === core.state.studio.selectedNodeId;
      const kindColor = node.type.includes('camera') ? '#f7c873' : node.type.includes('light') ? '#ffdf82' : node.type.includes('collision') ? '#ff6d79' : node.type.includes('mesh') || node.type.includes('sprite') ? '#75c7ff' : '#67d8c8';
      ctx.beginPath(); ctx.arc(point.x, point.y, selected ? 11 : 7, 0, Math.PI * 2); ctx.fillStyle = kindColor; ctx.fill();
      if (selected) { ctx.beginPath(); ctx.arc(point.x, point.y, 16, 0, Math.PI * 2); ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 2; ctx.stroke(); }
      ctx.fillStyle = '#d5e6f2'; ctx.font = '12px sans-serif'; ctx.fillText(`${node.name} [${node.type}]`, point.x + 14, point.y - 10);
    }
    ctx.fillStyle = '#718aa2'; ctx.font = '11px monospace';
    ctx.fillText(scene.dimension === '2d' ? 'PROYECCIÓN X/Y · NO ES RENDER DEL MOTOR' : 'VISTA SUPERIOR X/Z · NO ES RENDER DEL MOTOR', 18, height - 14);
    core.$('#studioViewportMode').textContent = `${scene.dimension.toUpperCase()} · ${visible.length} nodos visibles`;
    core.setHtml(core.$('#studioNodeList'), scene.nodes.map((node) => `<button class="studio-node-chip ${node.id === core.state.studio.selectedNodeId ? 'selected' : ''}" type="button" data-studio-node="${core.safe(node.id)}"><b>${core.safe(node.name)}</b><small>${core.safe(node.type)} · ${core.safe(node.id)}</small></button>`).join(''));
  }

  function renderStudioLoaded(scene) {
    core.state.studio.loaded = JSON.parse(JSON.stringify(scene));
    core.state.studio.selectedNodeId = scene.nodes?.[0]?.id || null;
    core.$('#studioSceneJson').value = JSON.stringify(scene, null, 2);
    core.$('#studioSceneVersion').textContent = `v${scene.version} · ${scene.nodes.length} nodos`;
    const spatialSummary = core.$('#studioSpatialSummary');
    if (spatialSummary) { spatialSummary.hidden = true; spatialSummary.replaceChildren(); }
    core.$('#studioSaveScene').disabled = false;
    core.$('#studioValidateScene').disabled = false;
    core.$('#studioSpatialAudit').disabled = false;
    core.$('#studioImportExchange').disabled = false;
    core.$('#studioAddNode').disabled = false;
    renderStudioScene(scene);
  }

  async function studioCreateProject() {
    const projectId = core.$('#studioNewProjectId').value.trim();
    if (!projectId) throw new Error('Indicá un ID para el nuevo proyecto.');
    const result = await core.api('/api/studio/projects', { method: 'POST', body: JSON.stringify({ project_id: projectId, project_type: core.$('#studioNewProjectType').value, description: core.$('#studioNewProjectDescription').value.trim() }) });
    await loadStudioPanel(); core.$('#studioProjectSelect').value = projectId;
    studioReport({ created_project: result, note: 'Proyecto creado sin sobrescribir carpetas existentes.' });
    core.toast('Proyecto creado.');
  }

  function mutateStudioDraft(mutator) {
    let scene; try { scene = JSON.parse(core.$('#studioSceneJson').value); } catch (error) { throw new Error(`JSON inválido: ${error.message}`); }
    if (!Array.isArray(scene.nodes) || !scene.nodes.length) throw new Error('La escena no contiene nodos.');
    mutator(scene); core.$('#studioSceneJson').value = JSON.stringify(scene, null, 2); renderStudioScene(scene);
  }

  function studioAddNode() {
    const id = core.$('#studioNewNodeId').value.trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(id)) throw new Error('El ID debe tener 1-48 letras, números, _ o -.');
    mutateStudioDraft((scene) => {
      if (scene.nodes.some((node) => node.id === id)) throw new Error('Ya existe un nodo con ese ID.');
      const parent = scene.nodes.find((node) => node.id === core.state.studio.selectedNodeId) || scene.nodes.find((node) => node.id === 'root');
      if (!parent) throw new Error('No se encontró el nodo raíz.');
      const type = core.$('#studioNewNodeType').value;
      const node = { id, name: id.replace(/[_-]/g, ' '), type, parent_id: parent.id, position: [0, 0, 0], rotation: [0, 0, 0], scale: [1, 1, 1], visible: true, tags: [], metadata: {} };
      scene.nodes.push(node); core.state.studio.selectedNodeId = id;
    });
  }

  function studioDuplicateNode() {
    mutateStudioDraft((scene) => {
      const source = scene.nodes.find((node) => node.id === core.state.studio.selectedNodeId);
      if (!source) throw new Error('Seleccioná un nodo.');
      let id = `${source.id}_copy`, n = 2; while (scene.nodes.some((node) => node.id === id)) id = `${source.id}_copy${n++}`;
      const clone = JSON.parse(JSON.stringify(source)); clone.id = id; clone.name = `${source.name} Copy`; clone.position = clone.position.map((v) => Number(v) + 1);
      scene.nodes.push(clone); core.state.studio.selectedNodeId = id;
    });
  }

  function studioDeleteNode() {
    mutateStudioDraft((scene) => {
      const id = core.state.studio.selectedNodeId; if (!id || id === 'root') throw new Error('El nodo raíz no puede eliminarse.');
      const remove = new Set([id]); let changed = true;
      while (changed) { changed = false; for (const node of scene.nodes) if (remove.has(node.parent_id) && !remove.has(node.id)) { remove.add(node.id); changed = true; } }
      scene.nodes = scene.nodes.filter((node) => !remove.has(node.id)); core.state.studio.selectedNodeId = 'root';
    });
  }

  function studioApplyTransform() {
    mutateStudioDraft((scene) => {
      const node = scene.nodes.find((item) => item.id === core.state.studio.selectedNodeId); if (!node) throw new Error('Seleccioná un nodo.');
      const values = ['studioPosX','studioPosY','studioPosZ'].map((id) => Number(core.$(`#${id}`).value));
      if (values.some((value) => !Number.isFinite(value) || Math.abs(value) > 1000000)) throw new Error('Las posiciones deben ser números finitos dentro de ±1.000.000.');
      node.position = values;
    });
  }

  async function studioCreateScene() {
    const project = studioProjectId();
    if (!project) throw new Error('Seleccioná primero un proyecto.');
    const sceneId = studioSceneId();
    const result = await core.api(`/api/studio/projects/${encodeURIComponent(project)}/scenes`, { method: 'POST', body: JSON.stringify({ scene_id: sceneId, title: core.$('#studioSceneTitle').value.trim(), dimension: core.$('#studioDimension').value, engine: core.$('#studioEngine').value }) });
    core.$('#studioSceneId').value = result.scene_id;
    await studioLoadScene();
    studioReport({ created: result, message: 'Escena creada. El manifiesto es editable y está versionado.' });
    core.toast('Escena NODO Studio creada.');
  }

  async function studioLoadScene() {
    const project = studioProjectId(), sceneId = studioSceneId();
    if (!project || !sceneId) throw new Error('Seleccioná un proyecto e indicá el ID de escena.');
    const scene = await core.api(studioRoute(project, sceneId));
    renderStudioLoaded(scene);
    studioReport({ loaded: scene.scene_id, version: scene.version, nodes: scene.nodes.length, engine: scene.engine });
  }

  function studioBuildOperations(base, next) {
    if (!next || next.schema !== 'nodo.studio.scene.v1' || !Array.isArray(next.nodes)) throw new Error('El JSON debe ser un manifiesto nodo.studio.scene.v1 con nodes[].');
    if (next.scene_id !== base.scene_id || next.dimension !== base.dimension) throw new Error('No podés cambiar scene_id o dimension desde el editor. Creá otra escena para cambiar la dimensión.');
    if (next.title !== base.title || next.engine !== base.engine || JSON.stringify(next.metadata || {}) !== JSON.stringify(base.metadata || {}) || next.version !== base.version) throw new Error('Los campos title, engine, metadata y version son de cabecera. Editá nodos aquí; cambiá el motor creando una nueva escena.');
    const before = new Map(base.nodes.map((node) => [node.id, node]));
    const after = new Map(next.nodes.map((node) => [node.id, node]));
    const removed = new Set([...before.keys()].filter((id) => !after.has(id)));
    const operations = [];
    // Removing a parent already removes its descendants in the engine-neutral editor.
    const topRemoved = [...removed].filter((id) => {
      let parent = before.get(id)?.parent_id;
      while (parent) { if (removed.has(parent)) return false; parent = before.get(parent)?.parent_id; }
      return true;
    });
    for (const id of topRemoved) operations.push({ op: 'remove', id });
    for (const [id, node] of after) {
      if (!before.has(id)) continue;
      const old = before.get(id), patch = {};
      for (const key of ['name', 'type', 'parent_id', 'position', 'rotation', 'scale', 'asset_ref', 'material_ref', 'visible', 'tags', 'metadata']) {
        if (JSON.stringify(old[key] ?? null) !== JSON.stringify(node[key] ?? null) && key in node) patch[key] = node[key];
        else if (key in old && !(key in node)) patch[key] = key === 'parent_id' || key === 'asset_ref' || key === 'material_ref' ? null : (key === 'tags' ? [] : {});
      }
      if (Object.keys(patch).length) operations.push({ op: 'update', id, patch });
    }
    const added = [...after.values()].filter((node) => !before.has(node.id));
    const pending = new Map(added.map((node) => [node.id, node]));
    while (pending.size) {
      let progress = false;
      for (const [id, node] of [...pending]) {
        if (!node.parent_id || before.has(node.parent_id) || !pending.has(node.parent_id)) {
          operations.push({ op: 'add', node }); pending.delete(id); progress = true;
        }
      }
      if (!progress) throw new Error('Los nodos nuevos tienen padres inexistentes o una jerarquía circular.');
    }
    if (!operations.length) throw new Error('No hay cambios de nodos para guardar.');
    return operations;
  }

  async function studioSaveScene() {
    const project = studioProjectId(), sceneId = studioSceneId();
    if (!core.state.studio.loaded || !project || !sceneId) throw new Error('Cargá una escena antes de guardar.');
    let next;
    try { next = JSON.parse(core.$('#studioSceneJson').value); } catch (error) { throw new Error(`JSON inválido: ${error.message}`); }
    let ops = studioBuildOperations(core.state.studio.loaded, next), currentVersion = core.state.studio.loaded.version, applied = 0;
    // Batch up to 64 operations per optimistic versioned write.
    while (ops.length) {
      const batch = ops.splice(0, 64);
      const result = await core.api(studioRoute(project, sceneId), { method: 'PATCH', body: JSON.stringify({ expected_version: currentVersion, operations: batch }) });
      currentVersion = result.version; applied += Number(result.operations_applied || batch.length);
    }
    await studioLoadScene();
    studioReport({ saved: true, operations_applied: applied, new_version: currentVersion, history: 'Snapshot de versión anterior guardado por el estudio de escenas.' });
    core.toast(`Escena guardada · versión ${currentVersion}`);
  }

  async function studioValidateScene() {
    const project = studioProjectId(), sceneId = studioSceneId();
    if (!project || !sceneId) throw new Error('Seleccioná proyecto y escena.');
    // Validate editor contents locally before validating the committed manifest.
    const draft = JSON.parse(core.$('#studioSceneJson').value);
    if (draft.schema !== 'nodo.studio.scene.v1' || !Array.isArray(draft.nodes) || draft.nodes.length > 512) throw new Error('La escena debe ser nodo.studio.scene.v1 y tener hasta 512 nodos.');
    const ids = draft.nodes.map((node) => node.id);
    if (ids.some((id) => typeof id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(id)) || new Set(ids).size !== ids.length) throw new Error('Hay IDs de nodos inválidos o duplicados.');
    const idSet = new Set(ids), parentOf = new Map(draft.nodes.map((node) => [node.id, node.parent_id || null]));
    for (const node of draft.nodes) {
      if (node.parent_id && !idSet.has(node.parent_id)) throw new Error(`El nodo ${node.id} referencia un padre inexistente.`);
      for (const key of ['position', 'rotation', 'scale']) if (node[key] !== undefined && (!Array.isArray(node[key]) || node[key].length !== 3 || node[key].some((v) => typeof v !== 'number' || !Number.isFinite(v)))) throw new Error(`${node.id}.${key} debe contener tres números finitos.`);
    }
    for (const id of ids) { const seen = new Set(); let cur = id; while (cur) { if (seen.has(cur)) throw new Error(`Se detectó un ciclo en ${cur}.`); seen.add(cur); cur = parentOf.get(cur); } }
    const report = await core.api(`${studioRoute(project, sceneId)}/validate`, { method: 'POST' });
    studioReport(report); core.toast(`Validación: ${report.status}`);
  }

  function renderStudioSpatialSummary(report) {
    const root = core.$('#studioSpatialSummary');
    if (!root) return;
    root.replaceChildren();
    root.hidden = false;
    const metrics = report?.metrics || {};
    const counts = metrics.severity_counts || {};
    const heading = document.createElement('div');
    heading.className = 'studio-spatial-heading';
    const title = document.createElement('b');
    title.textContent = `Auditoría espacial: ${String(report?.status || 'desconocido').replaceAll('_', ' ')}`;
    const detail = document.createElement('span');
    detail.textContent = `${metrics.total_nodes || 0} nodos · ${metrics.bounded_nodes || 0} con bounds · ${metrics.overlap_candidates || 0} solapamientos · profundidad ${metrics.max_hierarchy_depth || 0}`;
    heading.append(title, detail);
    root.append(heading);
    const counters = document.createElement('div');
    counters.className = 'studio-spatial-counters';
    for (const severity of ['critical', 'high', 'warning', 'info']) {
      const item = document.createElement('span');
      item.className = `studio-spatial-counter severity-${severity}`;
      item.textContent = `${severity.toUpperCase()} ${Number(counts[severity] || 0)}`;
      counters.append(item);
    }
    root.append(counters);
    const issues = Array.isArray(report?.issues) ? report.issues : [];
    if (!issues.length) {
      const clean = document.createElement('p');
      clean.className = 'studio-spatial-clean';
      clean.textContent = 'No se detectaron problemas en los límites y proxies disponibles. Esto no sustituye la simulación física ni la revisión visual del motor.';
      root.append(clean);
      return;
    }
    const list = document.createElement('div');
    list.className = 'studio-spatial-issues';
    for (const issue of issues.slice(0, 40)) {
      const card = document.createElement('article');
      card.className = `studio-spatial-issue severity-${issue.severity || 'info'}`;
      const message = document.createElement('b');
      message.textContent = issue.message || issue.code || 'Hallazgo';
      const affected = document.createElement('small');
      affected.textContent = Array.isArray(issue.affected_nodes) && issue.affected_nodes.length ? `Nodos: ${issue.affected_nodes.join(', ')}` : 'Escena completa';
      const advice = document.createElement('p');
      advice.textContent = issue.recommendation || 'Revisar manualmente en el motor.';
      card.append(message, affected, advice);
      list.append(card);
    }
    root.append(list);
    if (issues.length > 40) {
      const more = document.createElement('small');
      more.textContent = `Mostrando 40 de ${issues.length} hallazgos. El JSON completo queda debajo.`;
      root.append(more);
    }
  }

  async function studioSpatialAudit() {
    const project = studioProjectId(), sceneId = studioSceneId();
    if (!project || !sceneId) throw new Error('Seleccioná proyecto y escena.');
    const report = await core.api(`${studioRoute(project, sceneId)}/spatial-audit`, { method: 'POST' });
    renderStudioSpatialSummary(report);
    studioReport(report);
    const counts = report?.metrics?.severity_counts || {};
    core.toast(`Auditoría espacial lista: ${counts.critical || 0} críticos, ${counts.high || 0} altos, ${counts.warning || 0} advertencias.`);
  }

  async function studioScanEngine() {
    const project = studioProjectId(); if (!project) throw new Error('Seleccioná un proyecto.');
    const result = await core.api(`/api/studio/projects/${encodeURIComponent(project)}/scan?engine=${encodeURIComponent(core.$('#studioEngine').value === 'generic' ? 'auto' : core.$('#studioEngine').value)}`);
    studioReport(result);
  }


  async function studioSnapshot() {
    const project = studioProjectId(); if (!project) throw new Error('Seleccioná un proyecto.');
    const result = await core.api(`/api/studio/projects/${encodeURIComponent(project)}/snapshot`, { method: 'POST' });
    studioReport(result); core.toast('Snapshot de proyecto generado.');
  }


  async function studioCreateVariant() {
    const project = studioProjectId(), source = core.$('#studioVariantSource').value.trim();
    if (!project || !source) throw new Error('Seleccioná proyecto e indicá la ruta de un asset existente.');
    const result = await core.api(`/api/studio/projects/${encodeURIComponent(project)}/variants`, { method: 'POST', body: JSON.stringify({ asset_id: `studio_variant_${Date.now()}`, source_path: source, variant_type: 'material', variant_name: 'default', overrides: { notes: 'Variant created from NODO Studio UI' } }) });
    studioReport(result); core.toast('Manifiesto de variante creado sin modificar el original.');
  }


  function bindStudioEvents() {
    bindCodeEditorEvents();
    core.$('#studioRefreshProjects')?.addEventListener('click', () => loadStudioPanel().then(() => core.toast('Proyectos actualizados.')).catch((error) => core.toast(error.message)));
    core.$('#studioCreateProject')?.addEventListener('click', () => studioCreateProject().catch((error) => { studioReport(error.message); core.toast(error.message); }));
    core.$('#studioAddNode')?.addEventListener('click', () => { try { studioAddNode(); core.toast('Nodo agregado al borrador.'); } catch (error) { core.toast(error.message); } });
    core.$('#studioDuplicateNode')?.addEventListener('click', () => { try { studioDuplicateNode(); core.toast('Nodo duplicado en el borrador.'); } catch (error) { core.toast(error.message); } });
    core.$('#studioDeleteNode')?.addEventListener('click', () => { try { studioDeleteNode(); core.toast('Nodo eliminado del borrador.'); } catch (error) { core.toast(error.message); } });
    core.$('#studioApplyTransform')?.addEventListener('click', () => { try { studioApplyTransform(); core.toast('Transformación aplicada al borrador.'); } catch (error) { core.toast(error.message); } });
    core.$('#studioCreateScene')?.addEventListener('click', () => studioCreateScene().catch((error) => { studioReport(error.message); core.toast(error.message); }));
    core.$('#studioLoadScene')?.addEventListener('click', () => studioLoadScene().catch((error) => { studioReport(error.message); core.toast(error.message); }));
    core.$('#studioSaveScene')?.addEventListener('click', () => studioSaveScene().catch((error) => { studioReport(error.message); core.toast(error.message); }));
    core.$('#studioValidateScene')?.addEventListener('click', () => studioValidateScene().catch((error) => { studioReport(error.message); core.toast(error.message); }));
    core.$('#studioSpatialAudit')?.addEventListener('click', () => studioSpatialAudit().catch((error) => { studioReport(error.message); core.toast(error.message); }));
    core.$('#studioScanEngine')?.addEventListener('click', () => studioScanEngine().catch((error) => core.toast(error.message)));
    core.$('#studioSnapshot')?.addEventListener('click', () => studioSnapshot().catch((error) => core.toast(error.message)));
    core.$('#studioCreateVariant')?.addEventListener('click', () => studioCreateVariant().catch((error) => core.toast(error.message)));
    core.$('#productionToolSelect')?.addEventListener('change', productionLoadExample);
    core.$('#productionLoadExample')?.addEventListener('click', productionLoadExample);
    core.$('#productionRunTool')?.addEventListener('click', () => productionRunTool().catch((error) => {
      core.$('#productionToolStatus').textContent = 'Error';
      core.$('#productionToolOutput').textContent = error.message;
      core.toast(error.message);
    }));
    core.$('#studioProjectSelect')?.addEventListener('change', () => {
      const productionSelect = core.$('#productionProjectSelect');
      if (productionSelect) productionSelect.value = core.$('#studioProjectSelect').value;
    });
    productionLoadExample();
    core.$('#studioSceneJson')?.addEventListener('input', () => {
      try { renderStudioScene(JSON.parse(core.$('#studioSceneJson').value)); } catch { core.$('#studioViewportMode').textContent = 'JSON en edición'; }
    });
    core.$('#studioNodeList')?.addEventListener('click', (event) => {
      const button = event.target.closest('[data-studio-node]'); if (!button) return;
      core.state.studio.selectedNodeId = button.dataset.studioNode;
      try { const scene = JSON.parse(core.$('#studioSceneJson').value); const selected = scene.nodes.find((node) => node.id === core.state.studio.selectedNodeId); if (selected) ['x','y','z'].forEach((axis,index) => core.$(`#studioPos${axis.toUpperCase()}`).value = Number(selected.position?.[index] || 0)); renderStudioScene(scene); } catch { /* keep current preview */ }
    });
    core.$('#studioSceneViewport')?.addEventListener('click', (event) => {
      const canvas = core.$('#studioSceneViewport'), rect = canvas.getBoundingClientRect();
      let scene; try { scene = JSON.parse(core.$('#studioSceneJson').value); } catch { return; }
      const point = { x: (event.clientX - rect.left) * canvas.width / rect.width, y: (event.clientY - rect.top) * canvas.height / rect.height };
      const visibleNodes = scene.nodes.filter((node) => node.visible !== false);
      const candidates = visibleNodes.map((node) => ({ node, p: studioCanvasPoint(node, visibleNodes, canvas.width, canvas.height, scene.dimension) }));
      candidates.sort((a,b) => Math.hypot(a.p.x-point.x,a.p.y-point.y)-Math.hypot(b.p.x-point.x,b.p.y-point.y));
      if (candidates[0] && Math.hypot(candidates[0].p.x-point.x,candidates[0].p.y-point.y) < 28) {
        core.state.studio.selectedNodeId = candidates[0].node.id; renderStudioScene(scene);
      }
    });
  }
















    return {
      bindStudioEvents, loadStudioPanel, };
  };
})();
