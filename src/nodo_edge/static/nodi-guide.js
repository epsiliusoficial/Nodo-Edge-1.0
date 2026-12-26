(() => {
  'use strict';
  const $ = (selector, root = document) => root.querySelector(selector);
  const { setHtml } = window.NodoSecureRendering;
  const root = $('#nodiHelper');
  if (!root) return;

  const panel = $('#nodiGuidePanel');
  const launcher = $('#nodiLauncher');
  const previous = $('#nodiPrevious');
  const next = $('#nodiNext');
  const showTarget = $('#nodiShowTarget');
  const seenKey = 'nodo_nodi_tour_seen_v078';
  const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;

  const steps = [
    {
      eyebrow: 'BIENVENIDA', title: '¡Hola! Soy Nodi.',
      text: 'Soy tu guía dentro de NODO. Te voy a mostrar para qué sirve cada parte y cómo empezar, con palabras simples. No hace falta que sepas programar para dar tus primeros pasos.',
      tip: 'Podés avanzar, volver o cerrar el recorrido. Mi botón queda en la esquina para cuando me necesites.',
      target: null, targetLabel: ''
    },
    {
      eyebrow: 'TU ESPACIO DE TRABAJO', title: 'Contame qué querés conseguir.',
      text: 'Acá escribís tu objetivo: crear una aplicación, mejorar un proyecto, preparar un videojuego o investigar una idea. NODO te ayuda a ordenar el trabajo y dividirlo en pasos que se puedan revisar.',
      tip: 'Empezá por explicar qué resultado esperás. Después podés agregar detalles y archivos de referencia.',
      target: '#assistantWorkspace', targetLabel: 'Abrir el espacio de trabajo'
    },
    {
      eyebrow: 'CONECTAR TUS IAs', title: 'Elegí con qué IA querés trabajar.',
      text: 'En esta parte preparás las conexiones con tus IAs. Vas a ver cuáles están listas y cuáles necesitan configuración. NODO puede trabajar con distintos servicios siempre que tengan una forma segura de conectarse.',
      tip: 'Una conexión lista no significa que la IA esté trabajando ahora. Nunca compartas contraseñas ni claves privadas en el chat.',
      target: '#universalAiHub', targetLabel: 'Ver las conexiones de IA'
    },
    {
      eyebrow: 'VIEWCODE', title: 'Revisá los cambios antes de aceptarlos.',
      text: 'Viewcode te muestra las acciones que pasan por NODO y los cambios que las IAs presentan. Podés comparar lo que había antes con lo que quieren dejar, y revisar quién pidió cada cambio.',
      tip: 'Aceptar una propuesta guarda tu decisión, pero no modifica los archivos por sí solo. Las acciones que ocurren fuera de NODO no se ven si nadie las informa.',
      target: '#viewcodePanel', targetLabel: 'Abrir Viewcode'
    },
    {
      eyebrow: 'CREAR PROYECTOS', title: 'También podés crear mundos y aplicaciones.',
      text: 'Las herramientas de producción te ayudan a trabajar en aplicaciones, escenas, modelos y proyectos de juegos. Elegí el espacio que corresponda y contale al equipo qué necesitás construir.',
      tip: 'Algunas tareas necesitan programas externos instalados. NODO te muestra cuando falta preparar algo.',
      target: '#productionStudioPanel', targetLabel: 'Ver herramientas de producción'
    },
    {
      eyebrow: 'PROTECCIÓN', title: 'Revisá los permisos y las aprobaciones.',
      text: 'NODO puede pedirte permiso antes de acciones importantes. En esta lista podés revisar qué se está pidiendo y decidir si querés permitirlo o rechazarlo.',
      tip: 'Cuando no entiendas una acción, no la apruebes todavía. Podés pedir más información o rechazarla.',
      target: '#approvalQueue', targetLabel: 'Ver las aprobaciones'
    },
    {
      eyebrow: 'PRUEBAS SEGURAS', title: 'Probá algunas herramientas por separado.',
      text: 'Este espacio permite revisar herramientas en un entorno separado antes de confiar en ellas. Así podés comprobar su comportamiento sin darles acceso libre al resto de NODO.',
      tip: 'Para usar esta función hace falta tener preparado un programa de aislamiento compatible. Si no está disponible, NODO debe avisarte.',
      target: '#sandboxPanel', targetLabel: 'Ver el espacio de pruebas'
    },
    {
      eyebrow: 'CONECTORES', title: 'Sumá conexiones para ampliar lo que puede hacer NODO.',
      text: 'Acá podés revisar conectores disponibles para integrar otros servicios y dispositivos. Antes de habilitar uno, mirá quién lo proporciona y qué acceso necesita.',
      tip: 'Una ficha o una firma ayudan a revisar su origen, pero no garantizan por sí solas que un conector sea seguro.',
      target: '#marketplaceHub', targetLabel: 'Ver conectores disponibles'
    },
    {
      eyebrow: 'RECORRIDO COMPLETO', title: '¡Listo! Ya conocés lo principal.',
      text: 'Ahora podés explorar NODO a tu ritmo. Cuando quieras ayuda, tocá mi botón en la esquina. También podés volver a empezar esta guía todas las veces que necesites.',
      tip: 'Un buen comienzo es un proyecto pequeño, con pasos claros y un resultado que puedas revisar.',
      target: null, targetLabel: ''
    }
  ];

  let current = 0;
  let authenticated = false;
  let highlightTimer = 0;
  let quickTarget = null;
  let contextTarget = null;
  const contextCard = $('#nodiContextCard');
  const contextOpen = $('#nodiContextOpen');
  const contextMap = {
    '#overview': { title: 'Tu espacio principal', text: 'Desde acá podés abrir tu proyecto, mirar quién está trabajando y entrar a los cambios recientes.', target: '#assistantWorkspace', label: 'Crear un proyecto' },
    '#viewcodePanel': { title: 'Cambios y actividad', text: 'Acá aparecen las acciones que NODO pudo registrar. Abrí cada propuesta para comparar el contenido anterior con el nuevo antes de decidir.', target: '#viewcodePanel', label: 'Ver los cambios' },
    '#assistantWorkspace': { title: 'Empezá con una idea', text: 'Escribí qué querés conseguir. Cuanto más claro sea el resultado que esperás, más fácil será organizar los pasos.', target: '#assistantWorkspace', label: 'Escribir una idea' },
    '#universalAiHub': { title: 'Conectá tus IAs', text: 'Revisá qué conexiones están preparadas y cuáles necesitan datos. Una conexión disponible no significa que el modelo esté trabajando ahora.', target: '#universalAiHub', label: 'Ver conexiones' },
    '#approvalQueue': { title: 'Tus decisiones importan', text: 'Revisá los permisos que piden las IAs. Si no entendés una acción, pedí más información o rechazala por ahora.', target: '#approvalQueue', label: 'Revisar permisos' },
    '#productionStudioPanel': { title: 'Crear cosas nuevas', text: 'Elegí el espacio de producción que corresponda a tu proyecto. NODO te avisará cuando falte preparar un programa externo.', target: '#productionStudioPanel', label: 'Ver herramientas de creación' },
  };

  const aiToggle = $('#nodiUseConnectedAi');
  const aiConfig = $('#nodiAiConfig');
  const aiProvider = $('#nodiAiProvider');
  const aiModel = $('#nodiAiModel');
  const aiModeNote = $('#nodiHelpModeNote');
  const askButton = $('#nodiAskButton');
  let questionInFlight = false;









  function syncNodiMode() {
    const enabled = Boolean(aiToggle?.checked);
    if (aiConfig) aiConfig.hidden = !enabled;
    if (aiModeNote) aiModeNote.textContent = enabled
      ? 'Modo IA conectada: al consultar, tu pregunta y la sección actual se enviarán al proveedor elegido. Puede consumir créditos.'
      : 'Modo guía local: uso la ayuda incluida y los datos visibles de tu espacio. Tu pregunta no sale de NODO.';
    if (enabled) {
      const provider = $('#assistantProvider')?.value;
      const model = $('#assistantModel')?.value?.trim();
      if (provider && aiProvider && !aiProvider.dataset.touched) aiProvider.value = provider;
      if (model && aiModel && !aiModel.value.trim()) aiModel.value = model;
    }
  }

  async function askConnectedModel(question) {
    const accessToken = sessionStorage.getItem('nodo_token') || '';
    if (!accessToken) throw new Error('Primero conectate a NODO para usar una IA.');
    const provider = aiProvider?.value || '';
    const model = aiModel?.value?.trim() || '';
    if (!provider || !model) throw new Error('Elegí un proveedor y escribí el ID exacto del modelo.');
    const response = await fetch('/api/nodi/assist', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${accessToken}` },
      body: JSON.stringify({ question, provider, model, section: activeContextKey().replace(/^#/, '') || 'general' }),
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.detail || `No se pudo consultar la IA (HTTP ${response.status}).`);
    if (typeof body.answer !== 'string' || !body.answer.trim()) throw new Error('La IA conectada no devolvió una respuesta utilizable.');
    return body;
  }

  function showQuickAnswer(title, text, note, target = null, label = '') {
    $('#nodiStepEyebrow').textContent = 'AYUDA RÁPIDA';
    $('#nodiStepHeading').textContent = title;
    $('#nodiStepText').textContent = text;
    $('#nodiStepTip').textContent = note;
    contextCard.querySelector('b').textContent = 'Esto puede ayudarte';
    contextCard.querySelector('span').textContent = text;
    quickTarget = target;
    if (contextOpen) { contextOpen.hidden = !target; contextOpen.textContent = label || 'Abrir sección'; }
    showTarget.hidden = !target;
    if (target) showTarget.querySelector('span').textContent = label || 'Mostrarme esta parte';
  }

  const hasSeen = () => {
    try { return window.localStorage.getItem(seenKey) === '1'; }
    catch { return true; }
  };
  const markSeen = () => {
    try { window.localStorage.setItem(seenKey, '1'); } catch { /* private browsing may block storage */ }
  };

  function activeContextKey() {
    const active = document.querySelector('.nav-item.active')?.getAttribute('href');
    const hash = window.location.hash;
    if (hash && contextMap[hash]) return hash;
    if (active && contextMap[active]) return active;
    const visible = [...document.querySelectorAll('main section[id]')]
      .filter((section) => { const rect = section.getBoundingClientRect(); return rect.top < window.innerHeight * .58 && rect.bottom > 110; })
      .sort((a,b) => Math.abs(a.getBoundingClientRect().top - 110) - Math.abs(b.getBoundingClientRect().top - 110))[0];
    return visible && contextMap[`#${visible.id}`] ? `#${visible.id}` : '#overview';
  }

  function refreshContextCard() {
    if (!contextCard) return;
    const key = activeContextKey();
    const context = contextMap[key] || contextMap['#overview'];
    const events = $('#viewcodeEventCount')?.textContent || '';
    const title = context.title;
    let text = context.text;
    if (key === '#viewcodePanel' && events) text = `Hay ${events} eventos visibles para esta credencial. ${context.text}`;
    contextCard.querySelector('b').textContent = title;
    contextCard.querySelector('span').textContent = text;
    contextTarget = context.target;
    if (contextOpen) { contextOpen.hidden = !context.target; contextOpen.textContent = context.label || 'Abrir esta parte'; }
  }

  function answerQuickQuestion(question) {
    const value = question.toLocaleLowerCase('es').normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    const entries = [
      { keys: ['viewcode','cambio','comparar','codigo','revision','propuesta'], title: 'Revisar cambios con Viewcode', text: 'Abrí Viewcode y elegí una propuesta. Vas a ver lo que había antes y lo que la IA propone. Podés aprobar o rechazar la propuesta; esa decisión no modifica archivos por sí sola.', target: '#viewcodePanel', label: 'Abrir Viewcode' },
      { keys: ['conectar','conexion','modelo','ia','ollama','openai','anthropic','mcp'], title: 'Conectar una IA', text: 'Entrá a Universal AI Hub y revisá el proveedor. Necesitás la dirección y los datos de acceso que ofrece ese servicio. Nunca pegues una clave privada en una conversación pública.', target: '#universalAiHub', label: 'Ver conexiones' },
      { keys: ['proyecto','aplicacion','app','juego','videojuego','crear'], title: 'Empezar un proyecto', text: 'Contale a NODO qué querés construir desde el espacio de trabajo. Podés empezar por una versión pequeña y revisar el plan antes de ejecutarlo.', target: '#assistantWorkspace', label: 'Crear un proyecto' },
      { keys: ['permiso','seguridad','aprobar','rechazar'], title: 'Revisar permisos', text: 'En Aprobaciones podés ver qué acceso solicita una acción y decidir si lo permitís o lo rechazás. Cuando tengas dudas, no la apruebes.', target: '#approvalQueue', label: 'Ver aprobaciones' }
    ];
    const match = entries.find((entry) => entry.keys.some((word) => value.includes(word)));
    if (match) return match;
    return { title: 'Vamos paso a paso', text: 'Todavía no tengo una respuesta preparada para esa pregunta. Probá con «cómo conecto una IA», «cómo ordeno la Oficina» o «cómo reviso cambios». También podés recorrer la guía completa.', target: null, label: '' };
  }

  function openContextTarget() {
    const target = contextTarget;
    if (!target) return;
    const section = $(target);
    if (!section) return;
    if (window.location.hash !== target) window.location.hash = target;
    section.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
    section.classList.remove('nodi-focus-ring');
    void section.offsetWidth;
    section.classList.add('nodi-focus-ring');
    window.clearTimeout(highlightTimer);
    highlightTimer = window.setTimeout(() => section.classList.remove('nodi-focus-ring'), 2600);
  }

  function openGuide({ auto = false } = {}) {
    if (!authenticated) return;
    panel.hidden = false;
    launcher.setAttribute('aria-expanded', 'true');
    root.classList.add('is-open');
    if (auto) markSeen();
    renderStep();
    refreshContextCard();
    window.setTimeout(() => next?.focus(), 40);
  }

  function closeGuide() {
    panel.hidden = true;
    launcher.setAttribute('aria-expanded', 'false');
    root.classList.remove('is-open');
    launcher.focus({ preventScroll: true });
  }

  function renderStep() {
    const step = steps[current];
    quickTarget = step.target || null;
    $('#nodiStepEyebrow').textContent = step.eyebrow;
    $('#nodiStepHeading').textContent = step.title;
    $('#nodiStepText').textContent = step.text;
    $('#nodiStepTip').textContent = step.tip;
    $('#nodiStepCount').textContent = current === 0 ? 'Bienvenida' : (current === steps.length - 1 ? 'Recorrido completo' : `Paso ${current} de ${steps.length - 2}`);
    $('#nodiStepNote').textContent = current === 0 ? 'Un recorrido corto y sin tecnicismos.' : (current === steps.length - 1 ? 'Podés volver a consultar esta guía.' : 'Seguí cuando estés listo.');
    const track = $('#nodiProgressTrack');
    track.style.gridTemplateColumns = `repeat(${steps.length - 2}, minmax(0, 1fr))`;
    setHtml(track, steps.slice(1, -1).map((_, index) => `<span class="${index + 1 <= Math.min(current, steps.length - 2) ? 'is-done' : ''}"></span>`).join(''));
    previous.disabled = current === 0;
    next.textContent = current === 0 ? 'Empezar' : (current === steps.length - 1 ? 'Terminar' : 'Continuar');
    showTarget.hidden = !step.target;
    if (step.target) { quickTarget = step.target; showTarget.querySelector('span').textContent = step.targetLabel; }
    refreshContextCard();
  }

  function showCurrentSection() {
    const target = quickTarget || steps[current].target;
    if (!target) return;
    const section = $(target);
    if (!section) return;
    if (window.location.hash !== target) window.location.hash = target;
    section.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
    section.classList.remove('nodi-focus-ring');
    // Reflow lets the short focus ring replay when revisiting a section.
    void section.offsetWidth;
    section.classList.add('nodi-focus-ring');
    window.clearTimeout(highlightTimer);
    highlightTimer = window.setTimeout(() => section.classList.remove('nodi-focus-ring'), 2600);
  }

  function activate() {
    authenticated = window.__nodoAuthenticated === true;
    root.classList.toggle('is-authenticated', authenticated);
    if (!authenticated) {
      if (!panel.hidden) panel.hidden = true;
      root.classList.remove('is-open');
      launcher.setAttribute('aria-expanded', 'false');
      return;
    }
    if (!hasSeen()) {
      window.setTimeout(() => openGuide({ auto: true }), 850);
    }
  }

  launcher.addEventListener('click', () => {
    if (panel.hidden) openGuide(); else closeGuide();
  });
  $('#nodiClose').addEventListener('click', closeGuide);
  $('#nodiSkip').addEventListener('click', () => { markSeen(); closeGuide(); });
  $('#nodiRestart').addEventListener('click', () => { current = 0; openGuide(); });
  $('#nodiShowTarget').addEventListener('click', showCurrentSection);
  previous.addEventListener('click', () => { current = Math.max(0, current - 1); renderStep(); });
  next.addEventListener('click', () => {
    if (current >= steps.length - 1) {
      markSeen();
      closeGuide();
      return;
    }
    current += 1;
    renderStep();
  });
  $('#nodiContextOpen')?.addEventListener('click', openContextTarget);
  aiToggle?.addEventListener('change', syncNodiMode);
  aiProvider?.addEventListener('change', () => { aiProvider.dataset.touched = '1'; });
  $('#assistantProvider')?.addEventListener('change', () => { if (aiToggle?.checked && !aiProvider?.dataset.touched) syncNodiMode(); });
  $('#assistantModel')?.addEventListener('change', () => { if (aiToggle?.checked && aiModel && !aiModel.value.trim()) syncNodiMode(); });
  syncNodiMode();

  $('#nodiQuickQuestionForm')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const input = $('#nodiQuickQuestion');
    const question = (input?.value || '').trim();
    if (!question) { input?.focus(); return; }
    if (questionInFlight) return;
    const useAI = Boolean(aiToggle?.checked);
    if (!useAI) {
      const answer = answerQuickQuestion(question);
      showQuickAnswer(answer.title, answer.text,
        'Esta respuesta usa la guía incluida en NODO. Tu pregunta no se envió a un proveedor externo.',
        answer.target, answer.label);
      input.value = '';
      return;
    }
    questionInFlight = true;
    if (askButton) { askButton.disabled = true; askButton.textContent = 'Consultando…'; }
    root.classList.add('is-thinking');
    if (aiModeNote) aiModeNote.textContent = 'Consultando la IA elegida mediante el motor gobernado de NODO…';
    try {
      const answer = await askConnectedModel(question);
      showQuickAnswer(`Esto me respondió ${answer.provider} · ${answer.model}`,
        answer.answer,
        'Esta respuesta vino de una IA conectada y puede contener errores. Revisá los pasos importantes antes de actuar. NODO no guardó el texto de la pregunta ni la respuesta.',
        null, '');
      input.value = '';
      root.classList.add('is-speaking');
      window.setTimeout(() => root.classList.remove('is-speaking'), 1800);
      if (aiModeNote) aiModeNote.textContent = `Respuesta recibida de ${answer.provider} / ${answer.model}. La pregunta y la respuesta no se guardaron en NODO.`;
    } catch (error) {
      const localAnswer = answerQuickQuestion(question);
      showQuickAnswer(localAnswer.title, localAnswer.text,
        `No pude consultar la IA: ${error.message} La guía local sigue disponible y no envió tu pregunta.`,
        localAnswer.target, localAnswer.label);
      if (aiModeNote) aiModeNote.textContent = `No se pudo consultar el proveedor: ${error.message}`;
    } finally {
      questionInFlight = false;
      root.classList.remove('is-thinking');
      if (askButton) { askButton.disabled = false; askButton.textContent = 'Consultar'; }
    }
  });
  window.addEventListener('hashchange', refreshContextCard);
  document.addEventListener('scroll', () => { if (!panel.hidden) refreshContextCard(); }, { passive: true });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !panel.hidden) closeGuide();
  });
  window.addEventListener('nodo:authenticated', activate);
  window.addEventListener('nodo:logged-out', activate);

  // Supports an already-authenticated tab as well as a login completed later.
  activate();
})();
