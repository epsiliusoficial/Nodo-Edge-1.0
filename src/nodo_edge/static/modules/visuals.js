// The picture of each thing: its icon, its brand logo and a real result of the tool.
(() => {
  const modules = (window.NodoModules ||= {});
  const escapeText = value => String(value ?? '').replace(/[&<>"']/g, sign => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[sign]);
  const version = '1.0.0';

  // First match wins. [pattern, family title, icon, colour]
  const FAMILIES = [
    ['senses', 'Ver, escuchar y crear', 'scan-eye', 'cyan', /^sense_/],
    ['image', 'Imagen, 2D y 3D', 'image', 'pink', /^(studio_|dev_(2d|3d|material|terrain|graphics|shader|model|scene|audio|image|blender|cinematic|story|storyboard|mod|collision)(_|$))/],
    ['code', 'Programar y probar', 'code', 'blue', /^(dev_(?!device)|viewcode_|nodo_(repair|capability|environment|task|tool_lab|project_intelligence))/],
    ['agents', 'Agentes y equipos', 'bot', 'violet', /^(swarm_|nodo_(swarm|agent|objective|intelligence|trust|ai_(?!app)))/],
    ['memory', 'Memoria y ahorro', 'piggy-bank', 'green', /^nodo_(ahorro|project|performance)/],
    ['connect', 'Conexiones y apps', 'plug', 'orange', /^nodo_(integration|event|connector|ai_app|apps|universal)/],
    ['own', 'Herramientas propias y guías', 'blocks', 'gold', /^nodo_/],
    ['pro', 'Trabajo profesional', 'clipboard-check', 'teal', /^pro_/],
    ['security', 'Seguridad', 'shield-check', 'red', /^cyber_/],
    ['study', 'Estudio y cálculo', 'graduation-cap', 'gold', /^(study_|utility_)/],
    ['devices', 'Dispositivos', 'cpu', 'orange', /./],
  ].map(([id, title, icon, tone, test]) => ({ id, title, icon, tone, test }));

  const ICONS = [
    [/music/, 'music'], [/audio_edit/, 'scissors'], [/image_text/, 'scan-text'], [/random_draw/, 'dices'], [/seal_/, 'stamp'], [/timer_/, 'timer'],
    [/spectrogram|audio_analyze/, 'audio-lines'], [/transcribe/, 'mic'], [/voice_generate|sfx|audio_mix/, 'volume-2'], [/video|cinematic|animation/, 'film'],
    [/storyboard|story_package/, 'clapperboard'], [/dialogue/, 'messages-square'], [/story/, 'book-open'], [/image_measure|scale_convert|space_program|area_/, 'ruler'],
    [/document_create/, 'file-plus'], [/document/, 'file-text'], [/checkpoint_create/, 'save'], [/restore|rollback/, 'rotate-ccw'], [/history|events$|runs$|releases/, 'history'],
    [/compare|diff|delta/, 'git-compare'], [/terrain/, 'mountain'], [/sprite|playability|level_layout/, 'gamepad-2'], [/atlas|tile/, 'grid-3x3'], [/background|image_asset/, 'image'],
    [/lighting|orientation_glazing/, 'lamp'], [/material_|shader/, 'palette'], [/rig_|_rig/, 'bone'], [/blender/, 'blend'], [/lod|world_partition/, 'layers'],
    [/style_bible|graphics/, 'paintbrush'], [/^(studio_|dev_(3d|scene|model|collision))/, 'box'], [/_mod_/, 'puzzle'], [/android/, 'smartphone'], [/device_agent/, 'monitor'],
    [/secret|authorization/, 'key-round'], [/dependency|package/, 'package-search'], [/hash|fingerprint|integrity/, 'fingerprint'], [/incident|sla_/, 'siren'], [/^cyber_/, 'shield'],
    [/bug/, 'bug'], [/preview/, 'eye'], [/file_write|patch|repair/, 'wrench'], [/dev_project|project_snapshot|matter/, 'folder'], [/file_/, 'file-code'], [/prompt/, 'message-square'],
    [/notes|appoint/, 'notebook-pen'], [/flashcards/, 'layers-2'], [/quiz/, 'circle-help'], [/citation/, 'quote'], [/unit_convert/, 'shuffle'], [/math|grade|totals/, 'calculator'], [/text_analyze/, 'type'],
    [/schedule|deadline|due|expiry|plan_create|booking|period/, 'calendar-days'], [/cost|margin|budget|billing|cash|pay|fee|price|rate_parity|mortgage|tuition|retainer|balance_rollup/, 'receipt'],
    [/invoice|tax|ledger|bank/, 'receipt'], [/memory/, 'brain'], [/knowledge|relation|graph/, 'network'], [/swarm|team|roster|staff|fte|headcount|employee|recruitment/, 'users'],
    [/trust|verify|validate|audit|check|gate|compliance/, 'shield-check'], [/route|shipment|delivery|fleet|dock/, 'truck'], [/inventory|stock|reorder|pallet|storage/, 'warehouse'],
    [/temperature|cold_chain|thermal/, 'thermometer'], [/mqtt|event_/, 'radio'], [/alert|anomaly/, 'bell'], [/integration|connector/, 'plug'], [/ai_app|apps_/, 'app-window'], [/skills|recipe|catalog/, 'library'],
    [/debate|council|blueprint/, 'messages-square'], [/blind|leaderboard/, 'award'], [/metoll|evolution/, 'sparkles'], [/search|retrieve|lookup/, 'search'], [/objective/, 'target'], [/dispatch|_run$|execute/, 'rocket'],
    [/performance|benchmark|utilization|efficiency|oee|capacity/, 'gauge'], [/water|irrigation|dilution|hydraulic|pipe_/, 'droplets'], [/fuel|energy/, 'fuel'], [/ratio|rate|yield|lift|pareto|variance|metrics|report/, 'chart-line'],
    [/_(create|list|get|update|archive|import|export)$/, 'table'],
  ];
  const TRADES = { accounting: 'calculator', legal: 'scale', healthcare: 'stethoscope', architecture: 'ruler', construction: 'hard-hat', engineering: 'cog', hr: 'users', logistics: 'truck', retail: 'shopping-bag', manufacturing: 'factory', real: 'house', hospitality: 'bed-double', education: 'graduation-cap', agriculture: 'sprout', it: 'server', research: 'flask-conical' };
  // Only brands whose mark is published in Simple Icons. The rest get a plain letter, never a made-up logo.
  const BRANDS = /*BRANDS*/{"autodesk maya":["autodeskmaya","cyan"],"autodesk":["autodesk","white"],"rhino 3d":["rhinoceros","red"],"solidworks":["dassaultsystemes","blue"],"intellij idea":["intellijidea","white"],"jetbrains rider":["rider","white"],"zed":["zedindustries","blue"],"sublime text":["sublimetext","orange"],"eclipse ide":["eclipseide","violet"],"android studio":["androidstudio","green"],"godot":["godotengine","blue"],"unreal engine":["unrealengine","white"],"unreal5":["unrealengine","white"],"roblox studio":["robloxstudio","blue"],"davinci resolve":["davinciresolve","blue"],"cinema 4d":["cinema4d","blue"],"obs studio":["obsstudio","white"],"google chrome":["googlechrome","blue"],"mozilla firefox":["firefoxbrowser","red"],"rstudio":["rstudioide","blue"],"jupyterlab":["jupyter","orange"],"docker desktop":["docker","blue"],"home assistant":["homeassistant","cyan"],"google drive":["googledrive","blue"],"google calendar":["googlecalendar","blue"],"google sheets":["googlesheets","green"],"gemini":["googlegemini","violet"],"mistral":["mistralai","red"],"hugging face":["huggingface","gold"],"mcp":["modelcontextprotocol","white"],"blender":["blender","orange"],"houdini":["houdini","red"],"freecad":["freecad","blue"],"krita":["krita","blue"],"gimp":["gimp","white"],"inkscape":["inkscape","white"],"figma":["figma","red"],"penpot":["penpot","white"],"vscodium":["vscodium","blue"],"cursor":["cursor","white"],"pycharm":["pycharm","white"],"webstorm":["webstorm","white"],"neovim":["neovim","green"],"xcode":["xcode","blue"],"unity":["unity","white"],"gamemaker":["gamemaker","white"],"libreoffice":["libreoffice","green"],"onlyoffice":["onlyoffice","white"],"obsidian":["obsidian","violet"],"notion":["notion","white"],"audacity":["audacity","blue"],"kdenlive":["kdenlive","blue"],"discord":["discord","blue"],"telegram":["telegram","cyan"],"signal":["signal","blue"],"zoom":["zoom","blue"],"qgis":["qgis","green"],"postman":["postman","red"],"insomnia":["insomnia","violet"],"anthropic":["anthropic","white"],"claude":["claude","red"],"ollama":["ollama","white"],"github":["github","white"],"gitlab":["gitlab","orange"],"gmail":["gmail","red"],"paypal":["paypal","blue"],"mqtt":["mqtt","pink"],"cloudflare":["cloudflare","orange"],"supabase":["supabase","green"],"stripe":["stripe","blue"],"linear":["linear","blue"],"jira":["jira","blue"],"trello":["trello","blue"],"todoist":["todoist","red"],"airtable":["airtable","cyan"],"shopify":["shopify","green"],"hubspot":["hubspot","red"],"whatsapp":["whatsapp","green"],"n8n":["n8n","red"],"zapier":["zapier","orange"],"sentry":["sentry","violet"],"vercel":["vercel","white"],"perplexity":["perplexity","cyan"],"deepseek":["deepseek","blue"],"dropbox":["dropbox","blue"],"spotify":["spotify","green"],"asana":["asana","red"]};

  const icon = (name, extra = '') => `<svg class="glyph ${extra}" aria-hidden="true"><use href="/static/tool-icons.svg?v=${version}#${name}"></use></svg>`;
  const familyOf = name => FAMILIES.find(family => family.test.test(name));
  function iconOf(name) {
    const trade = /^pro_([a-z]+)_/.exec(name);
    if (trade && TRADES[trade[1]] && /_(create|list|get|update|archive|import|export|report)$/.test(name)) return TRADES[trade[1]];
    return ICONS.find(([test]) => test.test(name))?.[1] || TRADES[trade?.[1]] || familyOf(name).icon;
  }
  function brandOf(...texts) {
    const words = texts.filter(Boolean).join(' ').toLowerCase().replace(/[^a-z0-9]+/g, ' ');
    return Object.keys(BRANDS).find(key => ` ${words} `.includes(` ${key} `));
  }
  function logo(label, ...hints) {
    const key = brandOf(label, ...hints);
    if (!key) return `<span class="brand-tile is-letter" aria-hidden="true">${escapeText(String(label || '?').trim().charAt(0).toUpperCase())}</span>`;
    const [slug, colour] = BRANDS[key];
    return `<span class="brand-tile brand-${escapeText(colour)}" aria-hidden="true"><svg><use href="/static/brand-icons.svg?v=${version}#${escapeText(slug)}"></use></svg></span>`;
  }

  let showcase = { examples: {}, images: new Set() };
  let words = { names: {}, values: {} };  // the tools answer in English; people read Spanish
  const own = (table, key) => Object.hasOwn(table, key) ? table[key] : key;
  const field = key => own(words.names, key).replaceAll('_', ' ');
  const reading = value => own(words.values, value);
  let loading;
  function load() {
    const read = file => fetch(`/static/showcase/${file}.json?v=${version}`).then(answer => answer.ok ? answer.json() : Promise.reject(new Error(String(answer.status))));
    loading ||= Promise.all([read('examples'), read('words')])
      .then(([data, spanish]) => { showcase = { examples: data.examples || {}, images: new Set(data.images || []) }; words = spanish; })
      .catch(() => { loading = null; });
    return loading;
  }
  const photo = name => `/static/showcase/${encodeURIComponent(name)}.webp?v=${version}`;
  // What the tool returns: a picture it made, the first facts of a real answer, or only its icon.
  function art(name, title) {
    const family = familyOf(name);
    if (showcase.images.has(name)) return `<div class="tool-art is-photo tone-${family.tone}"><img src="${photo(name)}" alt="Resultado real de ${escapeText(title)}" loading="lazy" decoding="async"></div>`;
    const lines = showcase.examples[name];
    if (lines) return `<div class="tool-art is-result tone-${family.tone}" role="img" aria-label="Ejemplo real: ${escapeText(lines.map(([key, value]) => `${field(key)} ${reading(value)}`).join('; '))}">${lines.map(([key, value]) => `<span><i>${escapeText(field(key))}</i><b>${escapeText(reading(value))}</b></span>`).join('')}${icon(iconOf(name), 'is-mark')}</div>`;
    return `<div class="tool-art is-plain tone-${family.tone}">${icon(iconOf(name))}</div>`;
  }

  modules.visuals = (core) => {
    // Every section carries the same icon as its entry in the menu.
    function decorateSections() {
      document.querySelectorAll('.nav-item[href^="#"]').forEach(link => {
        const section = document.getElementById(link.getAttribute('href').slice(1));
        const use = link.querySelector('use')?.getAttribute('href');
        const copy = section?.querySelector('.panel-heading > div');
        if (!use || !copy || copy.closest('.panel') !== section || copy.querySelector('.section-mark')) return;
        const mark = document.createElement('span'); mark.className = 'section-mark'; mark.setAttribute('aria-hidden', 'true');
        const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); svg.setAttribute('class', 'ui-icon');
        const shape = document.createElementNS('http://www.w3.org/2000/svg', 'use'); shape.setAttribute('href', use);
        svg.append(shape); mark.append(svg); copy.prepend(mark); copy.classList.add('has-section-mark');
      });
    }
    // Home: results made with NODO's own tools.
    async function drawGallery(titles) {
      const target = core.$('#homeGallery');
      if (!target || target.childElementCount) return;
      await load();
      const wanted = ['dev_model_generate', 'dev_2d_background_generate', 'dev_terrain_generate', 'dev_2d_sprite_sheet_generate', 'dev_3d_prop_forge_generate', 'dev_material_texture_generate', 'dev_2d_level_layout_generate', 'sense_audio_spectrogram'].filter(name => showcase.images.has(name));
      core.$('#homeGallerySection').hidden = !wanted.length;
      core.setHtml(target, wanted.map(name => `<a href="#tools" data-gallery-tool="${escapeText(name)}"><img src="${photo(name)}" alt="" loading="lazy" decoding="async"><span>${icon(iconOf(name))}${escapeText(titles.get(name)?.title || name)}</span></a>`).join(''));
    }
    decorateSections();
    return { art, brandOf, drawGallery, familyOf, FAMILIES, icon, iconOf, load, logo };
  };
})();
