/* Shared safety helpers for DOM rendering. Keep this script before every other one. */
(() => {
  'use strict';

  const escapeHtmlText = (value) => String(value ?? '').replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[character]));

  // The visual-diff endpoint returns a PNG encoded as base64. Only accept the
  // PNG signature and base64 alphabet before putting it in an img data URL.
  const safePngBase64 = (value) => {
    if (typeof value !== 'string' || value.length < 16 || value.length > 4 * 1024 * 1024) return '';
    if (value.length % 4 !== 0 || !/^iVBORw0KGgo[A-Za-z0-9+/]*={0,2}$/.test(value)) return '';
    return value;
  };

  const BLOCKED_ELEMENTS = 'script,iframe,object,embed,base,meta,link,style,template,noscript,math,foreignObject,animate,set';
  const URL_ATTRIBUTES = new Set(['href', 'src', 'action', 'formaction', 'poster', 'xlink:href', 'background', 'cite', 'data']);
  const CSS_PERCENTAGES = ['width', '--agent-x', '--agent-y'];

  // Relative, http(s), mailto and blob URLs are allowed; data: only for raster images.
  const safeUrl = (value) => {
    const url = String(value ?? '').replace(/[\u0000-\u0020\u007f-\u009f]/g, '');
    const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(url)?.[1]?.toLowerCase();
    if (!scheme) return true;
    return ['http', 'https', 'mailto', 'blob'].includes(scheme) || /^data:image\/(?:png|jpeg|webp|gif);base64,/i.test(url);
  };

  const sanitize = (root) => {
    root.querySelectorAll(BLOCKED_ELEMENTS).forEach((node) => node.remove());
    root.querySelectorAll('*').forEach((node) => {
      for (const { name, value } of [...node.attributes]) {
        const key = name.toLowerCase();
        if (key.startsWith('on') || key === 'style' || key === 'srcdoc' || key === 'srcset'
          || (URL_ATTRIBUTES.has(key) && !safeUrl(value))) node.removeAttribute(name);
      }
      if (node.getAttribute('target') === '_blank') node.setAttribute('rel', 'noopener noreferrer');
      // Dynamic sizes travel as numbers, so the CSP does not need inline styles.
      for (const property of CSS_PERCENTAGES) {
        const attribute = `data-css-${property.replace(/^--/, '')}`;
        const number = Number(node.getAttribute(attribute) || NaN);
        if (Number.isFinite(number)) node.style.setProperty(property, `${number}%`);
      }
    });
    return root;
  };

  // The only Trusted Types policy of the application. Its output is parsed in an
  // inert document and sanitized below before any of it reaches the page.
  const policy = window.trustedTypes?.createPolicy('nodo-render', {
    createHTML: (value) => value,
    createScriptURL: (value) => {
      if (value !== '/sw.js') throw new TypeError('Script URL not allowed.');
      return value;
    },
  });

  const parse = (element, markup) => {
    const template = document.createElement('template');
    const svg = element.namespaceURI === 'http://www.w3.org/2000/svg';
    const text = String(markup ?? '');
    const source = svg ? `<svg xmlns="http://www.w3.org/2000/svg">${text}</svg>` : text;
    template.innerHTML = policy ? policy.createHTML(source) : source;
    sanitize(template.content);
    const fragment = document.createDocumentFragment();
    fragment.append(...(svg ? template.content.firstElementChild : template.content).childNodes);
    return fragment;
  };

  // The only way markup reaches the page.
  const setHtml = (element, markup) => { element.replaceChildren(parse(element, markup)); };
  const appendHtml = (element, markup) => { element.append(parse(element, markup)); };
  const serviceWorkerUrl = () => (policy ? policy.createScriptURL('/sw.js') : '/sw.js');

  Object.defineProperty(window, 'NodoSecureRendering', {
    configurable: false,
    enumerable: false,
    writable: false,
    value: Object.freeze({ escapeHtmlText, safePngBase64, safeUrl, setHtml, appendHtml, serviceWorkerUrl }),
  });
})();
