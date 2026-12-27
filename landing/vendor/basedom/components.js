// components.js
import { effect, createOwner, disposeOwner, runWithOwner } from './state.js';
import {
  attachLifecycleHooks,
  callOnMountRecursive,
  callOnUnmountRecursive,
  replaceContent,
  safeAppendElement
} from './lifecycle.js';

/**
 * Normalize an attribute value into a canonical JS type for application.
 * - Converts string "true"/"false" to booleans.
 * - Leaves functions, objects, booleans, and other values untouched.
 * This is intentionally minimal to avoid changing existing behavior.
 * @param {*} value
 * @returns {*}
 */
export function normalizeAttrValue(value) {
  if (typeof value === 'string') {
    const v = value.trim();
    if (v === 'true') return true;
    if (v === 'false') return false;
  }
  return value;
}

// Utility: Generate a scoped class name from a string
function hashString(str) {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = ((hash << 5) - hash) + str.charCodeAt(i);
    hash |= 0;
  }
  return 'x-' + Math.abs(hash).toString(36);
}

const injectedStyles = new Map();
let styleNonce = '';

/**
 * Sets the CSP nonce copied onto scoped `<style>` tags.
 * Call this before the first component renders. A strict `style-src` that
 * allows neither `'unsafe-inline'` nor this nonce will block those tags.
 * This does not make arbitrary HTML safe to inject.
 * @param {string} nonce
 */
export function setStyleNonce(nonce) {
  styleNonce = nonce ? String(nonce) : '';
  for (const tag of injectedStyles.values()) applyStyleNonce(tag);
}

function applyStyleNonce(tag) {
  if (!styleNonce) return;
  tag.nonce = styleNonce;
  tag.setAttribute('nonce', styleNonce);
}

/**
 * Applies an attribute to an element, handling reactive values and effects.
 * @param {HTMLElement} el - The element to apply the attribute to.
 * @param {string} key - The attribute name.
 * @param {*} value - The attribute value.
 * @param {Array} effectsToCleanup - Array to collect cleanup functions.
 */
const URL_ATTRS = new Set(['href', 'src', 'action', 'formaction', 'xlink:href']);
const BOOLEAN_PROPS = new Set(['checked', 'selected', 'disabled', 'readOnly', 'multiple', 'hidden', 'required']);
const RENDER_DISPOSE = Symbol.for('basedom.renderDispose');

function isJavascriptUrl(value) {
  return typeof value === 'string' && /^\s*javascript:/i.test(value);
}

/** Writes one attribute or DOM property. Does not parse HTML. */
function assignAttr(el, key, val) {
  if (URL_ATTRS.has(key) && isJavascriptUrl(val)) {
    el.removeAttribute(key);
    return;
  }
  if (key === 'value') {
    const next = val == null ? '' : String(val);
    if ('value' in el && el.value !== next) el.value = next;
    el.setAttribute('value', next);
    return;
  }
  if (BOOLEAN_PROPS.has(key)) {
    const on = val === '' || (Boolean(val) && val !== 'false');
    if (key in el) el[key] = on;
    if (on) el.setAttribute(key, '');
    else el.removeAttribute(key);
    return;
  }
  if (val == null || val === false) el.removeAttribute(key);
  else el.setAttribute(key, val === true ? '' : String(val));
}

function classNameFrom(value) {
  if (Array.isArray(value)) return value.flat().filter(Boolean).join(' ');
  if (typeof value === 'string') return value;
  return Object.entries(value).filter(([, entry]) => (typeof entry === 'function' ? entry() : entry)).map(([key]) => key).join(' ');
}

function applyStyleMap(el, value) {
  for (const [styleKey, styleValue] of Object.entries(value)) {
    const next = typeof styleValue === 'function' ? styleValue() : styleValue;
    el.style[styleKey] = next == null ? '' : String(next);
  }
}

function applyAttribute(el, key, value, effectsToCleanup) {
  value = normalizeAttrValue(value);
  if (key.startsWith('on') && typeof value === 'function') {
    const eventName = key.slice(2).toLowerCase();
    const handlerProp = `__${eventName}_handler`;
    if (el[handlerProp]) el.removeEventListener(eventName, el[handlerProp]);
    const wrapped = (event) => {
      const owner = ownerForElement(el);
      try {
        if (owner) return runWithOwner(owner, () => value(event));
        return value(event);
      } catch (error) {
        let current = owner;
        while (current) {
          if (typeof current.boundary === 'function') {
            current.boundary(error);
            return;
          }
          current = current.parent;
        }
        throw error;
      }
    };
    el.addEventListener(eventName, wrapped);
    el[handlerProp] = wrapped;
  } else if (key === 'class' && typeof value === 'object' && value !== null && !isSignalLike(value)) {
    effectsToCleanup.push(effect(() => { el.className = classNameFrom(value); }));
  } else if (key === 'style' && typeof value === 'object' && value !== null && !isSignalLike(value)) {
    effectsToCleanup.push(effect(() => { applyStyleMap(el, value); }));
  } else if (typeof value === 'function') {
    effectsToCleanup.push(effect(() => {
      const next = value();
      if (key === 'class' && next && typeof next === 'object') {
        el.className = classNameFrom(next);
        return;
      }
      if (key === 'style' && next && typeof next === 'object') {
        applyStyleMap(el, next);
        return;
      }
      assignAttr(el, key, next);
    }));
  } else if (typeof value === 'boolean') {
    assignAttr(el, key, value);
  } else {
    assignAttr(el, key, value);
  }
}

function ownerForElement(element) {
  let node = element;
  while (node) {
    if (node.__basedomOwner && !node.__basedomOwner.disposed) return node.__basedomOwner;
    node = node.parentNode;
  }
  return null;
}

function isSignalLike(value) {
  return typeof value === 'function' && (value.__isSignal || value._isSignal || typeof value.set === 'function');
}

// Visit selector punctuation outside strings, attribute selectors, and functions.
// A comma in :is(.a, .b) or [title="a, b"] does not separate selectors.
function* selectorTokens(selector) {
  let depth = 0;
  let quote = '';
  for (let i = 0; i < selector.length; i++) {
    const char = selector[i];
    if (char === '\\') { i++; continue; }
    if (quote) {
      if (char === quote) quote = '';
      continue;
    }
    if (char === '"' || char === "'") { quote = char; continue; }
    if (char === '/' && selector[i + 1] === '*') {
      const end = selector.indexOf('*/', i + 2);
      i = end < 0 ? selector.length : end + 1;
      continue;
    }
    if (char === '(' || char === '[') { depth++; continue; }
    if (char === ')' || char === ']') { depth--; continue; }
    if (depth === 0) yield { char, index: i };
  }
}

function splitSelectors(selector) {
  const parts = [];
  let start = 0;
  for (const { char, index } of selectorTokens(selector)) {
    if (char !== ',') continue;
    parts.push(selector.slice(start, index));
    start = index + 1;
  }
  parts.push(selector.slice(start));
  return parts;
}

function isPseudoElement(selector, index) {
  return /^::|^:(?:before|after|first-line|first-letter)\b/.test(selector.slice(index));
}

function rootSelector(selector, className) {
  let end = selector.length;
  for (const { char, index } of selectorTokens(selector)) {
    if (/\s|[>+~]/.test(char) || (char === '|' && selector[index + 1] === '|') || (char === ':' && isPseudoElement(selector, index))) {
      end = index;
      break;
    }
  }
  const first = selector.slice(0, end);
  const rest = selector.slice(end);
  // A sibling of the component root is outside its scope.
  if (/^[+~|]/.test(rest.trimStart())) return '';
  return `.${className}${first ? `:is(${first})` : ''}${rest}`;
}

function excludeSlots(selector) {
  let end = selector.length;
  for (const { char, index } of selectorTokens(selector)) {
    if (char === ':' && isPseudoElement(selector, index)) {
      end = index;
      break;
    }
  }
  return `${selector.slice(0, end)}:not([data-basedom-slot]):not([data-basedom-slot] *)${selector.slice(end)}`;
}

/** Scope selectors to the component root and its descendants. */
export function scopeCss(css, className) {
  function prefixSelectors(input, scopeClass) {
    // Scope @keyframes names
    const keyframesRegex = /@(?:-webkit-|-moz-|-o-)?keyframes\s+([a-zA-Z0-9_-]+)/g;
    const keyframesNames = [];
    const scopedKeyframesCSS = css.replace(keyframesRegex, (match, name) => {
      const scopedName = `${className}__${name}`;
      keyframesNames.push({ original: name, scoped: scopedName });
      return match.replace(name, scopedName);
    });
    // Remove @keyframes blocks
    const keyframesBlocks = [];
    let tempCss = scopedKeyframesCSS.replace(/@(?:-webkit-|-moz-|-o-)?keyframes[^{]+{[\s\S]*?}}/g, match => {
      keyframesBlocks.push(match);
      return '/*__KEYFRAME_PLACEHOLDER__*/';
    });
    // Replace animation names
    keyframesNames.forEach(({ original, scoped }) => {
      const nameRegex = new RegExp(`\\b${original}\\b`, 'g');
      tempCss = tempCss.replace(nameRegex, scoped);
    });
    // Restore keyframes blocks
    keyframesBlocks.forEach(block => {
      tempCss = tempCss.replace('/*__KEYFRAME_PLACEHOLDER__*/', block);
    });
    css = tempCss;
    const scopeOne = (sel) => {
      sel = sel.replace(/^(?:\s|\/\*[\s\S]*?\*\/)+/, '').trim();
      if (!sel) return '';
      if (sel.startsWith('&')) return `.${className}${sel.substring(1)}`;
      if (sel.startsWith(`.${className}`)) return sel;
      // Match either the first compound on the root itself, or the full
      // selector below it. A descendant prefix alone cannot match .panel h1
      // when .panel is the component root.
      const selectors = [`.${className} ${sel}`, rootSelector(sel, className)].filter(Boolean);
      // Slotted content is marked and keeps the parent's styles.
      return selectors.map(excludeSlots).join(', ');
    };
    // Prefix selectors
    css = css.replace(/(^|\})\s*([^{@}][^{]*)\{/g, (match, brace, selector) => {
      const selectors = splitSelectors(selector).map(scopeOne);
      return `${brace} ${selectors.join(', ')}{`;
    });
    // Prefix selectors in @media/@supports
    css = css.replace(/(@media[^{]+{[\s\S]*?})/g, block => {
      return block.replace(/([^{@}][^{]*)\{/g, (match, selector) => {
        const selectors = splitSelectors(selector).map(scopeOne);
        return `${selectors.join(', ')}{`;
      });
    });
    return css;
  }
  return prefixSelectors(css, className);
}

export function handleScopedStyles(styles, element) {
  if (!styles || typeof styles !== 'string' || !styles.trim()) return;

  const styleHash = hashString(styles);
  if (injectedStyles.has(styleHash)) {
    element.classList.add(styleHash);
    applyStyleNonce(injectedStyles.get(styleHash));
    return;
  }

  const scopedCSS = scopeCss(styles, styleHash);
  const styleTag = document.createElement('style');
  styleTag.textContent = scopedCSS;
  applyStyleNonce(styleTag);
  document.head.appendChild(styleTag);
  injectedStyles.set(styleHash, styleTag);
  element.classList.add(styleHash);
}

/**
 * Rewrites an already-injected scoped style sheet, keeping the class that is
 * already on mounted elements. Used by dev HMR. Production builds do not call it.
 * @param {string} className
 * @param {string} styles
 */
export function retargetScopedStyle(className, styles) {
  if (!className || !styles) return;
  const css = scopeCss(styles, className);
  let tag = injectedStyles.get(className);
  if (!tag) {
    tag = document.createElement('style');
    tag.setAttribute('data-basedom-style', className);
    document.head.appendChild(tag);
    injectedStyles.set(className, tag);
  }
  tag.textContent = css;
  applyStyleNonce(tag);
}

/**
 * Appends a child to an element, handling different types of children.
 * @param {HTMLElement} element - The parent element.
 * @param {*} child - The child to append.
 * @param {Array} effectsToCleanup - Array to collect cleanup functions.
 */
function appendChildToElement(element, child, effectsToCleanup) {
  if (typeof child === 'function') {
    const marker = document.createTextNode('');
    element.appendChild(marker);
    let currentChildNodes = [];
    let mountedNodes = new WeakSet();
    effectsToCleanup.push(effect(() => {
      const reactiveValue = child();
      // Flatten arrays of children (e.g. produced by x-for / lists of elements)
      const results = [];
      const collect = (val) => {
        if (Array.isArray(val)) {
          val.forEach(collect);
        } else if (typeof val === 'string' || typeof val === 'number') {
          results.push(document.createTextNode(String(val)));
        } else if (val instanceof DocumentFragment) {
          results.push(...Array.from(val.childNodes));
        } else if (val instanceof globalThis.Node) {
          results.push(val);
        } else if (val === null || typeof val === 'undefined') {
          // nothing
        } else if (typeof val === 'object' && val.__html) {
          const tempDiv = document.createElement('div');
          tempDiv.innerHTML = val.__html;
          results.push(...Array.from(tempDiv.childNodes));
        } else {
          results.push(document.createTextNode(String(val)));
        }
      };
      collect(reactiveValue);
      const newNodes = results;
      // Same text node: write textContent. This is the fine-grained path, not a virtual DOM diff.
      if (newNodes.length === 1 && newNodes[0].nodeType === Node.TEXT_NODE
        && currentChildNodes.length === 1 && currentChildNodes[0].nodeType === Node.TEXT_NODE) {
        if (currentChildNodes[0].textContent !== newNodes[0].textContent) {
          currentChildNodes[0].textContent = newNodes[0].textContent;
        }
        return;
      }
      if (newNodes.length === currentChildNodes.length && newNodes.every((node, i) => node === currentChildNodes[i])) {
        return;
      }
      currentChildNodes.forEach(node => {
        const finish = () => {
          callOnUnmountRecursive(node);
          if (node.parentNode === element) element.removeChild(node);
        };
        if (node.__basedomLeave) node.__basedomLeave(finish);
        else finish();
      });
      currentChildNodes = [];
      newNodes.forEach(newNode => {
        element.insertBefore(newNode, marker);
        currentChildNodes.push(newNode);
        if (!mountedNodes.has(newNode)) {
          callOnMountRecursive(newNode);
          mountedNodes.add(newNode);
        }
      });
    }));
  } else if (child instanceof DocumentFragment) {
    // Live fragments (x-for anchors) must keep their real nodes. Other fragments are copied.
    element.appendChild(child.__live ? child : child.cloneNode(true));
  } else if (child instanceof globalThis.Node) {
    element.appendChild(child);
  } else if (typeof child === 'object' && child !== null && child.__html) {
    const tempDiv = document.createElement('div');
    tempDiv.innerHTML = child.__html;
    Array.from(tempDiv.childNodes).forEach(node => {
      element.appendChild(node);
      if (node.nodeType === Node.ELEMENT_NODE && (child.__onMount || child.__onUnmount || child.__onUpdate)) {
        attachLifecycleHooks(node, {
          onMount: child.__onMount,
          onUnmount: child.__onUnmount,
          onUpdate: child.__onUpdate
        });
      }
    });
  } else {
    element.appendChild(document.createTextNode(String(child)));
  }
}

/**
 * Sets up lifecycle hooks for an element with effect cleanup.
 * @param {HTMLElement} element - The element to attach hooks to.
 * @param {Array} effectsToCleanup - Array of effect cleanup functions.
 * @param {Object} hooks - The lifecycle hooks {onMount, onUnmount, onUpdate}.
 */
function setupLifecycleHooks(element, effectsToCleanup, { onMount, onUnmount, onUpdate }) {
  // Compose a single onUnmount that runs effect cleanup then the user-provided onUnmount.
  const effectsCleanup = () => {
    if (effectsToCleanup.length === 0) return;
    effectsToCleanup.forEach(cleanup => cleanup());
    effectsToCleanup.length = 0;
  };

  const composedOnUnmount = (...args) => {
    try { effectsCleanup(); } catch (e) {}
    if (typeof onUnmount === 'function') {
      try { onUnmount(...args); } catch (e) {}
    }
  };

  attachLifecycleHooks(element, {
    onMount,
    onUnmount: composedOnUnmount,
    onUpdate
  });
}

/**
 * Creates an HTML element string with optional scoped CSS.
 *
 * @param {string} tag - The HTML tag name (e.g., 'div', 'p', 'button').
 * @param {string} styles - Scoped CSS styles for the component.
 * @param {object} [options] - Configuration object for the component.
 * @param {object} [options.attrs={}] - HTML attributes for the element.
 * @param {Array|string} [options.children=[]] - Child elements or text content.
 * @param {function} [options.onMount] - Lifecycle hook for when the component is mounted.
 * @param {function} [options.onUnmount] - Lifecycle hook for when the component is unmounted.
 * @param {function} [options.onUpdate] - Lifecycle hook for when the component should update (call triggerUpdate to invoke).
 * @param {function} [options.onSubmit]   – Form submit handler (preventDefault applied).
 * @returns {HTMLElement} The HTML element representation of the component.
 */
export function createComponent(tag, options = {}) {
  // Normalize options
  const opts = typeof options === 'object' && !Array.isArray(options) ? options : { children: options };
  const { attrs = {}, children = [], styles = '', namespaceURI, onMount, onUnmount, onUpdate, onSubmit } = opts;
  const element = namespaceURI ? document.createElementNS(namespaceURI, tag) : document.createElement(tag);

  // Merge event handlers from attrs and top-level options
  const allAttrs = { ...attrs };
  for (const key in opts) {
    if (key.startsWith('on') && typeof opts[key] === 'function' && !['onMount', 'onUnmount', 'onUpdate'].includes(key)) {
      allAttrs[key] = opts[key];
    }
  }

  // <form> submit handler
  if (tag === 'form' && typeof onSubmit === 'function') {
    delete allAttrs.onSubmit;
    element.addEventListener('submit', e => {
      e.preventDefault();
      onSubmit(e, element);
    });
  }

  // Attribute application (reactive and static)
  const effectsToCleanup = [];
  Object.entries(allAttrs).forEach(([key, value]) => applyAttribute(element, key, value, effectsToCleanup));

  // Scoped styles
  handleScopedStyles(styles, element);

  // Children
  (Array.isArray(children) ? children : [children]).forEach(child => appendChildToElement(element, child, effectsToCleanup));
  if (tag === 'select' && element.hasAttribute('value')) element.value = element.getAttribute('value');

  // Unified lifecycle hooks and effect cleanup
  setupLifecycleHooks(element, effectsToCleanup, { onMount, onUnmount, onUpdate });
  return element;
}

/**
 * Renders a component into a container, handling lifecycle cleanup and mounting.
 * @param {Function|HTMLElement|DocumentFragment|string|number} component - The component to render.
 * @param {HTMLElement} container - The container element.
 */
function resolveTarget(target) {
  if (typeof target === 'string') {
    if (typeof document === 'undefined') return null;
    return document.querySelector(target);
  }
  return target || null;
}

function releaseContainer(container) {
  const previous = container[RENDER_DISPOSE];
  container[RENDER_DISPOSE] = null;
  if (typeof previous === 'function') previous();
  else replaceContent(container, null);
}

/**
 * Mounts a component once. Signal updates flow through the bindings created
 * while the component ran; the component function is not called again.
 * @param {Function|HTMLElement|DocumentFragment|string|number} component
 * @param {HTMLElement|string} target
 * @returns {Node|string|number|null}
 */
export function mount(component, target) {
  const container = resolveTarget(target);
  if (!container) throw new Error(`mount target not found: ${String(target)}`);
  releaseContainer(container);
  const parentOwner = container.__basedomOwner || null;
  let node;
  try {
    node = parentOwner
      ? runWithOwner(parentOwner, () => (typeof component === 'function' ? component() : component))
      : (typeof component === 'function' ? component() : component);
  } catch (error) {
    if (typeof container.__basedomBoundary === 'function') {
      container.__basedomBoundary(error);
      return container;
    }
    throw error;
  }
  if (container.querySelector && container.querySelector('[data-boundary-fallback]')) {
    if (node && node.__basedomOwner) disposeOwner(node.__basedomOwner);
    return container;
  }
  if (node instanceof globalThis.Element || node instanceof DocumentFragment) replaceContent(container, node);
  else container.textContent = node == null ? '' : String(node);
  container[RENDER_DISPOSE] = () => {
    container[RENDER_DISPOSE] = null;
    replaceContent(container, null);
  };
  return node;
}

/** Removes a mount() or renderComponent() view and disposes its effects. */
export function unmount(target) {
  const container = resolveTarget(target);
  if (!container) return;
  releaseContainer(container);
}

export function renderComponent(component, container) {
  if (!container) return;
  releaseContainer(container);
  if (typeof component === 'function') {
    // Coarse path for plain render functions: re-call and replace real DOM.
    // SFC bindings should use mount(), which does not re-run the component.
    const owner = createOwner();
    const disposeEffect = runWithOwner(owner, () => effect(() => {
      replaceContent(container, null);
      const el = component();
      if (el instanceof globalThis.Element || el instanceof DocumentFragment) safeAppendElement(container, el);
      else container.textContent = el == null ? '' : String(el);
    }));
    container[RENDER_DISPOSE] = () => {
      disposeEffect();
      disposeOwner(owner);
      replaceContent(container, null);
    };
    return;
  }
  if (component instanceof globalThis.Element || component instanceof DocumentFragment) safeAppendElement(container, component);
  else container.textContent = component == null ? '' : String(component);
  container[RENDER_DISPOSE] = () => {
    container[RENDER_DISPOSE] = null;
    replaceContent(container, null);
  };
}
