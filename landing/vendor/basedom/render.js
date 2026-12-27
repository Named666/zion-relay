
// render.js

import { findMatchingRoute, parseQuery, routes } from './router.js';
import { renderComponent, createComponent, mount } from './components.js';
import { signal } from './state.js';
import { parseComponent } from './parser.js';
import { devWarn } from './dev.js';
import { resolveComponentPath } from './paths.js';
import { reportDiagnostic } from './diagnostics.js';

let activeLoad = null;

/** Aborts the route load() that is currently in flight. */
export function abortActiveRouteLoad() {
  if (activeLoad) {
    activeLoad.abort();
    activeLoad = null;
  }
}

function isLazyComponent(component) {
  return typeof component === 'function'
    && (component.__basedomLazy === true || component.constructor?.name === 'AsyncFunction');
}

function findOutlet(name = 'main') {
  const selector = name === 'main' ? '[x-outlet], [x-outlet="main"]' : `[x-outlet="${name}"]`;
  return document.querySelector(selector);
}

let routeStatusText = { loading: 'Loading…', error: 'This page failed to load.' };

/** Sets the text shown in an outlet while a route is loading or has failed. */
export function setRouteStatusText(text = {}) {
  routeStatusText = { ...routeStatusText, ...text };
}

function cleanPathFrom(matched) {
  return matched.map((entry) => entry.route.path).join('/');
}

function keepAliveMount(outlet, key, renderLeaf) {
  const cache = outlet.__basedomKeep || (outlet.__basedomKeep = new Map());
  const max = Number(outlet.getAttribute('x-keep-max') || 8);
  const include = (outlet.getAttribute('x-keep-include') || '').split(',').map((item) => item.trim()).filter(Boolean);
  if (include.length && !include.some((item) => key.includes(item))) {
    mount(renderLeaf, outlet);
    return;
  }
  for (const child of [...outlet.children]) child.style.display = 'none';
  let node = cache.get(key);
  if (!node) {
    node = document.createElement('div');
    node.setAttribute('data-keep-key', key);
    mount(renderLeaf, node);
    cache.set(key, node);
    while (cache.size > max) {
      const oldest = cache.keys().next().value;
      const dropped = cache.get(oldest);
      cache.delete(oldest);
      if (dropped && dropped.parentNode) dropped.remove();
    }
  }
  if (node.parentNode !== outlet) outlet.appendChild(node);
  node.style.display = '';
}

function statusNode(state, error) {
  const p = document.createElement('p');
  p.setAttribute('data-route-state', state);
  p.setAttribute('role', state === 'error' ? 'alert' : 'status');
  p.textContent = state === 'error'
    ? (error && error.message ? error.message : routeStatusText.error)
    : (typeof error === 'string' && error ? error : routeStatusText.loading);
  return p;
}


let errorBoundary = null;

export function setErrorBoundary(fn) { errorBoundary = fn; }


const hooks = { before: [], after: [] };

export function onBeforeRender(hook) { hooks.before.push(hook); }

export function onAfterRender(hook) { hooks.after.push(hook); }

let rootElement = null;
export let rootElementSelector = '#app';
const [currentView, setCurrentView] = signal(null);
export { setCurrentView };
let prevRoutes = [];
let lastRenderedPath = null;

export function resetRenderState() {
  prevRoutes = [];
  lastRenderedPath = null;
}
const componentCache = new Map();

export function clearComponentCache(path) {
  if (path) {
    componentCache.delete(path);
    devWarn(`Component cache cleared for: ${path}`);
  } else {
    componentCache.clear();
    devWarn('Component cache cleared');
  }
}

async function resolveComponent(component) {
  if (isLazyComponent(component)) {
    if (!component.__basedomResolved) {
      const pending = Promise.resolve().then(async () => {
        const loaded = component.__basedomLazy ? await component.load() : await component();
        if (typeof loaded === 'function') return loaded;
        if (loaded && typeof loaded.default === 'function') return loaded.default;
        throw reportDiagnostic('BD1011', 'Lazy screen did not resolve to a component', {
          hint: 'Return the component function from loadComponent(), or use the default export of import().'
        });
      });
      component.__basedomResolved = pending.catch((error) => {
        component.__basedomResolved = null;
        throw error;
      });
    }
    return component.__basedomResolved;
  }
  // Normalize to always return a function that accepts props
  // If it's already a function, return it directly to avoid creating an unnecessary wrapper
  if (typeof component === 'function') {
    return component;
  }

  if (typeof component !== 'string') {
    // If it's a DOM node or other value, wrap it into a function
    return () => component;
  }

  // If it's a string, treat .html paths specially; otherwise return a function that returns the string
  if (!component.endsWith('.html')) return () => component;
  const componentPath = resolveComponentPath(component);

  if (componentCache.has(componentPath)) {
    devWarn(`Component cache hit for: ${componentPath}`);
    return componentCache.get(componentPath);
  }

  try {
    const response = await fetch(componentPath);
    if (!response.ok) throw new Error(`Failed to fetch component: ${componentPath} (status: ${response.status})`);
    const sfcText = await response.text();
    const baseUrl = new URL(componentPath, window.location.href).href;
    const fn = await parseComponent(sfcText, { baseUrl });
    // parsed component is expected to be a function(props) => element
    componentCache.set(componentPath, fn);
    devWarn(`Component loaded and cached: ${componentPath}`);
    return fn;
  } catch (error) {
    devWarn(`Component load failed: ${componentPath}`, error);
    return () => createErrorElement('Component Load Error', error.message);
  }
}

function isPartialOutletUpdate(prevRoutes, newRoutes) {
  if (!prevRoutes || !newRoutes) return false;
  if (prevRoutes.length === 0) return false;
  if (prevRoutes.length !== newRoutes.length) return false;
  // all but last must match
  for (let i = 0; i < prevRoutes.length - 1; i++) {
    if (prevRoutes[i] !== newRoutes[i]) return false;
  }
  return true;
}


// Utility function for setting up the root element
function setupRootElement(selector) {
  const el = document.querySelector(selector);
  if (el) {
    devWarn(`Setting up root element at selector: ${selector}`, el);
    rootElement = el;
    rootElementSelector = selector;
    // Render the currentView directly (renderComponent is reactive now)
    renderComponent(currentView, rootElement);
  } else {
    devWarn(`Root element not found for selector: ${selector}`);
  }
  return el;
}

export function initialize(selector = '#app') {
  return setupRootElement(selector);
}

export function setRootElement(selector) {
  return setupRootElement(selector);
}


function routeProps(entry, params, query, extras, children, isLeaf) {
  return {
    params: { ...entry.params, ...params },
    query,
    children,
    outlet: entry.route.outlet || (isLeaf ? 'main' : undefined),
    routeData: isLeaf ? extras.routeData : undefined,
    routeError: isLeaf ? extras.routeError : undefined,
    routeState: isLeaf ? extras.routeState : undefined
  };
}

async function composeNestedLayouts(matched, params, query, extras = {}, leafOverride = null) {
  let childFn = null;
  for (let i = matched.length - 1; i >= 0; i--) {
    const entry = matched[i];
    const { route } = entry;
    const isLeaf = i === matched.length - 1;
    devWarn(`Composing layout: ${route.path}`);
    const componentFn = isLeaf && leafOverride ? leafOverride : await resolveComponent(route.componentFn);
    const currentChild = childFn;
    childFn = () => componentFn(routeProps(entry, params, query, extras, currentChild, isLeaf));
  }
  return childFn ? childFn() : null;
}

async function paintMatched(matched, params, query, extras, leafOverride) {
  const newRoutes = matched.map((entry) => entry.route);
  const outletName = matched[matched.length - 1].route.outlet || 'main';
  const outlet = findOutlet(outletName);
  if (leafOverride && outlet) {
    mount(leafOverride, outlet);
    if (prevRoutes.length === 0) prevRoutes = newRoutes;
    return;
  }
  if (!leafOverride && isPartialOutletUpdate(prevRoutes, newRoutes) && outlet) {
    const leaf = matched[matched.length - 1];
    try {
      const componentFn = await resolveComponent(leaf.route.componentFn);
      const renderLeaf = () => componentFn(routeProps(leaf, params, query, extras, undefined, true));
      if (outlet.hasAttribute('x-keep-alive')) keepAliveMount(outlet, leaf.route.path || cleanPathFrom(matched), renderLeaf);
      else mount(renderLeaf, outlet);
    } catch (error) {
      if (outlet.__basedomBoundary) {
        outlet.__basedomBoundary(error);
      } else {
        mount(() => statusNode('error', error), outlet);
      }
    }
    prevRoutes = newRoutes;
    return;
  }
  const element = await composeNestedLayouts(matched, params, query, extras, leafOverride);
  setCurrentView(element);
  prevRoutes = newRoutes;
}

async function runRouteLoad(matched, params, query, cleanPath, isCurrent) {
  const leaf = matched[matched.length - 1].route;
  const result = { routeData: undefined, routeError: null, routeState: 'ready', dropped: false };
  const warm = isLazyComponent(leaf.componentFn) ? resolveComponent(leaf.componentFn) : null;
  if (typeof leaf.load !== 'function' && !warm) return result;
  if (typeof leaf.load === 'function') {
    result.routeState = 'loading';
    await paintMatched(matched, params, query, result, () => statusNode('loading', leaf.meta && leaf.meta.loading));
    if (!isCurrent()) {
      result.dropped = true;
      return result;
    }
    abortActiveRouteLoad();
    const controller = new AbortController();
    activeLoad = controller;
    try {
      const data = await leaf.load({ params, query, path: cleanPath, signal: controller.signal });
      if (!isCurrent() || controller.signal.aborted) {
        result.dropped = true;
        return result;
      }
      result.routeData = data;
      result.routeState = 'ready';
    } catch (error) {
      if (!isCurrent() || controller.signal.aborted || (error && error.name === 'AbortError')) {
        result.dropped = true;
        return result;
      }
      result.routeError = error;
      result.routeState = 'error';
      reportDiagnostic('BD1010', error && error.message ? error.message : 'Route load failed', {
        hint: 'The layout stays mounted. Abort when signal is aborted so a newer navigation can drop this result.'
      });
      return result;
    } finally {
      if (activeLoad === controller) activeLoad = null;
    }
  }
  if (warm && typeof leaf.load !== 'function') {
    result.routeState = 'loading';
    await paintMatched(matched, params, query, result, () => statusNode('loading', leaf.meta && leaf.meta.loading));
    if (!isCurrent()) {
      result.dropped = true;
      return result;
    }
  }
  if (warm) {
    try {
      await warm;
    } catch (error) {
      if (!isCurrent()) {
        result.dropped = true;
        return result;
      }
      result.routeError = error;
      result.routeState = 'error';
      return result;
    }
  }
  return result;
}

export async function renderRoute(pathname, nav = {}) {
  const isCurrent = typeof nav.isCurrent === 'function' ? nav.isCurrent : () => true;
  if (!rootElement) {
    devWarn('renderRoute called but rootElement is not set.');
    return;
  }
  for (const hook of hooks.before) {
    devWarn('Calling before-render hook', hook);
    await Promise.resolve(hook());
  }
  try {
    let element;
    let notFoundElement;
    const [rawPath, queryString] = pathname.split('?');
    // Normalize path so it always starts with '/'
    const cleanPath = rawPath === '' || rawPath == null ? '/' : (rawPath.startsWith('/') ? rawPath : `/${rawPath}`);
    const query = parseQuery(queryString || '');
    devWarn(`Rendering route: ${cleanPath}`);
    const match = findMatchingRoute(cleanPath);
    if (match) {
      const { matched, params } = match;
      // An outlet can opt out of remounts for query parameters owned by its layout.
      const preservedQuery = findOutlet(matched.at(-1).route.outlet || 'main')
        ?.getAttribute('x-preserve-query')?.split(',').map(key => key.trim()).filter(Boolean) || [];
      if (lastRenderedPath && preservedQuery.length &&
          matched.length === prevRoutes.length && matched.every((entry, index) => entry.route === prevRoutes[index])) {
        const detailPath = path => {
          const url = new URL(path, 'http://basedom.local');
          for (const key of preservedQuery) url.searchParams.delete(key);
          url.searchParams.sort();
          return url.pathname + url.search;
        };
        if (detailPath(pathname) === detailPath(lastRenderedPath)) {
          lastRenderedPath = pathname;
          return { preserved: true };
        }
      }
      lastRenderedPath = null;
      // Set document title from route meta
      const titles = matched.map(m => {
        const t = m.route.meta?.title;
        return typeof t === 'function' ? t({ params, query }) : t;
      }).filter(Boolean).reverse();
      if (titles.length) {
        // reverse the order of titles for proper hierarchy
        titles.reverse();
        document.title = titles.join('')
      }

      const loaded = await runRouteLoad(matched, params, query, cleanPath, isCurrent);
      if (!isCurrent() || loaded.dropped) return { dropped: true };
      if (loaded.routeState === 'error') {
        await paintMatched(matched, params, query, loaded, () => statusNode('error', loaded.routeError));
        return;
      }
      await paintMatched(matched, params, query, loaded, null);
      lastRenderedPath = pathname;
      return;
    } else {
      lastRenderedPath = null;
      document.title = '404 Not Found';
      devWarn(`Route not found: ${pathname}`);
      notFoundElement = createComponent('h1', { children: '404 Not Found' });
      // Use the component: for the route with the longest matching prefix, or fallback to a simple message
      // For example, /unknown would match a route with path /* and use its component, while /unknown/unknown would match /* and /unknown/* but prefer the latter if it exists
      const fallbackRoute = findFallbackRoute(cleanPath);
      if (fallbackRoute) {
        devWarn(`Using fallback route for unmatched path: ${fallbackRoute.path}`);
        // Pass children as a function to match how nested layouts receive their outlet content
        const outletName = fallbackRoute.outlet || 'main';
        const outletSelector = outletName === 'main'
          ? '[x-outlet], [x-outlet="main"]'
          : `[x-outlet="${outletName}"]`;
        const outlet = document.querySelector(outletSelector);
        const props = { params: {}, query, children: () => notFoundElement, outlet: outletName };
        if (outlet) {
          // Render only into the existing outlet (partial update) so the surrounding layout is preserved
          renderComponent(() => notFoundElement, outlet);
          return;
        }
        // Fallback to full root replacement if no outlet is present
        const componentFn = await resolveComponent(fallbackRoute.componentFn);
        element = componentFn(props);
      } else {
        element = notFoundElement;
      }
    }
    setCurrentView(element);
    if (match) prevRoutes = match.matched.map(m => m.route);
  } catch (err) {
    lastRenderedPath = null;
    const errorContent = await handleError(err, 'during renderRoute');
    setCurrentView(errorContent);
  } finally {
    for (const hook of hooks.after) {
      devWarn('Calling after-render hook', hook);
      await Promise.resolve(hook());
    }
  }
}

export function findFallbackRoute(path) {
  // Choose the fallback route by longest matching prefix.
  devWarn(`Searching fallback for path: ${path}`);
  try {
    devWarn(`Available routes: ${routes.map(r => r.path).join(', ')}`);
  } catch (e) {
    devWarn('Could not list routes for debugging', e);
  }
  let fallback = null;
  let longestPrefix = -1;
  for (const route of routes) {
    let prefix = null;
    if (route.path === '*' || route.path === '/*') {
      prefix = '';
    } else if (route.path === '/') {
      prefix = '/';
    } else if (route.path.endsWith('/*')) {
      prefix = route.path.slice(0, -2);
    } else if (route.path.endsWith('*')) {
      prefix = route.path.slice(0, -1);
    } else {
      // exact path (no wildcard) should only match itself; include as prefix
      prefix = route.path;
    }

    devWarn(`Checking route '${route.path}' with prefix '${prefix}' against path '${path}'`);
    if (prefix !== null && path.startsWith(prefix)) {
      devWarn(`Prefix matched: '${prefix}' (len ${prefix.length})`);
      if (prefix.length > longestPrefix) {
        longestPrefix = prefix.length;
        fallback = route;
        devWarn(`New fallback selected: ${route.path}`);
      }
    }
  }
  devWarn(`Fallback result for '${path}': ${fallback ? fallback.path : 'none'}`);
  return fallback;
}

export function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Utility function for consistent error handling
function createErrorElement(title, message, style = { color: 'red', border: '1px solid red', padding: '10px' }) {
  return createComponent('div', {
    style,
    children: [
      createComponent('h3', { children: title }),
      createComponent('pre', { children: escapeHtml(message) })
    ]
  });
}

// Utility function for handling errors with boundary
async function handleError(err, context = '') {
  devWarn(`Error ${context}: ${err.message}`, err);
  let errorContent;
  if (errorBoundary) {
    try {
      errorContent = errorBoundary({ error: err });
      devWarn('Custom errorBoundary handled the error.');
    } catch (e) {
      devWarn('Error in errorBoundary handler', e);
      errorContent = createDefaultErrorElement(err);
    }
  } else {
    errorContent = createDefaultErrorElement(err);
  }
  return errorContent;
}

function createDefaultErrorElement(err) {
  const errorMessage = typeof err === 'string' ? err : err.message || 'An unknown error occurred.';
  return createErrorElement('Application Error', errorMessage);
}
