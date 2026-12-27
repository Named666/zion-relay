<p align="center">
  <img src="docs/assets/basedom-logo.svg" alt="BaseDOM" width="520">
</p>

<h1 align="center">Build interfaces from HTML.</h1>

<p align="center">
  A small reactive UI library for browser apps. Signals connect your state to the real DOM, and a build step is optional.
</p>

<p align="center">
  <a href="docs/index.html">Documentation</a> ·
  <a href="docs/guides/index.html">Developer guides</a> ·
  <a href="docs/examples/index.html">Interactive examples</a> ·
  <a href="docs/limitations.md">Current limits</a>
</p>

BaseDOM is for developers who like writing HTML and want a direct way to make it reactive. A component lives in an `.html` file. Its setup creates signals and event handlers; bindings update the text, attributes, and elements that depend on those values.

There is no JSX or virtual DOM. The component setup runs once, and its reactive bindings update the existing DOM. You can load components with native browser modules and an import map, or use the optional Vite plugin for compilation and hot updates.

## What you can build

- **Reactive interfaces:** `signal`, `computed`, `effect`, `watch`, batching, and async resources.
- **HTML components:** templates, optional scoped styles, live props, emitted events, slots, and component-tree context.
- **Template behavior:** `{{ value }}`, `@click`, `:attribute`, `x-model`, `x-if`, `x-else`, `x-show`, and keyed `x-for` lists.
- **Client-side navigation:** nested routes, layouts and outlets, route parameters, lazy screens, loaders, guards, and hash mode for static hosts.
- **Optional modules:** fetch-and-swap directives and a virtual-list adapter. Import them only in apps that use them.

BaseDOM keeps its template expression language intentionally small. Put complex JavaScript in a setup module and return a function or computed value for the template to use.

For lists that can reorder, give each row a unique, stable `x-key` so BaseDOM can keep the right DOM node with each item.

## Get started without a build step

The browser needs an HTTP server and an import map to load package modules. Start a static server in your app folder; for example, `py -m http.server 8000` on Windows or `python3 -m http.server 8000` on macOS and Linux. Then open `http://localhost:8000`.

Add an import map to `index.html`. The root entry loads BaseDOM, and the trailing slash maps its internal modules:

```html
<script type="importmap">
{
  "imports": {
    "basedom": "https://raw.githack.com/Named666/BaseDOM/master/index.js",
    "basedom/": "https://raw.githack.com/Named666/BaseDOM/master/"
  }
}
</script>
<script type="module" src="./main.js"></script>
```

Use `loadComponent()` to load an HTML component and `mount()` to place it in the page:

```js
// main.js
import { loadComponent, mount } from 'basedom';

const Counter = await loadComponent(
  new URL('./Counter.html', import.meta.url).href
);
mount(Counter, '#app');
```

```html
<!-- Counter.html -->
<template>
  <button type="button" @click="increment">Count: {{ count }}</button>
</template>
<script setup src="./counter-setup.js"></script>
```

```js
// counter-setup.js
import { signal } from 'basedom';

export default function setup() {
  const [count, setCount] = signal(0);
  function increment() {
    setCount(value => value + 1);
  }
  return { count, increment };
}
```

The setup module must be same-origin with the component and in the component’s directory. You can also use inline `<script setup>` in trusted application components.

The import map above uses GitHub source files through raw.githack so browsers receive them as JavaScript modules. The playgrounds link directly to GitHub raw files when you want to inspect the source.

## Add the optional Vite plugin

The browser-module path above needs no package install or build tool. If your app already uses Vite, install BaseDOM and Vite, then register the plugin:

```bash
npm install basedom
npm install --save-dev vite
```

```js
// vite.config.js
import { defineConfig } from 'vite';
import { basedom } from 'basedom/vite';

export default defineConfig({
  plugins: [basedom()]
});
```

Add the usual Vite `dev`, `build`, and `preview` scripts to your `package.json`. The plugin compiles HTML imports, supports inline setup scripts, and provides development hot updates. Use the browser-module loader when you want to serve the component files directly.

## How BaseDOM compares

Different UI tools make different tradeoffs. This table compares the usual authoring and update model; it is not a speed ranking.

| Tool | Common approach | Where BaseDOM differs |
| --- | --- | --- |
| [React](https://react.dev/learn/describing-the-ui) | Components are JavaScript functions that return JSX; state drives the rendered UI. | BaseDOM keeps the template in an HTML component file and connects bindings directly to DOM nodes. It does not use JSX. |
| [Vue](https://vuejs.org/guide/essentials/template-syntax.html) | Single File Components can use HTML-based templates that Vue compiles, with a broad framework and tooling ecosystem. | BaseDOM has a smaller directive and expression surface. Its setup code runs once, and reactive bindings update the DOM nodes that read them. |
| [Solid](https://docs.solidjs.com/concepts/components-and-jsx/) | JSX components run once and use fine-grained reactivity without a virtual DOM. | BaseDOM shares the direct, fine-grained update model but uses HTML templates instead of JSX. |
| [htmx](https://htmx.org/docs/) | HTML attributes send HTTP requests and swap server responses into the page. | BaseDOM focuses on client-side component state and navigation. Its optional fetch module also supports targeted HTML swaps. |
| **BaseDOM** | HTML components, signals, and direct updates to the real DOM. | A compact option when you want browser-native files, a small runtime surface, and a no-build path. |

Choose React, Vue, or Solid when their larger ecosystems, conventions, or rendering features match your project. Choose htmx when server-rendered responses are the center of the interaction model. Try BaseDOM when you want HTML to stay the primary authoring surface and need reactive state and client-side components without a required compiler.

BaseDOM does not claim to be faster than these tools. It is also not a replacement for their wider ecosystem. It has no JSX, SSR, or hydration, and template expressions are not arbitrary JavaScript. See [current limitations](docs/limitations.md) before choosing it for a larger app.

## Learn by trying

The [documentation home](docs/index.html) introduces the model and core APIs. The [developer guides](docs/guides/index.html) cover setup, signals, templates, components, routing, async data, API reference, deployment, and troubleshooting.

The [interactive examples](docs/examples/index.html) let you try a counter, keyed todo list, reactive form, async resource, hash router, fetch-and-swap page, and virtual list. Each playground links to its component and setup source.

To preview the docs site and its live playgrounds locally, serve the repository root over HTTP and open `/docs/`:

```bash
py -m http.server 8000
# or: python3 -m http.server 8000
```

Then visit `http://localhost:8000/docs/`.

## License

BaseDOM is released under the MIT license.
