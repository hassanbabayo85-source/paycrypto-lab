const tag = document.querySelector('script[data-js][data-wasm]');
const mod = await import(tag.dataset.js);
const wasm = await mod.default({ module_or_path: tag.dataset.wasm });
window.dispatchEvent(new CustomEvent('TrunkApplicationStarted', { detail: { wasm } }));
