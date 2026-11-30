import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// app.js is a module, so an inline on*="fn()" handler only resolves if fn is put on window.
test('every inline handler in index.html is exposed on window', () => {
    const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const app = readFileSync(new URL('../src/app.js', import.meta.url), 'utf8');
    const used = new Set([...html.matchAll(/\son[a-z]+="([A-Za-z_]\w*)\(/g)].map(m => m[1]));
    const list = app.match(/Object\.assign\(window,\s*\{([^}]*)\}/);
    assert.ok(list, 'window export list not found');
    const exposed = new Set(list[1].match(/\w+/g));
    const missing = [...used].filter(n => !exposed.has(n));
    assert.deepEqual(missing, []);
});
