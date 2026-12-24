// The engine cannot start because its data folder is locked or unwritable (WebView2 returns ERROR_BUSY,
// 0x800700AA, for both). VEIL must say why and keep the saved tabs. Synthetic profile only.
//   node tests/phase3/engine-blocked.mjs
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile } from 'node:fs/promises';
import { userInfo } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { startFixture } from '../integration/fixture.mjs';

const run = promisify(execFile);
const parent = resolve('.veil-dev');
await mkdir(parent, { recursive: true });
const directory = await mkdtemp(join(parent, 'engine-blocked-'));
const profile = join(directory, 'profile');
const desktop = process.env.VEIL_DESKTOP_DLL ?? resolve('apps/desktop/bin/Debug/net10.0-windows/Veil.Desktop.dll');
const env = { ...process.env, VEIL_DEV_VAULT_PASSPHRASE: 'synthetic-desktop-pass', VEIL_DEV_VAULT_RECOVERY: 'TESTA-TESTB-TESTC-TESTD-TESTE-TESTF-TESTG-TESTH' };
const { origin, server } = await startFixture();

async function stage(name) {
    const report = join(directory, `${name}.json`);
    await run('dotnet', [desktop, '--smoke', profile, origin, name, report], { timeout: 90_000, env })
        .catch(async error => { if (!(await readFile(report).catch(() => null))) throw error; });
    const result = JSON.parse(await readFile(report, 'utf8'));
    assert.equal(result.error, null, `${name}: ${result.error}`);
    return result;
}
const layout = async () => {
    const { Tabs, Selected } = JSON.parse(await readFile(join(profile, 'browser-state.json'), 'utf8'));
    return { Tabs, Selected };
};

try {
    await stage('write');
    const saved = await layout();
    assert.equal(saved.Tabs.length, 3);

    const engine = join(profile, 'webview2', 'EBWebView');
    await run('icacls', [engine, '/inheritance:r', '/grant', `${userInfo().username}:(OI)(CI)RX`]);
    try {
        console.log((await stage('engine-readonly')).status);
    } finally {
        await run('icacls', [engine, '/reset']);
    }
    assert.deepEqual(await layout(), saved, 'closing after a blocked start changed the saved tabs');

    console.log((await stage('engine-locked')).status);
    assert.deepEqual(await layout(), saved, 'saved tabs changed after recovery');
    console.log(`PASS engine-blocked · evidence ${directory}`);
} finally {
    server.close();
}
