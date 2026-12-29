const os = require('os');
const fs = require('fs');
const path = require('path');
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'gomerch-acct-'));

const test = require('node:test');
const assert = require('node:assert');
const { createApp } = require('../app');
const { Storage } = require('../lib/storage');
const { QrisStore } = require('../lib/qrisStore');
const { UserStore } = require('../lib/users');

function setup() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gomerch-acct-'));
    const storage = new Storage(dir);
    const sdk = {
        getMe: async (t) => ({ user: { merchant_id: t === 'gobiz-2' ? 'M2' : 'M1', merchant_name: t === 'gobiz-2' ? 'Toko Dua' : 'Toko Satu' } }),
        refreshToken: async () => ({ access_token: 'acc', refresh_token: 'ref' }),
        getJournals: async () => ({ hits: [] })
    };
    const users = new UserStore({ storage, supabase: null });
    const app = createApp({ sdk, storage, supabase: null, store: new QrisStore(storage, null), users, accessKey: '' });
    return { app, dir };
}

async function withServer(app, fn) {
    const server = app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    try { await fn(`http://127.0.0.1:${server.address().port}`); } finally { server.close(); }
}

function cookieFrom(res) {
    const raw = res.headers.get('set-cookie') || '';
    return raw.split(';')[0];
}

test('GoMercha register, login, session cookie, link GoBiz, and logout flow', async () => {
    const { app, dir } = setup();
    await withServer(app, async (base) => {
        // Unauthenticated /account/me
        assert.strictEqual((await fetch(base + '/account/me')).status, 401);

        // Short password rejected
        let r = await fetch(base + '/account/register', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Budi', email: 'budi@example.com', password: '123' })
        });
        assert.strictEqual(r.status, 400);

        // Register valid account
        r = await fetch(base + '/account/register', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Budi', email: 'Budi@Example.com', password: 'password123' })
        });
        assert.strictEqual(r.status, 201);
        const setCookie = r.headers.get('set-cookie');
        assert.ok(setCookie.includes('HttpOnly'));
        const cookie = cookieFrom(r);
        const regBody = await r.json();
        assert.strictEqual(regBody.user.email, 'budi@example.com');
        assert.strictEqual(regBody.user.password_hash, undefined);

        // Ensure password is not stored in plaintext on disk
        const rawDisk = fs.readFileSync(path.join(dir, 'users.json'), 'utf8');
        assert.ok(!rawDisk.includes('password123'));
        assert.ok(rawDisk.includes('scrypt:'));

        // Duplicate email rejected
        r = await fetch(base + '/account/register', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Budi2', email: 'budi@example.com', password: 'password123' })
        });
        assert.strictEqual(r.status, 409);

        // Authenticated /account/me
        r = await fetch(base + '/account/me', { headers: { Cookie: cookie } });
        assert.strictEqual(r.status, 200);
        assert.strictEqual((await r.json()).user.name, 'Budi');

        // Link GoBiz merchant
        r = await fetch(base + '/account/link-gobiz', {
            method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
            body: JSON.stringify({ token: 'gobiz-1' })
        });
        assert.strictEqual(r.status, 200);
        assert.strictEqual((await r.json()).user.merchant_id, 'M1');

        // Read linked integration summary
        r = await fetch(base + '/account/integration', { headers: { Cookie: cookie } });
        assert.strictEqual(r.status, 200);
        assert.strictEqual((await r.json()).integration.merchant_id, 'M1');

        // CSRF cross-origin rejected
        r = await fetch(base + '/account/logout', {
            method: 'POST', headers: { Cookie: cookie, Origin: 'https://evil.example.com' }
        });
        assert.strictEqual(r.status, 403);

        // Logout invalidates session
        r = await fetch(base + '/account/logout', { method: 'POST', headers: { Cookie: cookie } });
        assert.strictEqual(r.status, 200);
        assert.strictEqual((await fetch(base + '/account/me', { headers: { Cookie: cookie } })).status, 401);

        // Wrong password rejected
        r = await fetch(base + '/account/login', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'budi@example.com', password: 'wrongpassword' })
        });
        assert.strictEqual(r.status, 401);

        // Correct password logs back in with linked merchant intact
        r = await fetch(base + '/account/login', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'budi@example.com', password: 'password123' })
        });
        assert.strictEqual(r.status, 200);
        assert.strictEqual((await r.json()).user.merchant_id, 'M1');
    });
});
