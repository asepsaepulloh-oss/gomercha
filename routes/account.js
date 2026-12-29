'use strict';

const { createLimiter, byIp } = require('../lib/rateLimit');

const COOKIE_NAME = 'gomerch_session';
const COOKIE_MAX_AGE = 30 * 24 * 60 * 60; // 30 days in seconds

function parseCookies(header) {
    const out = {};
    if (!header) return out;
    for (const part of String(header).split(';')) {
        const idx = part.indexOf('=');
        if (idx === -1) continue;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
    }
    return out;
}

function getSessionToken(req) {
    const auth = req.get('authorization') || '';
    if (auth.startsWith('Bearer gms_')) return auth.slice(7).trim();
    return parseCookies(req.get('cookie'))[COOKIE_NAME] || null;
}

function isHttpsRequest(req) {
    return req.secure || req.get('x-forwarded-proto') === 'https' || Boolean(process.env.VERCEL);
}

function setSessionCookie(req, res, token) {
    const attrs = [
        `${COOKIE_NAME}=${encodeURIComponent(token)}`,
        'Path=/',
        'HttpOnly',
        `Max-Age=${COOKIE_MAX_AGE}`
    ];
    if (isHttpsRequest(req)) {
        attrs.push('Secure', 'SameSite=None', 'Partitioned');
    } else {
        attrs.push('SameSite=Lax');
    }
    res.setHeader('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(req, res) {
    const attrs = [
        `${COOKIE_NAME}=`,
        'Path=/',
        'HttpOnly',
        'Max-Age=0'
    ];
    if (isHttpsRequest(req)) {
        attrs.push('Secure', 'SameSite=None', 'Partitioned');
    } else {
        attrs.push('SameSite=Lax');
    }
    res.setHeader('Set-Cookie', attrs.join('; '));
}

function checkSameOrigin(req, res, next) {
    const origin = req.get('origin');
    if (!origin) return next();
    const expectedHost = (req.get('x-forwarded-host') || req.get('host') || '').split(',')[0].trim();
    if (!expectedHost) return next();
    try {
        const originHost = new URL(origin).host;
        if (originHost === expectedHost) return next();
    } catch { /* fall through */ }
    return res.status(403).json({ success: false, code: 'CSRF_BLOCKED', error: 'Origin tidak diizinkan' });
}

module.exports = function mountAccountRoutes(app, { users, integration, sdk, sendError, requireString }) {
    const noStore = (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); };
    const authLimit = createLimiter({ windowMs: 15 * 60 * 1000, max: 20, keyFn: byIp('acct-auth') });

    app.use('/account', noStore);

    async function requireAccount(req, res, next) {
        try {
            const token = getSessionToken(req);
            const user = token ? await users.verifySession(token) : null;
            if (!user) {
                return res.status(401).json({ success: false, code: 'UNAUTHENTICATED', error: 'Silakan login ke akun GoMercha terlebih dahulu' });
            }
            req.account = user;
            req.accountToken = token;
            next();
        } catch (e) { sendError(res, e, 'account/auth'); }
    }

    app.post('/account/register', authLimit, checkSameOrigin, async (req, res) => {
        try {
            const { name, email, password } = req.body || {};
            const result = await users.register({ name, email, password });
            setSessionCookie(req, res, result.token);
            res.status(201).json({ success: true, user: result.user });
        } catch (e) { sendError(res, e, 'account/register'); }
    });

    app.post('/account/login', authLimit, checkSameOrigin, async (req, res) => {
        try {
            const { email, password } = req.body || {};
            const result = await users.login({ email, password });
            setSessionCookie(req, res, result.token);
            res.json({ success: true, user: result.user });
        } catch (e) { sendError(res, e, 'account/login'); }
    });

    app.post('/account/logout', checkSameOrigin, async (req, res) => {
        try {
            const token = getSessionToken(req);
            if (token) await users.logout(token);
            clearSessionCookie(req, res);
            res.json({ success: true });
        } catch (e) { sendError(res, e, 'account/logout'); }
    });

    app.get('/account/me', requireAccount, (req, res) => {
        res.json({ success: true, user: req.account });
    });

    app.post('/account/link-gobiz', checkSameOrigin, requireAccount, async (req, res) => {
        try {
            const gobizToken = requireString(req.body?.token, 'token');
            const me = await sdk.getMe(gobizToken);
            const mId = me?.user?.merchant_id;
            const mName = me?.user?.merchant_name || me?.user?.name || null;
            if (!mId) return res.status(400).json({ success: false, code: 'NO_MERCHANT', error: 'Akun GoBiz ini tidak memiliki merchant_id' });

            const user = await users.linkMerchant(req.account.id, mId, mName);
            if (integration) {
                const m = await integration.loadMerchant(mId, mName);
                m.owner_user_id = user.id;
                await integration.saveMerchant(mId);
            }
            res.json({ success: true, user });
        } catch (e) { sendError(res, e, 'account/link-gobiz'); }
    });

    app.get('/account/integration', requireAccount, async (req, res) => {
        try {
            const mId = req.account.merchant_id;
            if (!mId || !integration) {
                return res.json({ success: true, integration: null });
            }
            await integration.loadMerchant(mId, req.account.merchant_name);
            res.json({ success: true, integration: integration.summary(mId) });
        } catch (e) { sendError(res, e, 'account/integration'); }
    });
};
