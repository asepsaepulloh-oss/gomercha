'use strict';

const crypto = require('crypto');
const axios = require('axios');
const { validateQris, qrisInfo } = require('./qris');
const { CLOCK_GRACE_MS, matchPayment, paymentSummary } = require('./payments');

const FILE = 'integration.json';
const CHECK_THROTTLE_MS = 5000;
const WORKER_INTERVAL_MS = 10000;
const WEBHOOK_MAX_ATTEMPTS = 6;

class IntegrationError extends Error {
    constructor(status, code, message) {
        super(message);
        this.httpStatus = status;
        this.code = code;
    }
}

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function tokenPair(payload) {
    const src = payload?.data?.access_token ? payload.data : (payload?.data?.data?.access_token ? payload.data.data : payload);
    return { accessToken: src?.access_token || null, refreshToken: src?.refresh_token || null };
}

function emptyMerchant(merchantId, merchantName = null) {
    return {
        merchant_id: merchantId,
        merchant_name: merchantName || null,
        master_qris: null,
        master_info: null,
        master_updated_at: null,
        gobiz: null,
        webhook: null,
        api_keys: []
    };
}

function isBlockedMetadataHost(hostname) {
    const h = String(hostname || '').toLowerCase();
    return h === '169.254.169.254' || h === 'metadata.google.internal' || h === 'metadata';
}

// Multi-merchant integration manager: holds each GoBiz merchant's master QRIS,
// encrypted GoBiz tokens, hashed API keys, and webhook config separately.
// Persists to Supabase PostgreSQL over HTTPS when configured, otherwise local Storage.
class Integration {
    constructor({ storage, sdk, store, supabase = null, logger = console }) {
        this.storage = storage;
        this.sdk = sdk;
        this.store = store;
        this.supabase = supabase;
        this.log = logger;

        this.merchants = {};
        const raw = storage ? (storage.read(FILE, {}) || {}) : {};
        if (raw.version === 2 && raw.merchants && typeof raw.merchants === 'object') {
            for (const [id, m] of Object.entries(raw.merchants)) {
                this.merchants[id] = { ...emptyMerchant(id), ...m, api_keys: Array.isArray(m.api_keys) ? m.api_keys : [] };
            }
        } else if (raw.merchant_id) {
            // Auto-migrate legacy single-merchant config
            this.merchants[raw.merchant_id] = {
                ...emptyMerchant(raw.merchant_id, raw.merchant_name),
                master_qris: raw.master_qris || null,
                master_info: raw.master_info || null,
                master_updated_at: raw.master_updated_at || null,
                gobiz: raw.gobiz || null,
                webhook: raw.webhook || null,
                api_keys: Array.isArray(raw.api_keys) ? raw.api_keys : []
            };
        }

        // Per-merchant runtime locks/throttles
        this.refreshingMap = new Map();
        this.lastCheckMap = new Map();
        this.checkingMap = new Map();
        this.timer = null;
    }

    saveLocal() {
        if (!this.storage) return;
        this.storage.write(FILE, { version: 2, merchants: this.merchants });
    }

    getMerchant(merchantId, { create = false, merchantName = null } = {}) {
        if (!merchantId) throw new IntegrationError(400, 'NO_MERCHANT', 'Akun ini tidak memiliki merchant_id');
        let m = this.merchants[merchantId];
        if (!m && create) {
            m = emptyMerchant(merchantId, merchantName);
            this.merchants[merchantId] = m;
        } else if (m && merchantName && !m.merchant_name) {
            m.merchant_name = merchantName;
        }
        return m || null;
    }

    async loadMerchant(merchantId, merchantName = null) {
        this.assertOwner(merchantId);
        if (this.supabase) {
            const [row, keys] = await Promise.all([
                this.supabase.getMerchant(merchantId),
                this.supabase.getApiKeys(merchantId)
            ]);
            const m = {
                ...emptyMerchant(merchantId, merchantName),
                ...(row || {}),
                merchant_id: merchantId,
                merchant_name: row?.merchant_name || merchantName || null,
                api_keys: Array.isArray(keys) ? keys : []
            };
            this.merchants[merchantId] = m;
            return m;
        }
        return this.getMerchant(merchantId, { create: true, merchantName });
    }

    async saveMerchant(merchantId) {
        const m = this.getMerchant(merchantId, { create: true });
        if (this.supabase) {
            await this.supabase.upsertMerchant(m);
        }
        this.saveLocal();
        return m;
    }

    // ---------- ownership (multi-merchant enabled) ----------
    assertOwner(merchantId) {
        if (!merchantId) throw new IntegrationError(400, 'NO_MERCHANT', 'Akun ini tidak memiliki merchant_id');
    }

    summary(merchantId) {
        const c = this.getMerchant(merchantId) || emptyMerchant(merchantId);
        return {
            merchant_id: c.merchant_id || null,
            merchant_name: c.merchant_name || null,
            master_qris: c.master_qris || null,
            master_info: c.master_info || null,
            gobiz_connected: Boolean(c.gobiz?.refresh_token),
            gobiz_connected_at: c.gobiz?.connected_at || null,
            gobiz_last_error: c.gobiz?.last_error || null,
            api_keys: (c.api_keys || []).map(({ id, label, prefix, created_at, last_used_at }) => ({ id, label, prefix, created_at, last_used_at })),
            webhook_url: c.webhook?.url || null,
            webhook_updated_at: c.webhook?.updated_at || null,
            storage_mode: this.supabase ? 'supabase' : 'local'
        };
    }

    // ---------- master QRIS ----------
    async setMasterQris(merchantId, merchantName, rawQr) {
        const m = await this.loadMerchant(merchantId, merchantName);
        const { qr } = validateQris(rawQr);
        const info = qrisInfo(qr);
        if (!info.is_static) {
            throw new IntegrationError(400, 'INVALID_INPUT', 'Yang di-upload adalah QRIS dinamis. Upload QRIS statis (master) dari stiker/aplikasi GoBiz.');
        }
        Object.assign(m, {
            merchant_id: merchantId,
            merchant_name: merchantName || m.merchant_name || null,
            master_qris: qr,
            master_info: info,
            master_updated_at: new Date().toISOString()
        });
        await this.saveMerchant(merchantId);
        return info;
    }

    requireMaster(merchantId) {
        const m = this.getMerchant(merchantId);
        if (!m?.master_qris) throw new IntegrationError(409, 'NO_MASTER_QRIS', 'QRIS master belum di-upload di dashboard');
        return m.master_qris;
    }

    // ---------- GoBiz tokens ----------
    async connect(merchantId, merchantName, accessToken, refreshToken) {
        const m = await this.loadMerchant(merchantId, merchantName);
        if (!refreshToken) throw new IntegrationError(400, 'INVALID_INPUT', 'refresh_token wajib untuk koneksi server');
        m.merchant_id = merchantId;
        if (merchantName) m.merchant_name = merchantName;
        m.gobiz = {
            access_token: this.storage.encrypt(accessToken),
            refresh_token: this.storage.encrypt(refreshToken),
            connected_at: new Date().toISOString(),
            last_error: null
        };
        await this.saveMerchant(merchantId);
    }

    async disconnect(merchantId) {
        const m = await this.loadMerchant(merchantId);
        m.gobiz = null;
        await this.saveMerchant(merchantId);
    }

    isConnected(merchantId) {
        return Boolean(this.getMerchant(merchantId)?.gobiz?.refresh_token);
    }

    // Dashboard refreshed a token pair through this server. If it matches any
    // connected merchant's stored refresh token, keep that copy in sync.
    async syncAfterRefresh(oldRefreshToken, payload) {
        if (this.supabase) {
            try {
                const rows = await this.supabase.listMerchants();
                for (const row of rows) {
                    if (row.merchant_id && !this.merchants[row.merchant_id]) {
                        this.merchants[row.merchant_id] = { ...emptyMerchant(row.merchant_id), ...row, api_keys: [] };
                    } else if (row.gobiz && this.merchants[row.merchant_id]) {
                        this.merchants[row.merchant_id].gobiz = row.gobiz;
                    }
                }
            } catch (e) {
                this.log.warn('[integration] syncAfterRefresh list failed:', e.message);
            }
        }
        const pair = tokenPair(payload);
        if (!pair.accessToken) return;
        for (const m of Object.values(this.merchants)) {
            if (!m.gobiz?.refresh_token) continue;
            let stored;
            try { stored = this.storage.decrypt(m.gobiz.refresh_token); } catch { continue; }
            if (stored !== oldRefreshToken) continue;
            m.gobiz.access_token = this.storage.encrypt(pair.accessToken);
            if (pair.refreshToken) m.gobiz.refresh_token = this.storage.encrypt(pair.refreshToken);
            m.gobiz.last_error = null;
            await this.saveMerchant(m.merchant_id);
        }
    }

    async refreshAccess(merchantId) {
        if (this.refreshingMap.has(merchantId)) return this.refreshingMap.get(merchantId);
        const promise = (async () => {
            const m = this.getMerchant(merchantId);
            const refresh = m?.gobiz?.refresh_token ? this.storage.decrypt(m.gobiz.refresh_token) : null;
            if (!refresh) throw new IntegrationError(503, 'GOBIZ_NOT_CONNECTED', 'Server belum terhubung ke akun GoBiz');
            try {
                const pair = tokenPair(await this.sdk.refreshToken(refresh));
                if (!pair.accessToken) throw new Error('refresh response tanpa access_token');
                m.gobiz.access_token = this.storage.encrypt(pair.accessToken);
                if (pair.refreshToken) m.gobiz.refresh_token = this.storage.encrypt(pair.refreshToken);
                m.gobiz.last_error = null;
                await this.saveMerchant(merchantId);
                return pair.accessToken;
            } catch (e) {
                const status = e.response?.status;
                m.gobiz.last_error = `${new Date().toISOString()} refresh gagal${status ? ' (HTTP ' + status + ')' : ''}`;
                await this.saveMerchant(merchantId);
                throw new IntegrationError(503, 'GOBIZ_TOKEN_EXPIRED', 'Token GoBiz di server kedaluwarsa. Login ulang di dashboard lalu klik "Hubungkan server".');
            } finally {
                this.refreshingMap.delete(merchantId);
            }
        })();
        this.refreshingMap.set(merchantId, promise);
        return promise;
    }

    // Run fn(accessToken); on 401 refresh once and retry.
    async withGobiz(merchantId, fn) {
        const m = this.getMerchant(merchantId);
        if (!m?.gobiz?.refresh_token) {
            throw new IntegrationError(503, 'GOBIZ_NOT_CONNECTED', 'Server belum terhubung ke akun GoBiz. Klik "Hubungkan server" di dashboard.');
        }
        let token = this.storage.decrypt(m.gobiz.access_token) || await this.refreshAccess(merchantId);
        try {
            return await fn(token);
        } catch (e) {
            const s = e.response?.status;
            if (s !== 401 && s !== 403) throw e;
            token = await this.refreshAccess(merchantId);
            return fn(token);
        }
    }

    // ---------- API keys ----------
    async createApiKey(merchantId, label) {
        const m = await this.loadMerchant(merchantId);
        const secret = crypto.randomBytes(24).toString('base64url');
        const key = `gm_live_${secret}`;
        const record = {
            id: crypto.randomUUID(),
            merchant_id: merchantId,
            label: String(label || 'API key').slice(0, 60),
            prefix: key.slice(0, 12) + '…' + key.slice(-4),
            hash: sha256(key),
            created_at: new Date().toISOString(),
            last_used_at: null
        };
        if (this.supabase) {
            await this.saveMerchant(merchantId); // ensure parent row exists for FK
            await this.supabase.insertApiKey(record);
        }
        m.api_keys.push(record);
        this.saveLocal();
        return { id: record.id, key, prefix: record.prefix };
    }

    async revokeApiKey(merchantId, id) {
        const m = await this.loadMerchant(merchantId);
        if (this.supabase) {
            const deleted = await this.supabase.deleteApiKey(merchantId, id);
            if (!deleted) throw new IntegrationError(404, 'NOT_FOUND', 'API key tidak ditemukan');
        }
        const before = m.api_keys.length;
        m.api_keys = m.api_keys.filter((k) => k.id !== id);
        if (!this.supabase && m.api_keys.length === before) throw new IntegrationError(404, 'NOT_FOUND', 'API key tidak ditemukan');
        this.saveLocal();
    }

    async verifyApiKey(key) {
        if (typeof key !== 'string' || !key.startsWith('gm_live_') || key.length > 200) return null;
        const hashHex = sha256(key);
        const h = Buffer.from(hashHex, 'hex');

        if (this.supabase) {
            const rec = await this.supabase.findApiKeyByHash(hashHex);
            if (!rec) return null;
            if (!crypto.timingSafeEqual(Buffer.from(rec.hash, 'hex'), h)) return null;
            const now = Date.now();
            if (!rec.last_used_at || now - new Date(rec.last_used_at).getTime() > 60000) {
                rec.last_used_at = new Date(now).toISOString();
                this.supabase.touchApiKey(rec.id, rec.last_used_at).catch(() => {});
            }
            await this.loadMerchant(rec.merchant_id);
            return rec;
        }

        for (const m of Object.values(this.merchants)) {
            const rec = (m.api_keys || []).find((k) => {
                try { return crypto.timingSafeEqual(Buffer.from(k.hash, 'hex'), h); } catch { return false; }
            });
            if (!rec) continue;
            const now = Date.now();
            if (!rec.last_used_at || now - new Date(rec.last_used_at).getTime() > 60000) {
                rec.last_used_at = new Date(now).toISOString();
                this.saveLocal();
            }
            return { ...rec, merchant_id: m.merchant_id };
        }
        return null;
    }

    // ---------- webhook ----------
    async setWebhook(merchantId, url) {
        const m = await this.loadMerchant(merchantId);
        if (!url) {
            m.webhook = null;
            await this.saveMerchant(merchantId);
            return null;
        }
        let parsed;
        try { parsed = new URL(url); } catch { throw new IntegrationError(400, 'INVALID_INPUT', 'URL webhook tidak valid'); }
        if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || url.length > 500) {
            throw new IntegrationError(400, 'INVALID_INPUT', 'URL webhook harus http(s) tanpa username/password');
        }
        if (isBlockedMetadataHost(parsed.hostname)) {
            throw new IntegrationError(400, 'INVALID_INPUT', 'Host webhook tidak diizinkan');
        }
        const secret = 'whsec_' + crypto.randomBytes(24).toString('base64url');
        m.webhook = { url: parsed.toString(), secret: this.storage.encrypt(secret), updated_at: new Date().toISOString() };
        await this.saveMerchant(merchantId);
        return secret;
    }

    async sendWebhook(merchantId, event, data) {
        const wh = this.getMerchant(merchantId)?.webhook;
        if (!wh?.url) return { delivered: false, error: 'webhook belum diatur' };
        const body = JSON.stringify({ event, created_at: new Date().toISOString(), data });
        const ts = Math.floor(Date.now() / 1000).toString();
        const sig = crypto.createHmac('sha256', this.storage.decrypt(wh.secret)).update(`${ts}.${body}`).digest('hex');
        try {
            const r = await axios.post(wh.url, body, {
                timeout: 10000,
                maxRedirects: 0,
                validateStatus: () => true,
                headers: {
                    'Content-Type': 'application/json',
                    'User-Agent': 'GoMerch-Webhook/1.0',
                    'X-GoMerch-Event': event,
                    'X-GoMerch-Timestamp': ts,
                    'X-GoMerch-Signature': `sha256=${sig}`
                }
            });
            const ok = r.status >= 200 && r.status < 300;
            return { delivered: ok, status: r.status, error: ok ? null : `HTTP ${r.status}` };
        } catch (e) {
            return { delivered: false, error: e.code || e.message };
        }
    }

    async deliverPaid(session) {
        const wh = session.webhook || { attempts: 0 };
        if (session.merchant_id && !this.getMerchant(session.merchant_id)) {
            await this.loadMerchant(session.merchant_id);
        }
        const result = await this.sendWebhook(session.merchant_id, 'qris.paid', this.publicSession(session));
        wh.attempts += 1;
        wh.last_attempt_at = new Date().toISOString();
        wh.last_status = result.status || null;
        wh.last_error = result.error;
        wh.delivered = result.delivered;
        wh.next_attempt_ms = result.delivered || wh.attempts >= WEBHOOK_MAX_ATTEMPTS ? null : Date.now() + 30000 * 2 ** (wh.attempts - 1);
        await this.store.updateAsync(session, { webhook: wh });
    }

    // ---------- payment checks ----------
    publicSession(s, { includeImage = false, image = null } = {}) {
        const expired = s.status === 'PENDING' && Date.now() > new Date(s.expires_at).getTime();
        const out = {
            qris_id: s.id,
            reference_id: s.reference_id,
            status: expired ? 'EXPIRED' : s.status,
            amount: s.amount,
            base_amount: s.base_amount,
            unique_code: s.amount - s.base_amount,
            qr_string: s.qr_string || null,
            created_at: s.created_at,
            expires_at: s.expires_at,
            paid_at: s.paid_at,
            payment: s.payment
        };
        if (includeImage && image) out.qr_image = image;
        return out;
    }

    // Check all pending sessions of a merchant with one journal query.
    // Throttled per merchant so many status polls cost at most one GoBiz call per 5 s.
    async checkPending(merchantId, { force = false } = {}) {
        if (!merchantId) return;
        if (this.checkingMap.has(merchantId)) return this.checkingMap.get(merchantId);
        const lastCheck = this.lastCheckMap.get(merchantId) || 0;
        if (!force && Date.now() - lastCheck < CHECK_THROTTLE_MS) return;

        if (!this.getMerchant(merchantId) && this.supabase) {
            await this.loadMerchant(merchantId);
        }
        if (!this.isConnected(merchantId)) return;

        const pending = (await this.store.listAsync({ merchantId, status: 'PENDING', limit: 100 }))
            .sort((a, b) => a.created_ms - b.created_ms);
        if (!pending.length) return;

        const promise = (async () => {
            try {
                const since = new Date(pending[0].created_ms - CLOCK_GRACE_MS).toISOString();
                const logs = await this.withGobiz(merchantId, (t) => this.sdk.getJournals(t, merchantId, since, { maxPages: 4 }));
                for (const s of pending) {
                    const found = matchPayment(this.store, merchantId, logs.hits || [], s.amount, s.created_ms, s.id);
                    if (!found) continue;
                    const ref = found.reference_id || found.id || `${found.time}:${found.amount}`;
                    if (this.supabase) {
                        const ok = await this.store.claimAsync(merchantId, ref, s.id);
                        if (!ok) continue;
                    }
                    const fields = { status: 'PAID', paid_at: new Date().toISOString(), payment: paymentSummary(found) };
                    const m = this.getMerchant(merchantId);
                    if (s.source === 'api' && m?.webhook?.url) fields.webhook = { attempts: 0, next_attempt_ms: Date.now() };
                    await this.store.updateAsync(s, fields);
                    this.log.log(`[integration] ${merchantId} QRIS ${s.id} PAID (${s.amount})`);
                }
            } finally {
                this.lastCheckMap.set(merchantId, Date.now());
                this.checkingMap.delete(merchantId);
            }
        })();
        this.checkingMap.set(merchantId, promise);
        return promise;
    }

    async tick() {
        const now = Date.now();
        if (this.supabase) {
            const rows = await this.supabase.listMerchants();
            for (const row of rows) {
                if (row.merchant_id) {
                    this.merchants[row.merchant_id] = {
                        ...emptyMerchant(row.merchant_id),
                        ...row,
                        api_keys: this.merchants[row.merchant_id]?.api_keys || []
                    };
                }
            }
        }
        for (const merchantId of Object.keys(this.merchants)) {
            if (!this.isConnected(merchantId)) continue;
            const active = (await this.store.listAsync({ merchantId, source: 'api', status: 'PENDING', limit: 50 }))
                .filter((s) => now < new Date(s.expires_at).getTime() + 5 * 60 * 1000);
            if (active.length) {
                try { await this.checkPending(merchantId); } catch (e) { this.log.warn(`[integration] check failed (${merchantId}):`, e.code || e.message); }
            }
        }
        const paidList = await this.store.listAsync({ status: 'PAID', limit: 100 });
        const due = paidList.filter((s) => s.webhook && !s.webhook.delivered && s.webhook.next_attempt_ms && s.webhook.next_attempt_ms <= now);
        for (const s of due) await this.deliverPaid(s);
    }

    start() {
        if (this.timer) return;
        this.timer = setInterval(() => { this.tick().catch((e) => this.log.error('[integration] tick', e.message)); }, WORKER_INTERVAL_MS);
        this.timer.unref?.();
    }

    stop() { clearInterval(this.timer); this.timer = null; }
}

module.exports = { Integration, IntegrationError, tokenPair };
