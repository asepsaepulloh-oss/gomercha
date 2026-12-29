'use strict';

const { randomUUID, randomInt } = require('crypto');

// Tracking of generated QRIS and of journal entries already matched to a
// QRIS, so one payment can never mark two QRIS as PAID.
// Supports local disk Storage and optional Supabase HTTPS persistence.

const SESSION_TTL_MS = 24 * 60 * 60 * 1000;  // keep sessions 24 hours
const CLAIM_TTL_MS = 48 * 60 * 60 * 1000;    // remember claimed payments 48 hours
const MAX_SESSIONS = 5000;
const FILE = 'qris-sessions.json';

class QrisStore {
    constructor(storage = null, supabase = null) {
        this.storage = storage;
        this.supabase = supabase;
        this.sessions = new Map();
        this.claims = new Map(); // `${merchantId}:${ref}` -> { owner, at }
        this.saveTimer = null;
        if (storage) {
            const saved = storage.read(FILE, null);
            if (saved) {
                for (const s of saved.sessions || []) this.sessions.set(s.id, s);
                for (const [k, c] of saved.claims || []) this.claims.set(k, c);
                this.sweep();
            }
        }
    }

    persist() {
        if (!this.storage || this.saveTimer) return;
        this.saveTimer = setTimeout(() => {
            this.saveTimer = null;
            try {
                this.storage.write(FILE, { sessions: [...this.sessions.values()], claims: [...this.claims.entries()] });
            } catch (e) { console.error('[qrisStore] save failed:', e.message); }
        }, 200);
        this.saveTimer.unref?.();
    }

    async syncSessionRemote(session) {
        if (!this.supabase) return;
        try {
            await this.supabase.upsertSession(session);
        } catch (e) {
            console.error('[qrisStore] supabase save failed:', e.response?.data?.message || e.message);
        }
    }

    sweep(now = Date.now()) {
        for (const [id, s] of this.sessions) if (now - s.created_ms > SESSION_TTL_MS) this.sessions.delete(id);
        for (const [k, c] of this.claims) if (now - c.at > CLAIM_TTL_MS) this.claims.delete(k);
        while (this.sessions.size > MAX_SESSIONS) this.sessions.delete(this.sessions.keys().next().value);
    }

    pendingAmounts(qrKey) {
        const set = new Set();
        for (const s of this.sessions.values()) if (s.qr_key === qrKey && s.status === 'PENDING') set.add(s.amount);
        return set;
    }

    // Pick final amount. With uniqueCode, add 1..99 so concurrent QRIS for the
    // same base amount get different totals.
    chooseAmount(qrKey, baseAmount, uniqueCode) {
        this.sweep();
        const taken = this.pendingAmounts(qrKey);
        if (!uniqueCode) return { amount: baseAmount, collision: taken.has(baseAmount) };
        for (let i = 0; i < 50; i++) {
            const candidate = baseAmount + randomInt(1, 100);
            if (!taken.has(candidate)) return { amount: candidate, collision: false };
        }
        return { amount: baseAmount + randomInt(1, 100), collision: true };
    }

    create({ qrKey, amount, baseAmount, source = 'dashboard', referenceId = null, merchantId = null, expiresInMs = 30 * 60 * 1000 }) {
        const now = Date.now();
        const session = {
            id: randomUUID(),
            qr_key: qrKey,
            amount,
            base_amount: baseAmount,
            source,
            reference_id: referenceId,
            created_ms: now,
            created_at: new Date(now).toISOString(),
            expires_at: new Date(now + expiresInMs).toISOString(),
            status: 'PENDING',
            merchant_id: merchantId,
            payment: null,
            paid_at: null,
            webhook: null
        };
        this.sessions.set(session.id, session);
        this.persist();
        return session;
    }

    async createAsync(input) {
        const session = this.create(input);
        await this.syncSessionRemote(session);
        return session;
    }

    get(id) {
        this.sweep();
        return this.sessions.get(id) || null;
    }

    async getAsync(id) {
        if (this.supabase) {
            const remote = await this.supabase.getSession(id);
            if (remote) {
                this.sessions.set(remote.id, remote);
                return remote;
            }
        }
        return this.get(id);
    }

    async findByRefAsync(merchantId, referenceId) {
        if (this.supabase) {
            const remote = await this.supabase.findSessionByRef(merchantId, referenceId);
            if (remote) {
                this.sessions.set(remote.id, remote);
                return remote;
            }
        }
        return this.list((s) => s.source === 'api' && s.merchant_id === merchantId && s.reference_id === referenceId)[0] || null;
    }

    async listAsync({ merchantId = null, source = null, status = null, limit = 50 } = {}) {
        if (this.supabase) {
            const rows = await this.supabase.listSessions({ merchantId, source, status, limit });
            for (const r of rows) this.sessions.set(r.id, r);
            return rows;
        }
        return this.list((s) => {
            if (merchantId && s.merchant_id !== merchantId) return false;
            if (source && s.source !== source) return false;
            if (status && s.status !== status) return false;
            return true;
        }).sort((a, b) => b.created_ms - a.created_ms).slice(0, limit);
    }

    update(session, fields) {
        Object.assign(session, fields);
        this.persist();
        return session;
    }

    async updateAsync(session, fields) {
        this.update(session, fields);
        await this.syncSessionRemote(session);
        return session;
    }

    list(filter = () => true) {
        this.sweep();
        return [...this.sessions.values()].filter(filter);
    }

    claimOwner(merchantId, ref) {
        return this.claims.get(`${merchantId}:${ref}`)?.owner || null;
    }

    claim(merchantId, ref, owner) {
        const key = `${merchantId}:${ref}`;
        const existing = this.claims.get(key);
        if (existing && existing.owner !== owner) return false;
        this.claims.set(key, { owner, at: Date.now() });
        this.persist();
        return true;
    }

    async claimAsync(merchantId, ref, owner) {
        if (this.supabase) {
            const ok = await this.supabase.claim(merchantId, ref, owner);
            if (ok) this.claims.set(`${merchantId}:${ref}`, { owner, at: Date.now() });
            return ok;
        }
        return this.claim(merchantId, ref, owner);
    }
}

module.exports = { QrisStore, SESSION_TTL_MS };
