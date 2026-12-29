'use strict';

const axios = require('axios');

// Minimal HTTPS PostgREST client for Supabase (no extra SDK dependency).
// Activated only when SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set on the server.
class SupabaseClient {
    constructor({ url, serviceRoleKey }) {
        const cleanUrl = String(url || '').trim().replace(/\/+$/, '');
        let parsed;
        try {
            parsed = new URL(cleanUrl);
        } catch {
            throw new Error('SUPABASE_URL tidak valid');
        }
        const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
        if (parsed.protocol !== 'https:' && !(isLocal && parsed.protocol === 'http:')) {
            throw new Error('SUPABASE_URL harus menggunakan https://');
        }
        if (!serviceRoleKey || typeof serviceRoleKey !== 'string') {
            throw new Error('SUPABASE_SERVICE_ROLE_KEY wajib diisi');
        }

        this.url = cleanUrl;
        const headers = {
            apikey: serviceRoleKey,
            'Content-Type': 'application/json'
        };
        // Modern sb_secret_ keys are opaque (not JWTs) and fail with 401 if sent in Authorization: Bearer.
        if (!serviceRoleKey.startsWith('sb_secret_')) {
            headers.Authorization = `Bearer ${serviceRoleKey}`;
        }
        this.http = axios.create({
            baseURL: `${cleanUrl}/rest/v1`,
            timeout: 12000,
            headers
        });
    }

    // ---------- app_users & app_sessions ----------
    async getUserByEmail(email) {
        const { data } = await this.http.get('/app_users', {
            params: { email: `eq.${email}`, select: '*', limit: 1 }
        });
        return Array.isArray(data) && data[0] ? data[0] : null;
    }

    async getUserById(id) {
        const { data } = await this.http.get('/app_users', {
            params: { id: `eq.${id}`, select: '*', limit: 1 }
        });
        return Array.isArray(data) && data[0] ? data[0] : null;
    }

    async insertUser(row) {
        await this.http.post('/app_users', row, {
            headers: { Prefer: 'return=minimal' }
        });
    }

    async updateUser(id, patch) {
        await this.http.patch('/app_users', { ...patch, updated_at: new Date().toISOString() }, {
            params: { id: `eq.${id}` },
            headers: { Prefer: 'return=minimal' }
        });
    }

    async insertAppSession(row) {
        await this.http.post('/app_sessions', row, {
            headers: { Prefer: 'return=minimal' }
        });
    }

    async getAppSessionByHash(tokenHash) {
        const { data } = await this.http.get('/app_sessions', {
            params: { token_hash: `eq.${tokenHash}`, select: 'token_hash,user_id,expires_at', limit: 1 }
        });
        return Array.isArray(data) && data[0] ? { ...data[0], expires_at: Number(data[0].expires_at) } : null;
    }

    async deleteAppSessionByHash(tokenHash) {
        await this.http.delete('/app_sessions', {
            params: { token_hash: `eq.${tokenHash}` },
            headers: { Prefer: 'return=minimal' }
        });
    }

    // ---------- merchants ----------
    async getMerchant(merchantId) {
        const { data } = await this.http.get('/merchants', {
            params: { merchant_id: `eq.${merchantId}`, select: '*', limit: 1 }
        });
        return Array.isArray(data) && data[0] ? data[0] : null;
    }

    async listMerchants() {
        const { data } = await this.http.get('/merchants', {
            params: { select: '*', limit: 200 }
        });
        return Array.isArray(data) ? data : [];
    }

    async upsertMerchant(row) {
        const payload = {
            merchant_id: row.merchant_id,
            merchant_name: row.merchant_name || null,
            master_qris: row.master_qris || null,
            master_info: row.master_info || null,
            master_updated_at: row.master_updated_at || null,
            gobiz: row.gobiz || null,
            webhook: row.webhook || null,
            updated_at: new Date().toISOString()
        };
        if (row.owner_user_id !== undefined) payload.owner_user_id = row.owner_user_id || null;
        await this.http.post('/merchants', payload, {
            params: { on_conflict: 'merchant_id' },
            headers: { Prefer: 'resolution=merge-duplicates,return=minimal' }
        });
    }

    // ---------- api_keys ----------
    async getApiKeys(merchantId) {
        const { data } = await this.http.get('/api_keys', {
            params: {
                merchant_id: `eq.${merchantId}`,
                select: 'id,merchant_id,label,prefix,hash,created_at,last_used_at',
                order: 'created_at.asc',
                limit: 100
            }
        });
        return Array.isArray(data) ? data : [];
    }

    async insertApiKey(row) {
        await this.http.post('/api_keys', row, {
            headers: { Prefer: 'return=minimal' }
        });
    }

    async deleteApiKey(merchantId, id) {
        const { data } = await this.http.delete('/api_keys', {
            params: { id: `eq.${id}`, merchant_id: `eq.${merchantId}` },
            headers: { Prefer: 'return=representation' }
        });
        return Array.isArray(data) ? data.length : 0;
    }

    async findApiKeyByHash(hash) {
        const { data } = await this.http.get('/api_keys', {
            params: {
                hash: `eq.${hash}`,
                select: 'id,merchant_id,label,prefix,hash,created_at,last_used_at',
                limit: 1
            }
        });
        return Array.isArray(data) && data[0] ? data[0] : null;
    }

    async touchApiKey(id, iso) {
        await this.http.patch('/api_keys', { last_used_at: iso }, {
            params: { id: `eq.${id}` },
            headers: { Prefer: 'return=minimal' }
        });
    }

    // ---------- qris_sessions ----------
    async getSession(id) {
        const { data } = await this.http.get('/qris_sessions', {
            params: { id: `eq.${id}`, select: '*', limit: 1 }
        });
        return Array.isArray(data) && data[0] ? this.normalizeSession(data[0]) : null;
    }

    async findSessionByRef(merchantId, referenceId) {
        const { data } = await this.http.get('/qris_sessions', {
            params: {
                merchant_id: `eq.${merchantId}`,
                source: 'eq.api',
                reference_id: `eq.${referenceId}`,
                select: '*',
                order: 'created_ms.desc',
                limit: 1
            }
        });
        return Array.isArray(data) && data[0] ? this.normalizeSession(data[0]) : null;
    }

    async listSessions({ merchantId = null, source = null, status = null, limit = 50 } = {}) {
        const params = { select: '*', order: 'created_ms.desc', limit };
        if (merchantId) params.merchant_id = `eq.${merchantId}`;
        if (source) params.source = `eq.${source}`;
        if (status) params.status = `eq.${status}`;
        const { data } = await this.http.get('/qris_sessions', { params });
        return Array.isArray(data) ? data.map((s) => this.normalizeSession(s)) : [];
    }

    async upsertSession(s) {
        const payload = {
            id: s.id,
            merchant_id: s.merchant_id || null,
            qr_key: s.qr_key,
            amount: Number(s.amount),
            base_amount: Number(s.base_amount),
            source: s.source || 'dashboard',
            reference_id: s.reference_id || null,
            qr_string: s.qr_string || null,
            status: s.status || 'PENDING',
            created_ms: Number(s.created_ms),
            created_at: s.created_at,
            expires_at: s.expires_at,
            paid_at: s.paid_at || null,
            payment: s.payment || null,
            webhook: s.webhook || null
        };
        await this.http.post('/qris_sessions', payload, {
            params: { on_conflict: 'id' },
            headers: { Prefer: 'resolution=merge-duplicates,return=minimal' }
        });
    }

    normalizeSession(row) {
        return {
            ...row,
            amount: Number(row.amount),
            base_amount: Number(row.base_amount),
            created_ms: Number(row.created_ms)
        };
    }

    // ---------- payment_claims ----------
    async getClaim(merchantId, ref) {
        const claimKey = `${merchantId}:${ref}`;
        const { data } = await this.http.get('/payment_claims', {
            params: { claim_key: `eq.${claimKey}`, select: 'owner,claimed_at', limit: 1 }
        });
        return Array.isArray(data) && data[0] ? data[0] : null;
    }

    async claim(merchantId, ref, owner) {
        const claimKey = `${merchantId}:${ref}`;
        const { data } = await this.http.post('/payment_claims', {
            claim_key: claimKey,
            merchant_id: merchantId,
            owner,
            claimed_at: Date.now()
        }, {
            params: { on_conflict: 'claim_key' },
            headers: { Prefer: 'resolution=ignore-duplicates,return=representation' }
        });
        if (Array.isArray(data) && data.length > 0) return true;
        const existing = await this.getClaim(merchantId, ref);
        return Boolean(existing && existing.owner === owner);
    }
}

function createSupabaseFromEnv() {
    const url = process.env.SUPABASE_URL;
    const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
    if (!url || !serviceRoleKey) return null;
    return new SupabaseClient({ url, serviceRoleKey });
}

module.exports = { SupabaseClient, createSupabaseFromEnv };
