'use strict';

const crypto = require('crypto');
const { promisify } = require('util');

const scrypt = promisify(crypto.scrypt);
const FILE = 'users.json';
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

class AuthError extends Error {
    constructor(status, code, message) {
        super(message);
        this.httpStatus = status;
        this.code = code;
    }
}

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

async function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = await scrypt(password, salt, 64);
    return `scrypt:${salt}:${derived.toString('hex')}`;
}

async function verifyPassword(password, stored) {
    const parts = String(stored || '').split(':');
    if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
    const [, salt, hex] = parts;
    const expected = Buffer.from(hex, 'hex');
    const derived = await scrypt(password, salt, expected.length);
    return expected.length === derived.length && crypto.timingSafeEqual(expected, derived);
}

function publicUser(u) {
    if (!u) return null;
    return {
        id: u.id,
        email: u.email,
        name: u.name,
        merchant_id: u.merchant_id || null,
        merchant_name: u.merchant_name || null,
        created_at: u.created_at
    };
}

function normalizeEmail(raw) {
    const email = String(raw || '').trim().toLowerCase();
    if (!email || email.length > 254 || !EMAIL_RE.test(email)) {
        throw new AuthError(400, 'INVALID_INPUT', 'Email tidak valid');
    }
    return email;
}

function normalizeName(raw) {
    const name = String(raw || '').trim();
    if (!name || name.length > 80) {
        throw new AuthError(400, 'INVALID_INPUT', 'Nama wajib diisi (maks 80 karakter)');
    }
    return name;
}

function normalizePassword(raw, { isRegister = false } = {}) {
    if (typeof raw !== 'string' || !raw) {
        throw new AuthError(400, 'INVALID_INPUT', 'Password wajib diisi');
    }
    if (isRegister && raw.length < 8) {
        throw new AuthError(400, 'INVALID_INPUT', 'Password minimal 8 karakter');
    }
    if (raw.length > 128) {
        throw new AuthError(400, 'INVALID_INPUT', 'Password terlalu panjang');
    }
    return raw;
}

// GoMercha user accounts & sessions.
// Persists to Supabase PostgreSQL when configured, otherwise local Storage.
class UserStore {
    constructor({ storage = null, supabase = null } = {}) {
        this.storage = storage;
        this.supabase = supabase;
        const raw = storage ? (storage.read(FILE, {}) || {}) : {};
        this.users = new Map(Object.entries(raw.users || {}));
        this.sessions = new Map(Object.entries(raw.sessions || {}));
    }

    saveLocal() {
        if (!this.storage) return;
        const users = Object.fromEntries(this.users.entries());
        const sessions = Object.fromEntries(this.sessions.entries());
        this.storage.write(FILE, { users, sessions });
    }

    async findByEmail(email) {
        if (this.supabase) return this.supabase.getUserByEmail(email);
        for (const u of this.users.values()) if (u.email === email) return u;
        return null;
    }

    async findById(id) {
        if (this.supabase) return this.supabase.getUserById(id);
        return this.users.get(id) || null;
    }

    async register({ email, password, name }) {
        const cleanEmail = normalizeEmail(email);
        const cleanName = normalizeName(name);
        const cleanPass = normalizePassword(password, { isRegister: true });

        const existing = await this.findByEmail(cleanEmail);
        if (existing) {
            throw new AuthError(409, 'EMAIL_TAKEN', 'Email sudah terdaftar. Silakan masuk.');
        }

        const user = {
            id: crypto.randomUUID(),
            email: cleanEmail,
            name: cleanName,
            password_hash: await hashPassword(cleanPass),
            merchant_id: null,
            merchant_name: null,
            created_at: new Date().toISOString()
        };

        if (this.supabase) {
            await this.supabase.insertUser(user);
        }
        this.users.set(user.id, user);
        this.saveLocal();

        const session = await this.createSession(user.id);
        return { user: publicUser(user), token: session.token, expires_at: session.expires_at };
    }

    async login({ email, password }) {
        const cleanEmail = normalizeEmail(email);
        const cleanPass = normalizePassword(password);

        const user = await this.findByEmail(cleanEmail);
        if (!user || !(await verifyPassword(cleanPass, user.password_hash))) {
            throw new AuthError(401, 'INVALID_CREDENTIALS', 'Email atau password salah');
        }

        const session = await this.createSession(user.id);
        return { user: publicUser(user), token: session.token, expires_at: session.expires_at };
    }

    async createSession(userId) {
        const token = 'gms_' + crypto.randomBytes(32).toString('base64url');
        const token_hash = sha256(token);
        const expires_at = Date.now() + SESSION_TTL_MS;
        const row = { token_hash, user_id: userId, expires_at };

        if (this.supabase) {
            await this.supabase.insertAppSession(row);
        }
        this.sessions.set(token_hash, row);
        this.saveLocal();
        return { token, expires_at };
    }

    async verifySession(token) {
        if (typeof token !== 'string' || !token.startsWith('gms_') || token.length > 200) return null;
        const tokenHash = sha256(token);
        const sess = this.supabase
            ? await this.supabase.getAppSessionByHash(tokenHash)
            : (this.sessions.get(tokenHash) || null);

        if (!sess || sess.expires_at < Date.now()) {
            if (sess) await this.logout(token);
            return null;
        }
        const user = await this.findById(sess.user_id);
        return user ? publicUser(user) : null;
    }

    async logout(token) {
        if (typeof token !== 'string' || !token) return;
        const tokenHash = sha256(token);
        if (this.supabase) {
            await this.supabase.deleteAppSessionByHash(tokenHash).catch(() => {});
        }
        this.sessions.delete(tokenHash);
        this.saveLocal();
    }

    async linkMerchant(userId, merchantId, merchantName = null) {
        const user = await this.findById(userId);
        if (!user) throw new AuthError(404, 'USER_NOT_FOUND', 'Akun GoMercha tidak ditemukan');
        const patch = { merchant_id: merchantId, merchant_name: merchantName || user.merchant_name || null };
        if (this.supabase) {
            await this.supabase.updateUser(userId, patch);
        }
        Object.assign(user, patch);
        this.users.set(user.id, user);
        this.saveLocal();
        return publicUser(user);
    }
}

module.exports = { UserStore, AuthError, publicUser };
