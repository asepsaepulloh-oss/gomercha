'use strict';

const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Small JSON file storage with AES-256-GCM encryption for secret values.
// Key comes from APP_SECRET env, or a random key saved in <dataDir>/.secret (mode 0600).
// On serverless platforms (Vercel/Lambda), the project directory is read-only,
// so default to the OS temp directory (and fall back to memory if unavailable).

const isServerless = Boolean(
    process.env.VERCEL ||
    process.env.AWS_LAMBDA_FUNCTION_NAME ||
    process.env.NOW_REGION
);

function defaultDataDir() {
    return isServerless
        ? path.join(os.tmpdir(), 'gomerch-data')
        : path.join(__dirname, '..', 'data');
}

class Storage {
    constructor(dataDir = process.env.DATA_DIR || defaultDataDir()) {
        this.dir = dataDir;
        this.memoryOnly = false;
        this.memory = new Map();
        try {
            fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
            this.key = this.loadKey();
        } catch (e) {
            if (e.code === 'EROFS' || e.code === 'EACCES' || e.code === 'EPERM') {
                const fallbackDir = path.join(os.tmpdir(), 'gomerch-data');
                try {
                    if (this.dir !== fallbackDir) {
                        this.dir = fallbackDir;
                        fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
                        this.key = this.loadKey();
                        console.warn(`[storage] filesystem not writable, using ${this.dir}`);
                        return;
                    }
                } catch (fallbackErr) {
                    console.warn('[storage] temp dir unavailable, using in-memory storage:', fallbackErr.message);
                }
                this.memoryOnly = true;
                this.key = process.env.APP_SECRET
                    ? crypto.createHash('sha256').update(process.env.APP_SECRET).digest()
                    : crypto.randomBytes(32);
                console.warn('[storage] using in-memory storage (data will not persist across restarts)');
                return;
            }
            throw e;
        }
    }

    loadKey() {
        if (process.env.APP_SECRET) return crypto.createHash('sha256').update(process.env.APP_SECRET).digest();
        const file = path.join(this.dir, '.secret');
        if (!fs.existsSync(file)) fs.writeFileSync(file, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
        return Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
    }

    encrypt(plain) {
        if (plain == null) return null;
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', this.key, iv);
        const enc = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
        return ['v1', iv.toString('base64'), cipher.getAuthTag().toString('base64'), enc.toString('base64')].join(':');
    }

    decrypt(blob) {
        if (!blob) return null;
        const [v, iv, tag, data] = String(blob).split(':');
        if (v !== 'v1') throw new Error('Unknown secret format');
        const decipher = crypto.createDecipheriv('aes-256-gcm', this.key, Buffer.from(iv, 'base64'));
        decipher.setAuthTag(Buffer.from(tag, 'base64'));
        return Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]).toString('utf8');
    }

    read(name, fallback) {
        if (this.memoryOnly) {
            return this.memory.has(name) ? JSON.parse(JSON.stringify(this.memory.get(name))) : fallback;
        }
        try {
            return JSON.parse(fs.readFileSync(path.join(this.dir, name), 'utf8'));
        } catch (e) {
            if (e.code !== 'ENOENT') console.error(`[storage] cannot read ${name}:`, e.message);
            return fallback;
        }
    }

    // Atomic write: temp file + rename, so a crash never leaves half a file.
    write(name, value) {
        if (this.memoryOnly) {
            this.memory.set(name, JSON.parse(JSON.stringify(value)));
            return;
        }
        const file = path.join(this.dir, name);
        const tmp = `${file}.${process.pid}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 });
        fs.renameSync(tmp, file);
    }
}

module.exports = { Storage };
