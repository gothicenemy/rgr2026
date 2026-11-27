/**
 * 7-Step TLS/SSL Handshake & Symmetric Encrypted Channel Implementation (Node.js crypto).
 *
 * Implements all 7 steps required by the RGR specification:
 *   1. ClientHello ("привіт" + 32-byte client_random)
 *   2. ServerHello ("привіт сервера" + 32-byte server_random + X.509 SSL certificate)
 *   3. Authentication: Client verifies server's X.509 certificate via Root CA Server (/ca/verify)
 *      and locally validates the X.509 signature against Root CA public key
 *   4. Premaster Secret exchange: Client encrypts 48-byte premaster_secret with server's X.509
 *      RSA public key (RSA-OAEP-SHA256); Server decrypts with its RSA private key
 *   5. Session Key generation: Both sides derive identical AES-256-GCM session keys from
 *      (client_random, server_random, premaster_secret) via HKDF-SHA256
 *   6. Readiness ("готовий"): Client & Server exchange AES-256-GCM encrypted "готовий" messages
 *      bound to the SHA-256 handshake transcript digest
 *   7. Handshake completion & secure symmetric channel (chat & file transfer with SHA-256)
 */

const crypto = require('crypto');

class NodeCryptoIdentity {
    constructor(nodeId, caBaseUrl) {
        this.nodeId = nodeId;
        this.caBaseUrl = caBaseUrl;

        const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });
        this.publicKeyPem = publicKey;
        this.privateKeyPem = privateKey;

        this.rootCertPem = null;
        this.rootX509 = null;
        this.certPem = null;
        this.serialHex = null;
    }

    async enroll() {
        const rootRes = await fetch(`${this.caBaseUrl}/ca/root`);
        const rootData = await rootRes.json();
        this.rootCertPem = rootData.rootCertPem;
        this.rootX509 = new crypto.X509Certificate(this.rootCertPem);

        const issueRes = await fetch(`${this.caBaseUrl}/ca/issue`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
                nodeId: this.nodeId,
                publicKeyPem: this.publicKeyPem
            })
        });
        const issued = await issueRes.json();
        this.certPem = issued.certPem;
        this.serialHex = issued.serialHex;
    }

    async verifyPeerCertificate(peerCertPem, expectedPeerId) {
        // Step 3a: Online verification against deployed Root CA Server (checks signature, dates & CRL)
        const res = await fetch(`${this.caBaseUrl}/ca/verify`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
                certPem: peerCertPem,
                expectedNodeId: expectedPeerId
            })
        });
        const caResult = await res.json();
        if (!res.ok || !caResult.valid) {
            throw new Error(`CA verification rejected ${expectedPeerId}: ${caResult.reason}`);
        }

        // Step 3b: Local cryptographic signature verification against pinned Root CA certificate
        const peerX509 = new crypto.X509Certificate(peerCertPem);
        if (!peerX509.verify(this.rootX509.publicKey)) {
            throw new Error('Local X.509 signature verification against Root CA failed');
        }
        return caResult;
    }
}

function deriveSessionKeys(premasterBuf, clientRandomBuf, serverRandomBuf) {
    // Step 5: Derive AES-256-GCM session keys via HKDF-SHA256
    const salt = Buffer.concat([clientRandomBuf, serverRandomBuf]);
    const keyMaterial = Buffer.from(
        crypto.hkdfSync('sha256', premasterBuf, salt, Buffer.from('KPI-TLS-1.2-SESSION-KEYS'), 64)
    );
    const clientWriteKey = keyMaterial.subarray(0, 32);
    const serverWriteKey = keyMaterial.subarray(32, 64);
    const keyFingerprint = crypto.createHash('sha256').update(keyMaterial).digest('hex').slice(0, 16);
    return { clientWriteKey, serverWriteKey, keyFingerprint };
}

class TLSSession {
    constructor(localNode, peerNode, isInitiator, keys) {
        this.localNode = localNode;
        this.peerNode = peerNode;
        this.isInitiator = isInitiator;
        this.keys = keys;
        this.txSeq = 0;
        this.rxSeq = 0;
        this.handshakeLog = [];
    }

    get sendKey() {
        return this.isInitiator ? this.keys.clientWriteKey : this.keys.serverWriteKey;
    }

    get recvKey() {
        return this.isInitiator ? this.keys.serverWriteKey : this.keys.clientWriteKey;
    }

    encryptRecord(recordType, payloadObj) {
        const nonce = crypto.randomBytes(12);
        const seq = this.txSeq++;
        const aad = Buffer.from(`${this.localNode}->${this.peerNode}:${recordType}:${seq}`, 'utf8');
        const cipher = crypto.createCipheriv('aes-256-gcm', this.sendKey, nonce);
        cipher.setAAD(aad);
        const plaintext = Buffer.from(JSON.stringify(payloadObj), 'utf8');
        const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
        const tag = cipher.getAuthTag();
        return {
            recordType,
            seq,
            nonce: nonce.toString('base64'),
            tag: tag.toString('base64'),
            ciphertext: ciphertext.toString('base64')
        };
    }

    decryptRecord(record) {
        const { recordType, seq, nonce, tag, ciphertext } = record;
        const aad = Buffer.from(`${this.peerNode}->${this.localNode}:${recordType}:${seq}`, 'utf8');
        const decipher = crypto.createDecipheriv(
            'aes-256-gcm',
            this.recvKey,
            Buffer.from(nonce, 'base64')
        );
        decipher.setAAD(aad);
        decipher.setAuthTag(Buffer.from(tag, 'base64'));
        const decrypted = Buffer.concat([
            decipher.update(Buffer.from(ciphertext, 'base64')),
            decipher.final()
        ]);
        this.rxSeq = Math.max(this.rxSeq, seq + 1);
        return JSON.parse(decrypted.toString('utf8'));
    }
}

function buildClientHello(clientId) {
    const clientRandom = crypto.randomBytes(32);
    return {
        clientRandom,
        msg: {
            hsStep: 1,
            hsType: 'ClientHello',
            greeting: `привіт від ${clientId}`,
            clientId,
            cipherSuite: 'TLS_RSA_WITH_AES_256_GCM_SHA256',
            clientRandom: clientRandom.toString('base64')
        }
    };
}

function buildServerHello(identity) {
    const serverRandom = crypto.randomBytes(32);
    return {
        serverRandom,
        msg: {
            hsStep: 2,
            hsType: 'ServerHello',
            greeting: `привіт сервера (${identity.nodeId})`,
            serverId: identity.nodeId,
            serverRandom: serverRandom.toString('base64'),
            certPem: identity.certPem
        }
    };
}

function encryptPremasterForServer(serverCertPem) {
    // 48-byte TLS 1.2 premaster secret (2-byte version 0x0303 + 46 random bytes)
    const premaster = Buffer.concat([Buffer.from([0x03, 0x03]), crypto.randomBytes(46)]);
    const serverX509 = new crypto.X509Certificate(serverCertPem);
    const encryptedPremaster = crypto.publicEncrypt(
        {
            key: serverX509.publicKey,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        premaster
    );
    return {
        premaster,
        msg: {
            hsStep: 4,
            hsType: 'ClientKeyExchange',
            encryptedPremaster: encryptedPremaster.toString('base64')
        }
    };
}

function decryptPremasterOnServer(identity, encryptedPremasterB64) {
    return crypto.privateDecrypt(
        {
            key: identity.privateKeyPem,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        Buffer.from(encryptedPremasterB64, 'base64')
    );
}

function computeTranscriptDigest(...messages) {
    const hash = crypto.createHash('sha256');
    for (const m of messages) {
        const ordered = Object.keys(m).sort().reduce((acc, k) => {
            acc[k] = m[k];
            return acc;
        }, {});
        hash.update(JSON.stringify(ordered), 'utf8');
    }
    return hash.digest('hex');
}

module.exports = {
    NodeCryptoIdentity,
    TLSSession,
    deriveSessionKeys,
    buildClientHello,
    buildServerHello,
    encryptPremasterForServer,
    decryptPremasterOnServer,
    computeTranscriptDigest
};
