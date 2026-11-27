/**
 * Root Certificate Authority (CA) Server for RGR (Extended Variant).
 * Generates a self-signed X.509 v3 Root CA certificate, issues signed X.509 node
 * certificates, maintains a Certificate Revocation List (CRL), and exposes an HTTP
 * verification endpoint (/ca/verify) verified via native node:crypto X509Certificate.
 */

const express = require('express');
const crypto = require('crypto');
const forge = require('node-forge');

class RootCertificateAuthority {
    constructor(commonName = 'KPI Security Root CA') {
        const keys = forge.pki.rsa.generateKeyPair(2048);
        this.caPrivateKey = keys.privateKey;
        this.caPublicKey = keys.publicKey;

        const cert = forge.pki.createCertificate();
        cert.publicKey = this.caPublicKey;
        cert.serialNumber = '01' + crypto.randomBytes(15).toString('hex').toUpperCase();
        cert.validity.notBefore = new Date(Date.now() - 5 * 60 * 1000);
        cert.validity.notAfter = new Date(Date.now() + 3650 * 24 * 3600 * 1000);

        const attrs = [
            { name: 'countryName', value: 'UA' },
            { name: 'organizationName', value: 'NTUU KPI FIOT' },
            { shortName: 'OU', value: 'Software Security IM-31' },
            { name: 'commonName', value: commonName }
        ];
        cert.setSubject(attrs);
        cert.setIssuer(attrs);
        cert.setExtensions([
            { name: 'basicConstraints', cA: true, critical: true },
            { name: 'keyUsage', keyCertSign: true, digitalSignature: true, cRLSign: true, critical: true }
        ]);
        cert.sign(this.caPrivateKey, forge.md.sha256.create());

        this.rootCertPem = forge.pki.certificateToPem(cert);
        this.rootX509 = new crypto.X509Certificate(this.rootCertPem);

        this.issuedCerts = new Map();
        this.revokedSerials = new Set();
        this.verificationLog = [];
    }

    issueNodeCertificate(nodeId, publicKeyPem) {
        const nodePubKey = forge.pki.publicKeyFromPem(publicKeyPem);
        const cert = forge.pki.createCertificate();
        cert.publicKey = nodePubKey;
        const serialHex = '01' + crypto.randomBytes(15).toString('hex').toUpperCase();
        cert.serialNumber = serialHex;
        cert.validity.notBefore = new Date(Date.now() - 5 * 60 * 1000);
        cert.validity.notAfter = new Date(Date.now() + 365 * 24 * 3600 * 1000);

        cert.setSubject([
            { name: 'countryName', value: 'UA' },
            { name: 'organizationName', value: 'KPI Distributed Radio Mesh' },
            { name: 'commonName', value: nodeId }
        ]);
        cert.setIssuer([
            { name: 'countryName', value: 'UA' },
            { name: 'organizationName', value: 'NTUU KPI FIOT' },
            { shortName: 'OU', value: 'Software Security IM-31' },
            { name: 'commonName', value: 'KPI Security Root CA' }
        ]);
        cert.setExtensions([
            { name: 'basicConstraints', cA: false, critical: true },
            { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, dataEncipherment: true, critical: true }
        ]);
        cert.sign(this.caPrivateKey, forge.md.sha256.create());

        const certPem = forge.pki.certificateToPem(cert);
        const x509Obj = new crypto.X509Certificate(certPem);
        const record = {
            nodeId,
            serialHex: x509Obj.serialNumber,
            certPem,
            issuedAt: new Date().toISOString(),
            revoked: false
        };
        this.issuedCerts.set(nodeId, record);
        return record;
    }

    revokeNode(nodeId) {
        const rec = this.issuedCerts.get(nodeId);
        if (!rec) return false;
        rec.revoked = true;
        this.revokedSerials.add(rec.serialHex);
        return true;
    }

    verifyCertificate(certPem, expectedNodeId = null) {
        const entry = {
            timestamp: new Date().toISOString(),
            expectedNodeId,
            valid: false,
            reason: 'Unknown'
        };
        try {
            const x509Obj = new crypto.X509Certificate(certPem);
            entry.subject = x509Obj.subject;
            entry.serialHex = x509Obj.serialNumber;
            entry.issuer = x509Obj.issuer;

            // 1. Verify cryptographic signature against Root CA public key
            const sigOk = x509Obj.verify(this.rootX509.publicKey);
            if (!sigOk) {
                entry.reason = 'Invalid X.509 cryptographic signature (not signed by Root CA)';
                return entry;
            }

            // 2. Check certificate validity dates
            const now = Date.now();
            if (now < Date.parse(x509Obj.validFrom) || now > Date.parse(x509Obj.validTo)) {
                entry.reason = 'Certificate expired or not yet valid';
                return entry;
            }

            // 3. Check Subject Common Name (CN)
            const cnMatch = x509Obj.subject.match(/CN=([^\n,]+)/);
            const subjectCn = cnMatch ? cnMatch[1].trim() : '';
            entry.subjectCn = subjectCn;
            if (expectedNodeId && subjectCn !== expectedNodeId) {
                entry.reason = `Subject CN mismatch: expected ${expectedNodeId}, got ${subjectCn}`;
                return entry;
            }

            // 4. Check Certificate Revocation List (CRL)
            if (this.revokedSerials.has(x509Obj.serialNumber)) {
                entry.reason = 'Certificate is REVOKED in Root CA CRL';
                return entry;
            }

            entry.valid = true;
            entry.reason = 'OK (Signature verified by Root CA, active, not revoked)';
            return entry;
        } catch (err) {
            entry.reason = `Certificate verification error: ${err.message}`;
            return entry;
        } finally {
            this.verificationLog.push({ ...entry });
        }
    }
}

class CAServerHTTP {
    constructor(host = '127.0.0.1', port = 8443) {
        this.host = host;
        this.port = port;
        this.ca = new RootCertificateAuthority();
        this.server = null;
    }

    get baseUrl() {
        return `http://${this.host}:${this.port}`;
    }

    start() {
        const app = express();
        app.use(express.json({ limit: '1mb' }));

        app.get('/ca/root', (req, res) => {
            res.json({
                caSubject: this.ca.rootX509.subject.replace(/\n/g, ', '),
                serialHex: this.ca.rootX509.serialNumber,
                rootCertPem: this.ca.rootCertPem
            });
        });

        app.get('/ca/status', (req, res) => {
            res.json({
                caSubject: this.ca.rootX509.subject.replace(/\n/g, ', '),
                issuedCertificates: Array.from(this.ca.issuedCerts.values()).map((c) => ({
                    nodeId: c.nodeId,
                    serialHex: c.serialHex,
                    issuedAt: c.issuedAt,
                    revoked: c.revoked
                })),
                verificationsCount: this.ca.verificationLog.length,
                recentVerifications: this.ca.verificationLog.slice(-15)
            });
        });

        app.post('/ca/issue', (req, res) => {
            const { nodeId, publicKeyPem } = req.body;
            const rec = this.ca.issueNodeCertificate(nodeId, publicKeyPem);
            res.status(201).json(rec);
        });

        app.post('/ca/verify', (req, res) => {
            const { certPem, expectedNodeId } = req.body;
            const result = this.ca.verifyCertificate(certPem, expectedNodeId);
            res.status(result.valid ? 200 : 403).json(result);
        });

        app.post('/ca/revoke', (req, res) => {
            const { nodeId } = req.body;
            const ok = this.ca.revokeNode(nodeId);
            res.status(ok ? 200 : 404).json({ nodeId, revoked: ok });
        });

        return new Promise((resolve) => {
            this.server = app.listen(this.port, this.host, () => resolve());
        });
    }

    stop() {
        return new Promise((resolve) => {
            if (this.server) this.server.close(() => resolve());
            else resolve();
        });
    }
}

module.exports = { RootCertificateAuthority, CAServerHTTP };
