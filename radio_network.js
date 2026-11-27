/**
 * Distributed Non-Fully-Connected Radio Mesh Network (6 Nodes, Node.js TCP sockets).
 *
 * Implements all Extended Variant requirements:
 *   - 6 independent TCP socket nodes (Node-A .. Node-F) in a non-fully-connected mesh
 *     (7 physical radio links out of 15 possible node pairs)
 *   - Strict narrowband radio packet size limit (MAX_RADIO_CHUNK_BYTES = 96 bytes) + frame delay,
 *     automatic packet fragmentation, CRC-32 integrity check, hop-by-hop relay, and reassembly
 *   - Shortest-path routing (BFS) enabling End-to-End 7-step TLS handshake, encrypted chat,
 *     and encrypted file transfer between ANY pair of nodes
 *   - Topology-aware Encrypted Broadcast over a BFS Spanning Tree with deduplication
 */

const net = require('net');
const crypto = require('crypto');
const zlib = require('zlib');
const {
    NodeCryptoIdentity,
    TLSSession,
    deriveSessionKeys,
    buildClientHello,
    buildServerHello,
    encryptPremasterForServer,
    decryptPremasterOnServer,
    computeTranscriptDigest
} = require('./tls_protocol');

const MAX_RADIO_CHUNK_BYTES = 96;
const RADIO_FRAME_DELAY_MS = 3;

const DEFAULT_TOPOLOGY = {
    'Node-A': ['Node-B', 'Node-C'],
    'Node-B': ['Node-A', 'Node-D'],
    'Node-C': ['Node-A', 'Node-D', 'Node-E'],
    'Node-D': ['Node-B', 'Node-C', 'Node-F'],
    'Node-E': ['Node-C', 'Node-F'],
    'Node-F': ['Node-D', 'Node-E']
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function computeShortestPath(topology, src, dst) {
    if (src === dst) return [src];
    const visited = new Set([src]);
    const queue = [[src]];
    while (queue.length > 0) {
        const path = queue.shift();
        const last = path[path.length - 1];
        for (const neighbor of topology[last] || []) {
            if (neighbor === dst) return [...path, neighbor];
            if (!visited.has(neighbor)) {
                visited.add(neighbor);
                queue.push([...path, neighbor]);
            }
        }
    }
    throw new Error(`No route between ${src} and ${dst} in topology`);
}

function computeSpanningTree(topology, root) {
    const children = {};
    for (const k of Object.keys(topology)) children[k] = [];
    const visited = new Set([root]);
    const queue = [root];
    while (queue.length > 0) {
        const curr = queue.shift();
        for (const neighbor of topology[curr] || []) {
            if (!visited.has(neighbor)) {
                visited.add(neighbor);
                children[curr].push(neighbor);
                queue.push(neighbor);
            }
        }
    }
    return children;
}

function fragmentPayload(rawBuffer, src, dst, route, maxChunk = MAX_RADIO_CHUNK_BYTES) {
    const pktId = crypto.randomBytes(6).toString('hex');
    const fragTotal = Math.max(1, Math.ceil(rawBuffer.length / maxChunk));
    const frames = [];
    for (let idx = 0; idx < fragTotal; idx++) {
        const chunk = rawBuffer.subarray(idx * maxChunk, (idx + 1) * maxChunk);
        const crc32 = zlib.crc32(chunk) >>> 0;
        frames.push({
            pktId,
            src,
            dst,
            route,
            hopIdx: 0,
            fragIdx: idx,
            fragTotal,
            chunkLen: chunk.length,
            crc32,
            chunkB64: chunk.toString('base64')
        });
    }
    return frames;
}

class RadioMeshNode {
    constructor(nodeId, host, port, caBaseUrl, topology, peerAddresses) {
        this.nodeId = nodeId;
        this.host = host;
        this.port = port;
        this.topology = topology;
        this.neighbors = new Set(topology[nodeId]);
        this.peerAddresses = peerAddresses;

        this.identity = new NodeCryptoIdentity(nodeId, caBaseUrl);
        this.sessions = new Map();
        this.pendingServerHs = new Map();
        this.pendingClientResolvers = new Map();
        this.reassembly = new Map();
        this.seenBroadcasts = new Set();

        this.stats = { txFrames: 0, rxFrames: 0, relayedFrames: 0, txBytes: 0 };
        this.inboxMessages = [];
        this.inboxFiles = [];
        this.inboxBroadcasts = [];
        this.eventLog = [];

        this.tcpServer = null;
    }

    log(text) {
        const ts = new Date().toTimeString().slice(0, 8);
        this.eventLog.push(`[${ts}] [${this.nodeId}] ${text}`);
    }

    async start() {
        await this.identity.enroll();
        this.tcpServer = net.createServer((socket) => {
            let buf = Buffer.alloc(0);
            socket.on('data', (chunk) => {
                buf = Buffer.concat([buf, chunk]);
                while (buf.length >= 4) {
                    const frameLen = buf.readUInt32BE(0);
                    if (buf.length < 4 + frameLen) break;
                    const rawFrame = buf.subarray(4, 4 + frameLen);
                    buf = buf.subarray(4 + frameLen);
                    const frame = JSON.parse(rawFrame.toString('utf8'));
                    this._onRadioFrame(frame).catch((err) => this.log(`Frame error: ${err.message}`));
                }
            });
        });

        await new Promise((resolve) => {
            this.tcpServer.listen(this.port, this.host, () => resolve());
        });
    }

    stop() {
        return new Promise((resolve) => {
            if (this.tcpServer) this.tcpServer.close(() => resolve());
            else resolve();
        });
    }

    async _transmitFrameToNeighbor(neighborId, frame) {
        if (!this.neighbors.has(neighborId)) {
            throw new Error(`Topology violation: ${this.nodeId} has NO direct radio link to ${neighborId}`);
        }
        const chunkBuf = Buffer.from(frame.chunkB64, 'base64');
        if (chunkBuf.length > MAX_RADIO_CHUNK_BYTES) {
            throw new Error(`Radio MTU exceeded: ${chunkBuf.length} > ${MAX_RADIO_CHUNK_BYTES}`);
        }

        await sleep(RADIO_FRAME_DELAY_MS);

        const raw = Buffer.from(JSON.stringify(frame), 'utf8');
        const header = Buffer.alloc(4);
        header.writeUInt32BE(raw.length, 0);
        const packet = Buffer.concat([header, raw]);

        const { host, port } = this.peerAddresses[neighborId];
        await new Promise((resolve, reject) => {
            const client = net.createConnection({ host, port }, () => {
                client.end(packet, () => resolve());
            });
            client.on('error', reject);
        });

        this.stats.txFrames += 1;
        this.stats.txBytes += chunkBuf.length;
    }

    async sendRoutedEnvelope(dstId, envelope) {
        const route = computeShortestPath(this.topology, this.nodeId, dstId);
        const rawBytes = Buffer.from(JSON.stringify(envelope), 'utf8');
        const frames = fragmentPayload(rawBytes, this.nodeId, dstId, route, MAX_RADIO_CHUNK_BYTES);
        const nextHop = route[1];

        for (const frame of frames) {
            frame.hopIdx = 1;
            await this._transmitFrameToNeighbor(nextHop, frame);
        }

        return {
            route,
            hops: route.length - 1,
            payloadBytes: rawBytes.length,
            radioFrames: frames.length,
            maxChunkBytes: MAX_RADIO_CHUNK_BYTES
        };
    }

    async _onRadioFrame(frame) {
        const chunk = Buffer.from(frame.chunkB64, 'base64');
        const crc = zlib.crc32(chunk) >>> 0;
        if (crc !== frame.crc32) {
            this.log(`Dropped corrupted radio frame ${frame.pktId}#${frame.fragIdx}`);
            return;
        }
        this.stats.rxFrames += 1;

        // Intermediate relay hop (cannot decrypt end-to-end TLS payload)
        if (frame.dst !== this.nodeId) {
            const nextIdx = frame.hopIdx + 1;
            const nextHop = frame.route[nextIdx];
            const fwdFrame = { ...frame, hopIdx: nextIdx };
            this.stats.relayedFrames += 1;
            await this._transmitFrameToNeighbor(nextHop, fwdFrame);
            return;
        }

        // Destination node: reassemble fragments
        let entry = this.reassembly.get(frame.pktId);
        if (!entry) {
            entry = { total: frame.fragTotal, chunks: new Map() };
            this.reassembly.set(frame.pktId, entry);
        }
        entry.chunks.set(frame.fragIdx, chunk);

        if (entry.chunks.size === entry.total) {
            this.reassembly.delete(frame.pktId);
            const ordered = [];
            for (let i = 0; i < entry.total; i++) ordered.push(entry.chunks.get(i));
            const fullBuf = Buffer.concat(ordered);
            const envelope = JSON.parse(fullBuf.toString('utf8'));
            await this._onReassembledEnvelope(frame.src, frame.route, frame.fragTotal, envelope);
        }
    }

    async _onReassembledEnvelope(src, route, fragTotal, envelope) {
        if (envelope.kind === 'TLS_HANDSHAKE') {
            await this._handleHandshakeMsg(src, fragTotal, envelope.hs);
        } else if (envelope.kind === 'TLS_DATA') {
            this._handleEncryptedData(src, route, fragTotal, envelope.record);
        } else if (envelope.kind === 'TLS_BROADCAST') {
            await this._handleEncryptedBroadcast(src, envelope);
        }
    }

    _waitForClientStep(peerId, step, timeoutMs = 10000) {
        const key = `${peerId}:${step}`;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pendingClientResolvers.delete(key);
                reject(new Error(`Timeout waiting for handshake step ${step} from ${peerId}`));
            }, timeoutMs);
            this.pendingClientResolvers.set(key, (val) => {
                clearTimeout(timer);
                resolve(val);
            });
        });
    }

    // ==================== 7-STEP TLS HANDSHAKE ====================

    async performTlsHandshake(targetId) {
        const trace = [];
        let totalFrames = 0;
        const route = computeShortestPath(this.topology, this.nodeId, targetId);
        trace.push(`Route selected (${route.length - 1} hops): ${route.join(' -> ')}`);

        const waitStep2 = this._waitForClientStep(targetId, 2);

        // Step 1: ClientHello ("привіт" + client_random)
        const { clientRandom, msg: cHello } = buildClientHello(this.nodeId);
        const tx1 = await this.sendRoutedEnvelope(targetId, { kind: 'TLS_HANDSHAKE', hs: cHello });
        totalFrames += tx1.radioFrames;
        trace.push(
            `[Step 1] ClientHello ('${cHello.greeting}') sent in ${tx1.radioFrames} radio frames (${tx1.payloadBytes} B)`
        );

        // Step 2: Receive ServerHello + X.509 SSL Certificate
        const sHelloInfo = await waitStep2;
        const sHello = sHelloInfo.hs;
        totalFrames += sHelloInfo.frames;
        const serverRandom = Buffer.from(sHello.serverRandom, 'base64');
        trace.push(
            `[Step 2] ServerHello ('${sHello.greeting}') + X.509 certificate received in ${sHelloInfo.frames} radio frames`
        );

        // Step 3: Verify Server X.509 Certificate via Root CA Server
        const caCheck = await this.identity.verifyPeerCertificate(sHello.certPem, targetId);
        trace.push(
            `[Step 3] X.509 Certificate verified at Root CA Server: CN=${caCheck.subjectCn}, serial=${caCheck.serialHex.slice(0, 16)}... — VALID`
        );

        // Step 4: Encrypt 48-byte premaster_secret with Server's X.509 RSA public key
        const { premaster, msg: ckeMsg } = encryptPremasterForServer(sHello.certPem);
        const tx4 = await this.sendRoutedEnvelope(targetId, { kind: 'TLS_HANDSHAKE', hs: ckeMsg });
        totalFrames += tx4.radioFrames;
        trace.push(
            `[Step 4] Encrypted 48-byte premaster_secret (RSA-OAEP-SHA256) sent in ${tx4.radioFrames} radio frames (${tx4.payloadBytes} B)`
        );

        // Step 5: Derive AES-256-GCM session keys via HKDF-SHA256
        const keys = deriveSessionKeys(premaster, clientRandom, serverRandom);
        const session = new TLSSession(this.nodeId, targetId, true, keys);
        trace.push(
            `[Step 5] Derived AES-256-GCM session keys via HKDF-SHA256 (fingerprint=${keys.keyFingerprint})`
        );

        // Step 6: Exchange AES-256-GCM encrypted "готовий" messages + transcript SHA-256
        const waitStep6 = this._waitForClientStep(targetId, 6);
        const transcriptHash = computeTranscriptDigest(cHello, sHello, ckeMsg);
        const encClientFin = session.encryptRecord('HANDSHAKE_FINISHED', {
            readyText: 'готовий (клієнт)',
            transcriptSha256: transcriptHash
        });
        const tx6 = await this.sendRoutedEnvelope(targetId, {
            kind: 'TLS_HANDSHAKE',
            hs: { hsStep: 6, hsType: 'ClientFinished', encryptedFinished: encClientFin }
        });
        totalFrames += tx6.radioFrames;

        const sFinInfo = await waitStep6;
        totalFrames += sFinInfo.frames;
        const decServerFin = session.decryptRecord(sFinInfo.hs.encryptedFinished);
        if (decServerFin.transcriptSha256 !== transcriptHash) {
            throw new Error('Server Finished transcript SHA-256 mismatch!');
        }
        trace.push(
            `[Step 6] Exchanged AES-256-GCM encrypted 'готовий' messages ('${decServerFin.readyText}'), transcript verified`
        );

        // Step 7: Complete handshake & activate symmetric channel
        session.handshakeLog = [...trace];
        this.sessions.set(targetId, session);
        trace.push(
            `[Step 7] TLS Handshake COMPLETED (${this.nodeId} <-> ${targetId}), total radio frames=${totalFrames}`
        );
        this.log(`TLS session established with ${targetId} (fp=${keys.keyFingerprint})`);

        return {
            client: this.nodeId,
            server: targetId,
            route,
            keyFingerprint: keys.keyFingerprint,
            totalRadioFrames: totalFrames,
            trace
        };
    }

    async _handleHandshakeMsg(peerId, framesCount, hs) {
        if (hs.hsStep === 1 && hs.hsType === 'ClientHello') {
            const { serverRandom, msg: sHello } = buildServerHello(this.identity);
            this.pendingServerHs.set(peerId, {
                cHello: hs,
                sHello,
                clientRandom: Buffer.from(hs.clientRandom, 'base64'),
                serverRandom
            });
            await this.sendRoutedEnvelope(peerId, { kind: 'TLS_HANDSHAKE', hs: sHello });
            return;
        }

        if (hs.hsStep === 2 && hs.hsType === 'ServerHello') {
            const resolver = this.pendingClientResolvers.get(`${peerId}:2`);
            if (resolver) {
                this.pendingClientResolvers.delete(`${peerId}:2`);
                resolver({ hs, frames: framesCount });
            }
            return;
        }

        if (hs.hsStep === 4 && hs.hsType === 'ClientKeyExchange') {
            const state = this.pendingServerHs.get(peerId);
            const premaster = decryptPremasterOnServer(this.identity, hs.encryptedPremaster);
            const keys = deriveSessionKeys(premaster, state.clientRandom, state.serverRandom);
            state.ckeMsg = hs;
            state.session = new TLSSession(this.nodeId, peerId, false, keys);
            return;
        }

        if (hs.hsStep === 6 && hs.hsType === 'ClientFinished') {
            const state = this.pendingServerHs.get(peerId);
            this.pendingServerHs.delete(peerId);
            const session = state.session;
            const expectedHash = computeTranscriptDigest(state.cHello, state.sHello, state.ckeMsg);
            const decClientFin = session.decryptRecord(hs.encryptedFinished);
            if (decClientFin.transcriptSha256 !== expectedHash) {
                throw new Error('Client Finished transcript SHA-256 mismatch on server!');
            }

            const encServerFin = session.encryptRecord('HANDSHAKE_FINISHED', {
                readyText: `готовий (сервер ${this.nodeId})`,
                transcriptSha256: expectedHash
            });
            this.sessions.set(peerId, session);
            await this.sendRoutedEnvelope(peerId, {
                kind: 'TLS_HANDSHAKE',
                hs: { hsStep: 6, hsType: 'ServerFinished', encryptedFinished: encServerFin }
            });
            this.log(`Accepted TLS session from ${peerId} (fp=${session.keys.keyFingerprint})`);
            return;
        }

        if (hs.hsStep === 6 && hs.hsType === 'ServerFinished') {
            const resolver = this.pendingClientResolvers.get(`${peerId}:6`);
            if (resolver) {
                this.pendingClientResolvers.delete(`${peerId}:6`);
                resolver({ hs, frames: framesCount });
            }
        }
    }

    // ==================== SECURE DATA TRANSFER (CHAT & FILE) ====================

    async ensureSession(targetId) {
        let sess = this.sessions.get(targetId);
        if (!sess) {
            await this.performTlsHandshake(targetId);
            sess = this.sessions.get(targetId);
        }
        return sess;
    }

    async sendSecureChat(targetId, messageText) {
        const sess = await this.ensureSession(targetId);
        const record = sess.encryptRecord('CHAT_MSG', {
            text: messageText,
            sentAt: new Date().toTimeString().slice(0, 8)
        });
        const tx = await this.sendRoutedEnvelope(targetId, { kind: 'TLS_DATA', record });
        return {
            from: this.nodeId,
            to: targetId,
            keyFingerprint: sess.keys.keyFingerprint,
            ...tx
        };
    }

    async sendSecureFile(targetId, filename, contentBuffer) {
        const sess = await this.ensureSession(targetId);
        const sha256 = crypto.createHash('sha256').update(contentBuffer).digest('hex');
        const record = sess.encryptRecord('FILE_TRANSFER', {
            filename,
            sizeBytes: contentBuffer.length,
            sha256,
            dataB64: contentBuffer.toString('base64')
        });
        const tx = await this.sendRoutedEnvelope(targetId, { kind: 'TLS_DATA', record });
        return {
            from: this.nodeId,
            to: targetId,
            filename,
            fileBytes: contentBuffer.length,
            sha256,
            keyFingerprint: sess.keys.keyFingerprint,
            ...tx
        };
    }

    _handleEncryptedData(src, route, fragTotal, record) {
        const sess = this.sessions.get(src);
        if (!sess) {
            this.log(`Rejected encrypted data from ${src}: no active TLS session`);
            return;
        }
        const payload = sess.decryptRecord(record);

        if (record.recordType === 'CHAT_MSG') {
            this.inboxMessages.push({
                from: src,
                to: this.nodeId,
                route,
                frames: fragTotal,
                text: payload.text,
                receivedAt: new Date().toTimeString().slice(0, 8)
            });
            this.log(`Decrypted CHAT from ${src} (${fragTotal} frames): ${payload.text}`);
        } else if (record.recordType === 'FILE_TRANSFER') {
            const rawFile = Buffer.from(payload.dataB64, 'base64');
            const calcSha = crypto.createHash('sha256').update(rawFile).digest('hex');
            const integrityOk = calcSha === payload.sha256;
            this.inboxFiles.push({
                from: src,
                to: this.nodeId,
                route,
                frames: fragTotal,
                filename: payload.filename,
                sizeBytes: rawFile.length,
                sha256: calcSha,
                integrityOk
            });
            this.log(`Decrypted FILE '${payload.filename}' (${rawFile.length} B, ${fragTotal} frames, SHA256_OK=${integrityOk})`);
        }
    }

    // ==================== TOPOLOGY-AWARE BROADCAST ====================

    async sendTopologyBroadcast(broadcastText) {
        const bcastId = crypto.randomBytes(5).toString('hex');
        const tree = computeSpanningTree(this.topology, this.nodeId);
        this.seenBroadcasts.add(bcastId);

        const deliveries = [];
        await this._forwardSpanningBroadcast(bcastId, this.nodeId, broadcastText, tree, [this.nodeId], deliveries);

        const compactTree = {};
        for (const [k, v] of Object.entries(tree)) {
            if (v.length > 0) compactTree[k] = v;
        }
        return {
            broadcastId: bcastId,
            origin: this.nodeId,
            spanningTree: compactTree,
            deliveries
        };
    }

    async _forwardSpanningBroadcast(bcastId, origin, text, tree, pathSoFar, deliveriesOut) {
        for (const childId of tree[this.nodeId] || []) {
            const sess = await this.ensureSession(childId);
            const childPath = [...pathSoFar, childId];
            const encRec = sess.encryptRecord('BROADCAST_HOP', {
                bcastId,
                origin,
                text,
                tree,
                path: childPath
            });
            const tx = await this.sendRoutedEnvelope(childId, {
                kind: 'TLS_BROADCAST',
                record: encRec
            });
            deliveriesOut.push({
                hop: `${this.nodeId} -> ${childId}`,
                target: childId,
                fullPath: childPath,
                radioFrames: tx.radioFrames,
                keyFingerprint: sess.keys.keyFingerprint
            });
        }
    }

    async _handleEncryptedBroadcast(senderHop, envelope) {
        const sess = this.sessions.get(senderHop);
        if (!sess) return;
        const data = sess.decryptRecord(envelope.record);
        if (this.seenBroadcasts.has(data.bcastId)) return;

        this.seenBroadcasts.add(data.bcastId);
        this.inboxBroadcasts.push({
            bcastId: data.bcastId,
            origin: data.origin,
            viaHop: senderHop,
            path: data.path,
            text: data.text,
            receivedAt: new Date().toTimeString().slice(0, 8)
        });
        this.log(`Received BROADCAST [${data.bcastId}] from ${data.origin} via ${data.path.join(' -> ')}`);

        await this._forwardSpanningBroadcast(
            data.bcastId,
            data.origin,
            data.text,
            data.tree,
            data.path,
            []
        );
    }
}

class DistributedRadioCluster {
    constructor(caBaseUrl, topology = DEFAULT_TOPOLOGY, basePort = 9101) {
        this.topology = topology;
        this.caBaseUrl = caBaseUrl;
        const names = Object.keys(topology);
        this.peerAddresses = {};
        names.forEach((name, idx) => {
            this.peerAddresses[name] = { host: '127.0.0.1', port: basePort + idx };
        });

        this.nodes = {};
        for (const name of names) {
            this.nodes[name] = new RadioMeshNode(
                name,
                '127.0.0.1',
                this.peerAddresses[name].port,
                caBaseUrl,
                topology,
                this.peerAddresses
            );
        }
    }

    async startAll() {
        for (const node of Object.values(this.nodes)) {
            await node.start();
        }
    }

    async stopAll() {
        for (const node of Object.values(this.nodes)) {
            await node.stop();
        }
    }
}

module.exports = {
    MAX_RADIO_CHUNK_BYTES,
    DEFAULT_TOPOLOGY,
    computeShortestPath,
    computeSpanningTree,
    DistributedRadioCluster
};
