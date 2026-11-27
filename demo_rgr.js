/**
 * Automated Full Demonstration Script for RGR (Base + Extended Variant = 40/40 pts, Node.js).
 * Run with: npm run demo
 */

const { CAServerHTTP } = require('./ca_server');
const {
    MAX_RADIO_CHUNK_BYTES,
    DEFAULT_TOPOLOGY,
    DistributedRadioCluster
} = require('./radio_network');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function banner(title) {
    console.log('\n' + '='.repeat(88));
    console.log(` ${title}`);
    console.log('='.repeat(88));
}

async function main() {
    banner('SCENARIO 1: Root CA Server & 6-Node Non-Fully-Connected Radio Mesh Startup');
    const caSrv = new CAServerHTTP('127.0.0.1', 8443);
    await caSrv.start();
    console.log(`[Root CA] Listening on ${caSrv.baseUrl}`);
    console.log(`[Root CA] Subject: ${caSrv.ca.rootX509.subject.replace(/\n/g, ', ')}`);
    console.log(`[Radio MTU] Max payload per radio frame: ${MAX_RADIO_CHUNK_BYTES} bytes`);

    const cluster = new DistributedRadioCluster(caSrv.baseUrl, DEFAULT_TOPOLOGY, 9101);
    await cluster.startAll();

    console.log('\n[Mesh Topology — 6 Nodes, 7 Physical Radio Links (Non-Fully-Connected)]:');
    for (const [nid, neighbors] of Object.entries(DEFAULT_TOPOLOGY)) {
        const node = cluster.nodes[nid];
        console.log(
            `  ${nid} (127.0.0.1:${node.port}) | X.509 serial=${node.identity.serialHex.slice(0, 12)}... | links -> [${neighbors.join(', ')}]`
        );
    }

    try {
        banner('SCENARIO 2: 7-Step TLS Handshake Over 3 Radio Hops (Node-A <-> Node-F)');
        const hsAF = await cluster.nodes['Node-A'].performTlsHandshake('Node-F');
        for (const line of hsAF.trace) console.log(' ', line);

        banner('SCENARIO 3: Secure Channel Data Transfer (Chat + File Transfer with SHA-256)');
        const chatTx = await cluster.nodes['Node-A'].sendSecureChat(
            'Node-F',
            'Привіт, Node-F! Канал захищено сеансовим ключем AES-256-GCM через 3 радіохопи.'
        );
        await sleep(150);
        const rxMsg = cluster.nodes['Node-F'].inboxMessages.at(-1);
        console.log(
            `  [Chat TX] ${chatTx.from} -> ${chatTx.to} | Route: ${chatTx.route.join(' -> ')} | Frames: ${chatTx.radioFrames}`
        );
        console.log(`  [Chat RX at Node-F] Decrypted: "${rxMsg.text}"`);

        const fileContent = Buffer.from(
            '=== KPI SECURITY REPORT (SECRET RADIO TELEMETRY) ===\n' +
            'Classification: CONFIDENTIAL\n' +
            'Encryption: AES-256-GCM (Session Key derived via HKDF-SHA256)\n' +
            'Transport: Fragmented Narrowband Radio Mesh (MTU = 96 bytes/frame)\n' +
            'Route: Node-A -> Node-B -> Node-D -> Node-F (3 hops)\n' +
            'Telemetry Vector: [OK] Signal=-74dBm SNR=14.2dB\n'.repeat(6),
            'utf8'
        );
        const fileTx = await cluster.nodes['Node-A'].sendSecureFile('Node-F', 'telemetry_report.txt', fileContent);
        await sleep(250);
        const rxFile = cluster.nodes['Node-F'].inboxFiles.at(-1);
        console.log(
            `\n  [File TX] '${fileTx.filename}' (${fileTx.fileBytes} bytes) fragmented into ${fileTx.radioFrames} radio frames`
        );
        console.log(
            `  [File RX at Node-F] Integrity SHA-256 Match: ${rxFile.integrityOk} | SHA-256: ${rxFile.sha256.slice(0, 32)}...`
        );

        banner('SCENARIO 4: Arbitrary Pair Handshake (Node-E <-> Node-B) & Revoked Cert Defense');
        const hsEB = await cluster.nodes['Node-E'].performTlsHandshake('Node-B');
        console.log(
            `  [Pair Handshake] ${hsEB.client} <-> ${hsEB.server} | Route: ${hsEB.route.join(' -> ')} | Key FP: ${hsEB.keyFingerprint} | Radio Frames: ${hsEB.totalRadioFrames}`
        );

        caSrv.ca.revokeNode('Node-E');
        console.log('  [Root CA] Certificate of Node-E added to CRL (REVOKED).');
        try {
            await cluster.nodes['Node-D'].performTlsHandshake('Node-E');
        } catch (err) {
            console.log(`  [Step 3 Defense Triggered] Handshake Node-D -> Node-E BLOCKED: ${err.message}`);
        }

        // Re-enroll clean certificate for Node-E before full-mesh broadcast
        await cluster.nodes['Node-E'].identity.enroll();
        console.log('  [Root CA] Re-issued fresh valid X.509 certificate for Node-E.');

        banner('SCENARIO 5: Topology-Aware Encrypted Broadcast (Node-A -> All 5 Mesh Nodes)');
        const bcastRes = await cluster.nodes['Node-A'].sendTopologyBroadcast(
            'УВАГА ВСІМ ВУЗЛАМ: Загальний захищений радіобродкаст мережі КПІ (Spanning Tree)!'
        );
        const targets = ['Node-B', 'Node-C', 'Node-D', 'Node-E', 'Node-F'];
        const deadline = Date.now() + 8000;
        while (Date.now() < deadline) {
            const allArrived = targets.every((nid) =>
                cluster.nodes[nid].inboxBroadcasts.some((b) => b.bcastId === bcastRes.broadcastId)
            );
            if (allArrived) break;
            await sleep(80);
        }
        console.log(`  Broadcast ID: ${bcastRes.broadcastId} | Origin: ${bcastRes.origin}`);
        console.log(`  BFS Spanning Tree: ${JSON.stringify(bcastRes.spanningTree)}`);
        console.log('\n  [Broadcast Reception Across All Non-Fully-Connected Nodes]:');
        for (const nid of targets) {
            const rec = cluster.nodes[nid].inboxBroadcasts.find((b) => b.bcastId === bcastRes.broadcastId);
            console.log(`    -> ${nid} received via path ${rec.path.join(' -> ')} | Text: "${rec.text}"`);
        }

        console.log('\n  [Radio Link Telemetry Summary]:');
        for (const [nid, node] of Object.entries(cluster.nodes)) {
            const s = node.stats;
            console.log(
                `    ${nid}: TX=${s.txFrames} frames (${s.txBytes} B), RX=${s.rxFrames} frames, Relayed=${s.relayedFrames} frames`
            );
        }
    } finally {
        await cluster.stopAll();
        await caSrv.stop();
        console.log('\n[Shutdown] All 6 radio mesh nodes and Root CA server stopped cleanly.');
    }
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
