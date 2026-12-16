<?php
/**
 * Provenance ingest endpoint — BLACKCORP SOV-GOV OPS PORTAL.
 * Erik Ivan Rivera, DBA D3M13N 𖤐 CAPSULECRAFT.
 *
 * STATUS: NOT DEPLOYED as of 2026-12-16. On that date
 * https://houstonsataniccouncil.com/api/provenance_ingest.php returned
 * HTTP 404 "No input file specified." for both pending traces
 * (sent=0 failed=2). Deployment to IONOS is Erik's own Termux/SFTP step;
 * see ../README-DEPLOY.md. Muse has no IONOS access.
 *
 * Security posture:
 *  - POST JSON only.
 *  - Bearer token + DB credentials live ONLY in a server-side config file
 *    ABOVE the web root (path below is a placeholder Erik sets on IONOS).
 *    No secret is ever committed to this repository.
 *  - Prepared statements only; idempotent on trace_id (re-POSTing the same
 *    trace returns 200 {"status":"duplicate"} and changes nothing).
 *  - Signature fields inside chain_json are stored as received. The sample
 *    signature_b64 'c2lnbmF0dXJl' is a PLACEHOLDER ("signature"), not
 *    verified Ed25519 crypto; this endpoint does not claim verification.
 */

declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Attribution: D3M13N-CAPSULECRAFT');

function fail(int $code, string $error): void {
    http_response_code($code);
    echo json_encode(['ok' => false, 'error' => $error]);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    fail(405, 'method_not_allowed');
}

// Server-only config above the web root. Erik creates this file on IONOS
// (never in git) returning:
//   ['token' => '...', 'dsn' => 'mysql:host=...;dbname=...;charset=utf8mb4',
//    'db_user' => '...', 'db_pass' => '...']
$configPath = getenv('PROVENANCE_INGEST_CONFIG')
    ?: dirname(__DIR__, 2) . '/private/provenance_ingest_config.php';
if (!is_readable($configPath)) {
    fail(503, 'ingest_not_configured');
}
$config = require $configPath;
if (!is_array($config) || empty($config['token'])) {
    fail(503, 'ingest_not_configured');
}

$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
if (!preg_match('/^Bearer\s+(.+)$/', $auth, $m)
    || !hash_equals((string)$config['token'], trim($m[1]))) {
    fail(401, 'unauthorized');
}

$raw = file_get_contents('php://input');
$data = json_decode($raw ?: '', true);
if (!is_array($data)) {
    fail(400, 'invalid_json');
}

$required = ['trace_id', 'origin_master_id', 'origin_compartment_id',
             'fencing_epoch', 'monotonic_seq', 'recorded_at'];
foreach ($required as $field) {
    if (!isset($data[$field]) || $data[$field] === '') {
        fail(422, 'missing_field:' . $field);
    }
}
$traceId = (string)$data['trace_id'];
if (!preg_match('/^[A-Za-z0-9._-]{1,128}$/', $traceId)) {
    fail(422, 'invalid_trace_id');
}
if (!is_numeric($data['fencing_epoch']) || !is_numeric($data['monotonic_seq'])) {
    fail(422, 'invalid_epoch_or_seq');
}

$chain = $data['chain'] ?? null;
$chainJson = is_array($chain)
    ? json_encode($chain, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
    : (string)($data['chain_json'] ?? '{}');

try {
    $pdo = new PDO(
        (string)$config['dsn'],
        (string)($config['db_user'] ?? ''),
        (string)($config['db_pass'] ?? ''),
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
         PDO::ATTR_EMULATE_PREPARES => false]
    );
} catch (Throwable $e) {
    fail(503, 'db_unavailable');
}

$stmt = $pdo->prepare(
    'INSERT INTO provenance_chains
        (trace_id, origin_master_id, origin_compartment_id, fencing_epoch,
         monotonic_seq, chain_root_digest, hop_count, verified, chain_json,
         recorded_at, forwarded_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE trace_id = trace_id'
);
try {
    $stmt->execute([
        $traceId,
        (string)$data['origin_master_id'],
        (string)$data['origin_compartment_id'],
        (int)$data['fencing_epoch'],
        (int)$data['monotonic_seq'],
        (string)($data['chain_root_digest'] ?? ''),
        (int)($data['hop_count'] ?? 0),
        (int)($data['verified'] ?? 1),
        $chainJson,
        (string)$data['recorded_at'],
        isset($data['forwarded_at']) ? (string)$data['forwarded_at'] : null,
    ]);
} catch (Throwable $e) {
    fail(500, 'insert_failed');
}

$inserted = $stmt->rowCount() > 0;
http_response_code($inserted ? 201 : 200);
echo json_encode([
    'ok' => true,
    'status' => $inserted ? 'stored' : 'duplicate',
    'trace_id' => $traceId,
    'attribution' => 'D3M13N 𖤐 CAPSULECRAFT',
]);
