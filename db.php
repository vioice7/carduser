<?php
// Session security configuration with auto HTTPS detection
ini_set('session.cookie_httponly', 1);
if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
    ini_set('session.cookie_secure', 1);
}
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.use_strict_mode', 1);

session_start();

// --------------------------------------------------
// Database connection (SAFE order)
// --------------------------------------------------

$dbFile = __DIR__ . '/database.sqlite';

// Check BEFORE connecting (prevents SQLite auto-create)
if (!file_exists($dbFile)) {
    http_response_code(500);
    die('Database not initialized. Run /init_db.php first.');
}

// Now connect
$db = new PDO('sqlite:' . $dbFile);
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

// --------------------------------------------------
// Enhanced filename validation
// --------------------------------------------------
function isValidFilename($filename) {
    if (empty($filename)) return false;
    if (strlen($filename) > 255) return false;
    if (strpos($filename, '..') !== false) return false;
    if (strpos($filename, '/') !== false) return false;
    if (strpos($filename, '\\') !== false) return false;
    if (!preg_match('/^[a-zA-Z0-9._-]+$/', $filename)) return false;
    if (strpos($filename, '.') === false) return false;
    return true;
}

// --------------------------------------------------
// CSRF helpers
// --------------------------------------------------
function generateCSRFToken() {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verifyCSRFToken($token) {
    return isset($_SESSION['csrf_token']) &&
           hash_equals($_SESSION['csrf_token'], $token);
}
