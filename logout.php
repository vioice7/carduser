<?php
require_once 'db.php';

// Reject GET requests — logout must be a POST to prevent CSRF logout via <img> tags etc.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    die('Method Not Allowed. Logout requires a POST request.');
}

// Verify CSRF token
if (!isset($_POST['csrf_token']) || !verifyCSRFToken($_POST['csrf_token'])) {
    http_response_code(403);
    die('Invalid CSRF token');
}

// Regenerate session ID before destroying (prevents session fixation)
session_regenerate_id(true);

// Unset all session variables
$_SESSION = array();

// Destroy the session cookie
if (isset($_COOKIE[session_name()])) {
    setcookie(session_name(), '', time() - 3600, '/');
}

// Destroy the session
session_destroy();

// Redirect to homepage
header('Location: index.php');
exit;
?>
