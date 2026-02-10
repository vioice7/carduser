<?php
require_once 'db.php';

// Require login
if (!isset($_SESSION['logged_in']) || $_SESSION['logged_in'] !== true) {
    header('Location: login.php');
    exit;
}

// Generate CSRF token
$csrf_token = generateCSRFToken();

// Rate limiting for password changes
if (!isset($_SESSION['password_change_attempts'])) {
    $_SESSION['password_change_attempts'] = 0;
    $_SESSION['password_change_time'] = time();
}

// Reset attempts after 15 minutes
if (time() - $_SESSION['password_change_time'] > 900) {
    $_SESSION['password_change_attempts'] = 0;
}

$message = '';
$error = '';

// Fetch the first user using prepared statement
$userStmt = $db->prepare("SELECT * FROM users LIMIT 1");
$userStmt->execute();
$user = $userStmt->fetch(PDO::FETCH_ASSOC);

if (!$user) {
    die('No user found in the database.');
}

// Check if rate limited
$isRateLimited = $_SESSION['password_change_attempts'] >= 5;
if ($isRateLimited) {
    $lockout_time = 900 - (time() - $_SESSION['password_change_time']);
    if ($lockout_time > 0) {
        $error = "Too many password change attempts. Please try again in " . ceil($lockout_time / 60) . " minutes.";
    } else {
        $_SESSION['password_change_attempts'] = 0;
        $isRateLimited = false;
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$isRateLimited) {

    // Verify CSRF token
    if (!isset($_POST['csrf_token']) || !verifyCSRFToken($_POST['csrf_token'])) {
        die('Invalid CSRF token');
    }

    $newUsername = trim($_POST['username'] ?? '');
    $currentPassword = $_POST['current_password'] ?? '';
    $newPassword = $_POST['new_password'] ?? '';
    $confirmPassword = $_POST['confirm_password'] ?? '';

    // Verify current password first
    if (!password_verify($currentPassword, $user['password'])) {
        $_SESSION['password_change_attempts']++;
        $_SESSION['password_change_time'] = time();
        $error = 'Current password is incorrect.';

        // Log failed attempt
        error_log("Failed password change attempt for user ID: " . $user['id'] . " from IP: " . ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
    } elseif ($newPassword !== '' && $newPassword !== $confirmPassword) {
        $error = 'New password and confirmation do not match.';
    } elseif ($newPassword !== '' && strlen($newPassword) < 12) {
        $error = 'New password must be at least 12 characters long.';
    } elseif ($newPassword !== '' && !preg_match('/[A-Z]/', $newPassword)) {
        $error = 'Password must contain at least one uppercase letter.';
    } elseif ($newPassword !== '' && !preg_match('/[a-z]/', $newPassword)) {
        $error = 'Password must contain at least one lowercase letter.';
    } elseif ($newPassword !== '' && !preg_match('/[0-9]/', $newPassword)) {
        $error = 'Password must contain at least one number.';
    } elseif ($newUsername !== '' && strlen($newUsername) < 3) {
        $error = 'Username must be at least 3 characters long.';
    } elseif ($newUsername !== '' && !preg_match('/^[a-zA-Z0-9_]+$/', $newUsername)) {
        $error = 'Username can only contain letters, numbers, and underscores.';
    } else {
        // Update username and password (password only if provided)
        $updateFields = [];
        $params = [];

        if ($newUsername !== '' && $newUsername !== $user['username']) {
            $updateFields[] = 'username = ?';
            $params[] = $newUsername;
        }

        if ($newPassword !== '') {
            $hashed = password_hash($newPassword, PASSWORD_DEFAULT);
            $updateFields[] = 'password = ?';
            $params[] = $hashed;
        }

        if (count($updateFields) > 0) {
            $params[] = $user['id'];
            $sql = 'UPDATE users SET ' . implode(', ', $updateFields) . ' WHERE id = ?';
            $stmt = $db->prepare($sql);
            $stmt->execute($params);
            $message = 'Credentials updated successfully.';

            // Reset rate limiting on success
            $_SESSION['password_change_attempts'] = 0;

            // Refresh user data
            $userStmt = $db->prepare("SELECT * FROM users LIMIT 1");
            $userStmt->execute();
            $user = $userStmt->fetch(PDO::FETCH_ASSOC);
        } else {
            $message = 'No changes submitted.';
        }
    }
}
?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';">
    <title>Change Credentials</title>
    <link rel="stylesheet" href="assets/style.css">
    <style>
        .cred-box {
            max-width: 520px;
            margin: 40px auto;
            background: white;
            padding: 24px;
            border-radius: 14px;
            box-shadow: 0 4px 12px rgba(0,0,0,0.08);
        }
        input {
            width: 100%;
            padding: 10px;
            margin-bottom: 12px;
            border-radius: 8px;
            border: 1px solid #ccc;
            box-sizing: border-box;
        }
        button {
            width: 100%;
            padding: 10px 18px;
            border-radius: 8px;
            border: none;
            background:#333;
            color:#fff;
            cursor:pointer;
        }
        button:disabled {
            background: #999;
            cursor: not-allowed;
        }
        .msg { color: #0c0; font-weight: bold; }
        .err { color: #c00; font-weight: bold; }
        .requirements {
            background: #fffef0;
            padding: 10px;
            border-radius: 8px;
            font-size: 13px;
            margin-bottom: 15px;
        }
        .requirements ul {
            margin: 5px 0;
            padding-left: 20px;
        }
        .logout-form { display: inline; margin: 0; padding: 0; }
        .logout-btn {
            background: none;
            border: none;
            padding: 6px 10px;
            border-radius: 8px;
            color: #333;
            font-weight: bold;
            font-family: Arial, sans-serif;
            font-size: 1rem;
            cursor: pointer;
            transition: background-color 120ms ease, color 120ms ease;
        }
        .logout-btn:hover { background: #f0f0f0; color: #000; }
    </style>
</head>
<body>
<header>
    <div class="header-links">
        <a href="index.php">Homepage</a>
        <a href="admin.php">Admin</a>
        <form method="POST" action="logout.php" class="logout-form">
            <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token); ?>">
            <button type="submit" class="logout-btn">Logout</button>
        </form>
    </div>
</header>

<div class="cred-box">
    <h2>Change Username / Password</h2>

    <div class="requirements">
        🔒 <strong>Password Requirements:</strong>
        <ul>
            <li>At least 12 characters</li>
            <li>One uppercase letter</li>
            <li>One lowercase letter</li>
            <li>One number</li>
        </ul>
    </div>

    <?php if ($message): ?>
        <p class="msg"><?php echo htmlspecialchars($message); ?></p>
    <?php endif; ?>
    <?php if ($error): ?>
        <p class="err"><?php echo htmlspecialchars($error); ?></p>
    <?php endif; ?>

    <form method="POST">
        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token); ?>">

        <label>Username (min 3 characters, alphanumeric + underscore)</label>
        <input type="text" name="username" value="<?php echo htmlspecialchars($user['username']); ?>" minlength="3" pattern="[a-zA-Z0-9_]+" <?php echo $isRateLimited ? 'disabled' : ''; ?>>

        <label>Current Password (required)</label>
        <input type="password" name="current_password" required <?php echo $isRateLimited ? 'disabled' : ''; ?>>

        <label>New Password (leave blank to keep current)</label>
        <input type="password" name="new_password" minlength="12" <?php echo $isRateLimited ? 'disabled' : ''; ?>>

        <label>Confirm New Password</label>
        <input type="password" name="confirm_password" <?php echo $isRateLimited ? 'disabled' : ''; ?>>

        <button type="submit" <?php echo $isRateLimited ? 'disabled' : ''; ?>>Save Changes</button>
    </form>

    <?php if ($_SESSION['password_change_attempts'] > 0 && $_SESSION['password_change_attempts'] < 5): ?>
        <p style="color: #666; font-size: 12px; margin-top: 10px;">
            Failed attempts: <?php echo $_SESSION['password_change_attempts']; ?>/5
        </p>
    <?php endif; ?>
</div>

</body>
</html>
