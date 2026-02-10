<?php
require_once 'db.php';

$error = '';

// Generate CSRF token
$csrf_token = generateCSRFToken();

// Simple rate limiting
if (!isset($_SESSION['login_attempts'])) {
    $_SESSION['login_attempts'] = 0;
    $_SESSION['last_attempt_time'] = time();
}

// Reset attempts after 15 minutes
if (time() - $_SESSION['last_attempt_time'] > 900) {
    $_SESSION['login_attempts'] = 0;
}

// Check if temporarily locked
if ($_SESSION['login_attempts'] >= 5) {
    $lockout_time = 900 - (time() - $_SESSION['last_attempt_time']); // 15 minutes
    if ($lockout_time > 0) {
        $error = "Too many failed attempts. Please try again in " . ceil($lockout_time / 60) . " minutes.";
    } else {
        $_SESSION['login_attempts'] = 0;
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $_SESSION['login_attempts'] < 5) {

    // Verify CSRF token
    if (!isset($_POST['csrf_token']) || !verifyCSRFToken($_POST['csrf_token'])) {
        die('Invalid CSRF token');
    }

    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    $stmt = $db->prepare("SELECT * FROM users WHERE username = ? LIMIT 1");
    $stmt->execute([$username]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if ($user && password_verify($password, $user['password'])) {
        // Successful login - regenerate session ID
        session_regenerate_id(true);
        $_SESSION['logged_in'] = true;
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['login_attempts'] = 0;
        header("Location: admin.php");
        exit;
    } else {
        $_SESSION['login_attempts']++;
        $_SESSION['last_attempt_time'] = time();
        $error = "Invalid username or password";

        // Log failed attempt
        error_log("Failed login attempt for username: " . $username . " from IP: " . ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
    }
}
?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Login</title>
    <link rel="stylesheet" href="assets/style.css">
    <style>
        .login-box {
            max-width: 400px;
            margin: 80px auto;
            background: white;
            padding: 30px;
            border-radius: 20px;
            box-shadow: 0 4px 12px rgba(0,0,0,0.1);
        }
        input {
            width: 100%;
            padding: 10px;
            margin-bottom: 15px;
            border-radius: 10px;
            border: 1px solid #ccc;
            box-sizing: border-box;
        }
        button {
            width: 100%;
            padding: 10px 20px;
            border: none;
            border-radius: 10px;
            background: #333;
            color: white;
            cursor: pointer;
        }
        button:disabled {
            background: #999;
            cursor: not-allowed;
        }
    </style>
</head>
<body>
<div class="login-box">
    <h2>Login</h2>

    <?php if ($error): ?>
        <p style="color:red;"><?php echo htmlspecialchars($error); ?></p>
    <?php endif; ?>

    <form method="POST">
        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token); ?>">
        <input type="text" name="username" placeholder="Username" required <?php echo ($_SESSION['login_attempts'] >= 5) ? 'disabled' : ''; ?>>
        <input type="password" name="password" placeholder="Password" required <?php echo ($_SESSION['login_attempts'] >= 5) ? 'disabled' : ''; ?>>
        <button type="submit" <?php echo ($_SESSION['login_attempts'] >= 5) ? 'disabled' : ''; ?>>Login</button>
    </form>

    <?php if ($_SESSION['login_attempts'] > 0 && $_SESSION['login_attempts'] < 5): ?>
        <p style="color: #666; font-size: 12px; margin-top: 10px;">
            Attempts: <?php echo $_SESSION['login_attempts']; ?>/5
        </p>
    <?php endif; ?>
</div>
</body>
</html>
