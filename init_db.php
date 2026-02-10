<?php
// Block access if database already exists (prevents re-initialization and credential exposure)
if (file_exists(__DIR__ . '/database.sqlite')) {
    http_response_code(403);
    die('Already initialized. Delete this file or remove it from your web root.');
}

try {
    // Connect to SQLite database
    $db = new PDO('sqlite:' . __DIR__ . '/database.sqlite');
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    // --------------------------
    // CREATE TABLES
    // --------------------------

    // Create card table
    $db->exec("
        CREATE TABLE IF NOT EXISTS card (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT,
            title TEXT,
            description TEXT,
            job_title TEXT,
            email TEXT,
            phone TEXT,
            address TEXT,
            website TEXT,
            facebook TEXT,
            linkedin TEXT,
            profile_picture TEXT
        )
    ");

    // Create users table
    $db->exec("
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT
        )
    ");

    // --------------------------
    // INSERT DEFAULT CARD IF EMPTY
    // --------------------------

    $stmt = $db->prepare("SELECT COUNT(*) FROM card");
    $stmt->execute();
    $cardCount = $stmt->fetchColumn();

    if ($cardCount == 0) {
        $stmt = $db->prepare("
            INSERT INTO card (
                full_name, title, description, job_title, email, phone, address,
                website, facebook, linkedin, profile_picture
            ) VALUES (
                'Your Name',
                'Business Card',
                'Your description',
                'Your Title',
                'email@example.com',
                '123-456-789',
                'Your Address',
                'https://example.com',
                'https://facebook.com/yourprofile',
                'https://linkedin.com/in/yourprofile',
                'default.png'
            )
        ");
        $stmt->execute();
    }

    // --------------------------
    // MIGRATE EXISTING DB: ensure `title` column exists and has a default
    // --------------------------
    $stmt = $db->prepare("PRAGMA table_info('card')");
    $stmt->execute();
    $cols = $stmt->fetchAll(PDO::FETCH_ASSOC);
    
    $hasTitle = false;
    foreach ($cols as $col) {
        if (isset($col['name']) && $col['name'] === 'title') {
            $hasTitle = true;
            break;
        }
    }

    if (!$hasTitle) {
        $db->exec("ALTER TABLE card ADD COLUMN title TEXT");
        $db->exec("UPDATE card SET title = 'Business Card' WHERE title IS NULL OR title = ''");
    } else {
        $db->exec("UPDATE card SET title = 'Business Card' WHERE title IS NULL OR title = ''");
    }

    // Ensure `description` column exists and set defaults for existing rows
    $hasDescription = false;
    foreach ($cols as $col) {
        if (isset($col['name']) && $col['name'] === 'description') {
            $hasDescription = true;
            break;
        }
    }

    if (!$hasDescription) {
        $db->exec("ALTER TABLE card ADD COLUMN description TEXT");
        $db->exec("UPDATE card SET description = 'Your description' WHERE description IS NULL OR description = ''");
    } else {
        $db->exec("UPDATE card SET description = 'Your description' WHERE description IS NULL OR description = ''");
    }

    // --------------------------
    // INSERT DEFAULT ADMIN USER IF EMPTY
    // --------------------------

    $stmt = $db->prepare("SELECT COUNT(*) FROM users");
    $stmt->execute();
    $userCount = $stmt->fetchColumn();

    if ($userCount == 0) {
        $username = 'admin';
        
        // Generate a random secure password
        $randomPassword = bin2hex(random_bytes(8)); // 16 character hex password
        $passwordHash = password_hash($randomPassword, PASSWORD_DEFAULT);

        $stmt = $db->prepare("INSERT INTO users (username, password) VALUES (?, ?)");
        $stmt->execute([$username, $passwordHash]);
        
        // Log to error log (make sure this file is NOT web-accessible)
        error_log("=================================================");
        error_log("CMS INSTALLATION - DEFAULT ADMIN CREDENTIALS");
        error_log("=================================================");
        error_log("Username: " . $username);
        error_log("Password: " . $randomPassword);
        error_log("=================================================");
        error_log("CHANGE THIS PASSWORD IMMEDIATELY AFTER FIRST LOGIN!");
        error_log("=================================================");
        
        // Display on screen (only reachable on first run now)
        echo "<div style='background:#fff3cd; border:2px solid #856404; padding:20px; margin:20px; font-family:monospace;'>";
        echo "<h2 style='color:#856404;'>⚠️ IMPORTANT: Save These Credentials</h2>";
        echo "<p><strong>Username:</strong> <code style='background:#f8f9fa; padding:5px;'>" . htmlspecialchars($username) . "</code></p>";
        echo "<p><strong>Password:</strong> <code style='background:#f8f9fa; padding:5px;'>" . htmlspecialchars($randomPassword) . "</code></p>";
        echo "<p style='color:#856404;'><strong>⚠️ CHANGE THIS PASSWORD IMMEDIATELY AFTER FIRST LOGIN!</strong></p>";
        echo "<p style='color:#856404;'>This password is also logged in your PHP error log.</p>";
        echo "<p style='color:#c00;'><strong>Delete or move init_db.php after setup — it will be blocked on next visit but is safest removed entirely.</strong></p>";
        echo "<p><a href='login.php' style='background:#333; color:white; padding:10px 20px; text-decoration:none; border-radius:5px;'>Go to Login</a></p>";
        echo "</div>";
    }

    echo "<div style='background:#d4edda; border:2px solid #155724; padding:20px; margin:20px; font-family:Arial;'>";
    echo "<h2 style='color:#155724;'>✅ Database Initialized Successfully!</h2>";
    echo "<p>Your CMS is ready to use.</p>";
    if ($userCount > 0) {
        echo "<p><a href='login.php' style='background:#333; color:white; padding:10px 20px; text-decoration:none; border-radius:5px;'>Go to Login</a></p>";
    }
    echo "</div>";

} catch (Exception $e) {
    echo "<div style='background:#f8d7da; border:2px solid #721c24; padding:20px; margin:20px; font-family:Arial;'>";
    echo "<h2 style='color:#721c24;'>❌ Database Error</h2>";
    echo "<p>" . htmlspecialchars($e->getMessage()) . "</p>";
    echo "</div>";
    die();
}
?>
