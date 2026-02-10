<?php
require_once 'db.php';

// Check login status
$logged_in = isset($_SESSION['logged_in']) && $_SESSION['logged_in'] === true;

// Fetch card using prepared statement
$stmt = $db->prepare("SELECT * FROM card LIMIT 1");
$stmt->execute();
$card = $stmt->fetch(PDO::FETCH_ASSOC);

// Default values if no DB row found
if (!$card) {
    $card = [
        'full_name' => '',
        'job_title' => '',
        'email' => '',
        'title' => '',
        'description' => '',
        'phone' => '',
        'address' => '',
        'website' => '',
        'facebook' => '',
        'linkedin' => '',
        'profile_picture' => 'default.png'
    ];
}

$csrf_token = generateCSRFToken();
?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;">
    <?php
        $titleParts = [];
        if (!empty($card['full_name'])) {
            $titleParts[] = $card['full_name'];
        }
        if (!empty($card['job_title'])) {
            $titleParts[] = $card['job_title'];
        }
        if (!empty($card['title'])) {
            $titleParts[] = $card['title'];
        }
    ?>
    <title><?php echo htmlspecialchars(implode(' | ', $titleParts)); ?></title>
    <link rel="stylesheet" href="assets/style.css">
    <style>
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
        <?php if ($logged_in): ?>
            <a href="admin.php">Admin</a>
            <form method="POST" action="logout.php" class="logout-form">
                <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf_token); ?>">
                <button type="submit" class="logout-btn">Logout</button>
            </form>
        <?php else: ?>
            <a href="login.php">Login</a>
        <?php endif; ?>
    </div>
</header>

<div class="card-container">

    <?php
    // Validate profile picture filename to prevent path traversal
    $picturePath = 'uploads/default.png';
    if (!empty($card['profile_picture']) && isValidFilename($card['profile_picture'])) {
        $picturePath = 'uploads/' . $card['profile_picture'];
    }
    ?>
    <img class="profile-pic" src="<?php echo htmlspecialchars($picturePath); ?>" alt="Profile Picture">

    <div class="name"><?php echo htmlspecialchars($card['full_name']); ?></div>
    <div class="job-title"><?php echo htmlspecialchars($card['job_title']); ?></div>
    <?php if (!empty($card['description'])): ?>
        <div class="description"><?php echo nl2br(htmlspecialchars($card['description'])); ?></div>
    <?php endif; ?>

    <div class="contact-grid">
        <div class="contact-item">
            <p><strong>Email:</strong><br>
                <?php if (!empty($card['email'])): ?>
                    <a href="mailto:<?= htmlspecialchars($card['email']) ?>">
                        <?= htmlspecialchars($card['email']) ?>
                    </a>
                <?php endif; ?>
            </p>
            <p><strong>Phone:</strong><br>
                <?php if (!empty($card['phone'])): ?>
                    <a href="tel:<?= htmlspecialchars($card['phone']) ?>">
                        <?= htmlspecialchars($card['phone']) ?>
                    </a>
                <?php endif; ?>
            </p>
            <p><strong>Address:</strong><br><?php echo htmlspecialchars($card['address']); ?></p>
        </div>

        <div class="contact-item">
            <p><strong>Website:</strong><br>
            <?php if (!empty($card['website'])): ?>
                <a href="<?= htmlspecialchars($card['website']) ?>" target="_blank" rel="noopener noreferrer">
                    <?= htmlspecialchars($card['website']) ?>
                </a>
            <?php endif; ?>
            </p>

            <p><strong>Facebook:</strong><br>
            <?php if (!empty($card['facebook'])): ?>
                <a href="<?= htmlspecialchars($card['facebook']) ?>" target="_blank" rel="noopener noreferrer">
                    <?= htmlspecialchars($card['facebook']) ?>
                </a>
            <?php endif; ?>
            </p>

            <p><strong>LinkedIn:</strong><br>
            <?php if (!empty($card['linkedin'])): ?>
                <a href="<?= htmlspecialchars($card['linkedin']) ?>" target="_blank" rel="noopener noreferrer">
                    <?= htmlspecialchars($card['linkedin']) ?>
                </a>
            <?php endif; ?>
            </p>
        </div>
    </div>

</div>
<footer>
    <div class="footer-links">
        <a href="/"><?php echo htmlspecialchars(date('Y')); ?></a>
        <?php if (!empty($card['website'])): ?>
            <a href="<?php echo htmlspecialchars($card['website']); ?>" target="_blank" rel="noopener noreferrer">Website</a>
        <?php endif; ?>
        <?php if (!empty($card['linkedin'])): ?>
            <a href="<?php echo htmlspecialchars($card['linkedin']); ?>" target="_blank" rel="noopener noreferrer">LinkedIn</a>
        <?php endif; ?>
        <?php if (!empty($card['facebook'])): ?>
            <a href="<?php echo htmlspecialchars($card['facebook']); ?>" target="_blank" rel="noopener noreferrer">Facebook</a>
        <?php endif; ?>
    </div>
</footer>

</body>
</html>
