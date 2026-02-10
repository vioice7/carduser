<?php
require_once 'db.php';

if (!isset($_SESSION['logged_in']) || $_SESSION['logged_in'] !== true) {
    header('Location: login.php');
    exit;
}

// Generate CSRF token
$csrf_token = generateCSRFToken();

// Fetch card data using prepared statement
$stmt = $db->prepare("SELECT * FROM card LIMIT 1");
$stmt->execute();
$card = $stmt->fetch(PDO::FETCH_ASSOC);

$message = '';
$error = '';

// Validate URL: only allow http:// and https:// schemes to prevent javascript: XSS
function sanitizeUrl($url) {
    $url = trim($url);
    if (empty($url)) return '';
    $parsed = parse_url($url);
    if (!isset($parsed['scheme']) || !in_array(strtolower($parsed['scheme']), ['http', 'https'])) {
        return '';
    }
    return $url;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['form_action']) && $_POST['form_action'] === 'update_card') {

    // Verify CSRF token
    if (!isset($_POST['csrf_token']) || !verifyCSRFToken($_POST['csrf_token'])) {
        die('Invalid CSRF token');
    }

    $full_name = $_POST['full_name'] ?? '';
    $title = $_POST['title'] ?? '';
    $description = $_POST['description'] ?? '';
    $job_title = $_POST['job_title'] ?? '';
    $email = $_POST['email'] ?? '';
    $phone = $_POST['phone'] ?? '';
    $address = $_POST['address'] ?? '';

    // Sanitize URL fields — reject anything that isn't http/https
    $website  = sanitizeUrl($_POST['website'] ?? '');
    $facebook = sanitizeUrl($_POST['facebook'] ?? '');
    $linkedin = sanitizeUrl($_POST['linkedin'] ?? '');

    // Warn admin if a URL was rejected
    if (
        (!empty($_POST['website'])  && $website  === '') ||
        (!empty($_POST['facebook']) && $facebook === '') ||
        (!empty($_POST['linkedin']) && $linkedin === '')
    ) {
        $error = 'One or more URLs were rejected. Only http:// and https:// links are allowed.';
    }

    $profile_picture = $card['profile_picture'];

    // Handle image upload securely
    if (!empty($_FILES['profile_picture']['name'])) {
        $uploadDir = 'uploads/';
        if (!is_dir($uploadDir)) mkdir($uploadDir, 0755, true);

        // Check file size (5MB max)
        if ($_FILES['profile_picture']['size'] > 5242880) {
            $error = 'File size must not exceed 5MB';
        } else {
            // Verify MIME type
            $finfo = finfo_open(FILEINFO_MIME_TYPE);
            $mime = finfo_file($finfo, $_FILES['profile_picture']['tmp_name']);
            finfo_close($finfo);

            $allowedTypes = ['image/jpeg', 'image/png', 'image/gif'];

            if (!in_array($mime, $allowedTypes)) {
                $error = 'Only JPG, PNG, GIF images are allowed';
            } else {
                // Check image dimensions
                $imageInfo = getimagesize($_FILES['profile_picture']['tmp_name']);
                if ($imageInfo === false) {
                    $error = 'Invalid image file';
                } elseif ($imageInfo[0] > 5000 || $imageInfo[1] > 5000) {
                    $error = 'Image dimensions too large (max 5000x5000 pixels)';
                } else {
                    // Get safe extension
                    $ext = strtolower(pathinfo($_FILES['profile_picture']['name'], PATHINFO_EXTENSION));

                    // Whitelist extensions
                    $allowedExt = ['jpg', 'jpeg', 'png', 'gif'];
                    if (!in_array($ext, $allowedExt)) {
                        $error = 'Invalid file extension';
                    } else {
                        // Generate random filename (no predictable patterns)
                        $filename = bin2hex(random_bytes(16)) . '.' . $ext;
                        $targetFile = $uploadDir . $filename;

                        if (move_uploaded_file($_FILES['profile_picture']['tmp_name'], $targetFile)) {
                            // Delete old profile picture if it's not the default
                            if ($card['profile_picture'] !== 'default.png' &&
                                isValidFilename($card['profile_picture']) &&
                                file_exists($uploadDir . $card['profile_picture'])) {
                                unlink($uploadDir . $card['profile_picture']);
                            }
                            $profile_picture = $filename;
                        } else {
                            $error = 'Failed to upload image';
                        }
                    }
                }
            }
        }
    }

    if ($error === '') {
        // Update database using prepared statement
        $stmt = $db->prepare("UPDATE card SET full_name=?, title=?, description=?, job_title=?, email=?, phone=?, address=?, website=?, facebook=?, linkedin=?, profile_picture=? WHERE id=1");
        $stmt->execute([$full_name, $title, $description, $job_title, $email, $phone, $address, $website, $facebook, $linkedin, $profile_picture]);
        $message = 'Updated successfully!';
    }

    // Refresh data using prepared statement
    $stmt = $db->prepare("SELECT * FROM card LIMIT 1");
    $stmt->execute();
    $card = $stmt->fetch(PDO::FETCH_ASSOC);
}
?>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;">
<title>Admin Panel</title>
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
        <a href="index.php">Homepage</a>
        <a href="change_credentials.php">Change Credentials</a>
        <form method="POST" action="logout.php" class="logout-form">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
            <button type="submit" class="logout-btn">Logout</button>
        </form>
    </div>
</header>

<div class="admin-box">
    <h2>Edit Card Details</h2>

    <?php if ($message): ?>
        <p style="color:green; font-weight:bold;">✔ <?= htmlspecialchars($message) ?></p>
    <?php endif; ?>
    <?php if ($error): ?>
        <p style="color:red; font-weight:bold;">✖ <?= htmlspecialchars($error) ?></p>
    <?php endif; ?>

    <form method="POST" enctype="multipart/form-data">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
        <input type="hidden" name="form_action" value="update_card">

        <?php
        // Validate profile picture path
        $picturePath = 'uploads/default.png';
        if (!empty($card['profile_picture']) && isValidFilename($card['profile_picture'])) {
            $picturePath = 'uploads/' . $card['profile_picture'];
        }
        ?>
        <img class="preview-img" src="<?= htmlspecialchars($picturePath) ?>" alt="Profile Picture">

        <label>Profile Picture (Max 5MB, 5000x5000px):</label>
        <input type="file" name="profile_picture" accept="image/jpeg,image/png,image/gif">

        <label>Full Name:</label>
        <input type="text" name="full_name" value="<?= htmlspecialchars($card['full_name']) ?>" required>

        <label>Page Title:</label>
        <input type="text" name="title" value="<?= htmlspecialchars($card['title'] ?? '') ?>">

        <label>Description:</label>
        <textarea name="description" rows="3"><?= htmlspecialchars($card['description'] ?? '') ?></textarea>

        <label>Job Title:</label>
        <input type="text" name="job_title" value="<?= htmlspecialchars($card['job_title']) ?>">

        <label>Email:</label>
        <input type="email" name="email" value="<?= htmlspecialchars($card['email']) ?>">

        <label>Phone:</label>
        <input type="text" name="phone" value="<?= htmlspecialchars($card['phone']) ?>">

        <label>Address:</label>
        <input type="text" name="address" value="<?= htmlspecialchars($card['address']) ?>">

        <label>Website (must start with https:// or http://):</label>
        <input type="url" name="website" value="<?= htmlspecialchars($card['website']) ?>">

        <label>Facebook (must start with https:// or http://):</label>
        <input type="url" name="facebook" value="<?= htmlspecialchars($card['facebook']) ?>">

        <label>LinkedIn (must start with https:// or http://):</label>
        <input type="url" name="linkedin" value="<?= htmlspecialchars($card['linkedin']) ?>">

        <button type="submit">Save Changes</button>
    </form>
</div>
</body>
</html>
