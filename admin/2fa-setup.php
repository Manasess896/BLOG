<?php
require_once 'session_setup.php';

use OTPHP\TOTP;
use MongoDB\Client;
use MongoDB\BSON\ObjectId;

if (empty($_SESSION['2fa_requires_setup']) || empty($_SESSION['2fa_user_id'])) {
  header('Location: login');
  exit;
}

if (isset($_SESSION['last_ua']) && $_SESSION['last_ua'] !== ($_SERVER['HTTP_USER_AGENT'] ?? '')) {
  session_unset();
  session_destroy();
  session_start();
  header('Location: login');
  exit;
}

if (empty($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

try {
  $client = getMongoClient();
  $db = getAdminDb();
  $collection = $db->users;
} catch (Exception $e) {
  die('Service unavailable.');
}

$userId = $_SESSION['2fa_user_id'];
$user = $collection->findOne(['_id' => new ObjectId($userId)]);

if (!$user) {
  session_unset();
  header('Location: login');
  exit;
}

//generate Secret
if (empty($_SESSION['twofa_setup_secret'])) {
  $totp = TOTP::create();
  $totp->setLabel($user['username'] ?? 'Admin');
  $totp->setIssuer('Manasess.Space');
  // Add app icon/image URL for authenticator apps that support it
  $totp->setParameter(
    'image',
    'https://via.placeholder.com/200/4CAF50/FFFFFF?text=Manasess' //you can replace this with your actual logo URL
  );
  $_SESSION['twofa_setup_secret'] = $totp->getSecret();
  $_SESSION['twofa_setup_uri'] = $totp->getProvisioningUri();
}

$secret = $_SESSION['twofa_setup_secret'];
$qrUri = $_SESSION['twofa_setup_uri'];
$qrImg = 'https://api.qrserver.com/v1/create-qr-code/?size=220x220&data=' . urlencode($qrUri);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  if (empty($_SESSION['csrf_token']) || !isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
    $error = 'Invalid CSRF token.';
  } else {
    $code = trim($_POST['code'] ?? '');
    $verifyTotp = TOTP::create($secret);
    if ($code !== '' && $verifyTotp->verify($code)) {
      $collection->updateOne(
        ['_id' => new ObjectId($userId)],
        ['$set' => ['twofa_secret' => $secret]]
      );

      // Clean up setup session
      unset($_SESSION['twofa_setup_secret'], $_SESSION['twofa_setup_uri'], $_SESSION['2fa_requires_setup']);


      // $_SESSION['2fa_id'] = $userId;
      // $_SESSION['2fa_email'] = $user['email'];
      
      // Clear entire session to force re-login
      session_unset();
      session_destroy();
      session_start();
      session_regenerate_id(true);

      //redirect to login and force 2FA verification on next login since we just set up 2FA
      header('Location: login?logout=1&setup_success=1');
      exit;
    } else {
      $error = 'Invalid verification code.';
    }
  }
}
?>
<!DOCTYPE html>
<html lang="en">

<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Setup 2FA - Manasess.Space</title>
  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link rel="shortcut icon" href="images/company_logo.jpeg" type="image/x-icon">
  <style>
    :root {
      --bg-body: #ffffff;
      --text-main: #212529;
      --border-color: #dee2e6;
      --card-bg: #ffffff;
      --highlight: #f8f9fa;
    }

    [data-theme="dark"] {
      --bg-body: #121212;
      --text-main: #e0e0e0;
      --border-color: #333333;
      --card-bg: #1e1e1e;
      --highlight: #2c2c2c;
    }

    body {
      font-family: 'Space Grotesk', sans-serif;
      background-color: var(--bg-body);
      color: var(--text-main);
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
      margin: 0;
      transition: background 0.3s, color 0.3s;
    }

    .login-card {
      background-color: var(--card-bg);
      border: 1px solid var(--border-color);
      border-radius: 12px;
      padding: 2.5rem;
      width: 100%;
      max-width: 450px;
      box-shadow: 0 4px 20px rgba(0, 0, 0, 0.05);
      text-align: center;
    }

    .brand-logo {
      width: 80px;
      height: 80px;
      border-radius: 50%;
      object-fit: cover;
      margin-bottom: 1.5rem;
      border: 2px solid var(--border-color);
    }

    .qr-container {
      background: #fff;
      padding: 1rem;
      border-radius: 8px;
      display: inline-block;
      margin-bottom: 1.5rem;
      border: 1px solid var(--border-color);
    }

    .form-control-minimal {
      background: transparent;
      border: 1px solid var(--border-color);
      border-radius: 8px;
      padding: 0.75rem 1rem;
      width: 100%;
      color: var(--text-main);
      margin-bottom: 1rem;
      transition: border-color 0.2s;
      text-align: center;
      letter-spacing: 2px;
      font-size: 1.2rem;
    }

    .form-control-minimal:focus {
      outline: none;
      border-color: var(--text-main);
    }

    .btn-primary-minimal {
      background-color: var(--text-main);
      color: var(--bg-body);
      border: none;
      padding: 0.75rem;
      border-radius: 8px;
      font-weight: 600;
      cursor: pointer;
      width: 100%;
      transition: opacity 0.2s;
    }

    .btn-primary-minimal:hover {
      opacity: 0.9;
    }

    .alert-minimal {
      padding: 0.75rem;
      margin-bottom: 1rem;
      border: 1px solid #dc3545;
      background: rgba(220, 53, 69, 0.05);
      color: #dc3545;
      border-radius: 8px;
      font-size: 0.9rem;
    }

    .text-xs {
      font-size: 0.85rem;
      color: var(--text-muted);
    }

    .theme-toggle {
      position: absolute;
      top: 1rem;
      right: 1rem;
      cursor: pointer;
      font-size: 1.5rem;
      user-select: none;
    }
  </style>
</head>

<body>
  <div class="theme-toggle" onclick="toggleTheme()">☀️</div>
  <div class="login-card">
    <h3 class="mb-3">Setup 2FA</h3>
    <p class="mb-3" style="color: var(--text-muted); font-size: 0.95rem;">Scan the QR code with your authenticator app.</p>

    <div class="qr-container">
      <img id="qr-code" src="<?php echo htmlspecialchars($qrImg); ?>" alt="QR Code" width="220" height="220">
    </div>

    <div class="mb-4">
      <p class="text-xs mb-1">Or enter manual key:</p>
      <code style="background: var(--highlight); padding: 4px 8px; border-radius: 4px; display:block; word-break:break-all;"><?php echo htmlspecialchars($secret); ?></code>
    </div>

    <?php if (isset($error)): ?>
      <div class="alert-minimal"><?= htmlspecialchars($error) ?></div>
    <?php endif; ?>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
      <div class="mb-3">
        <input type="text" inputmode="numeric" pattern="[0-9]*" maxlength="6" class="form-control-minimal" name="code" placeholder="Enter 6-digit code" required autocomplete="off">
      </div>
      <button type="submit" class="btn-primary-minimal">Activate & Login</button>
    </form>
  </div>

  <script>
    function toggleTheme() {
      const body = document.body;
      const currentTheme = body.getAttribute('data-theme');
      const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
      body.setAttribute('data-theme', newTheme);
      localStorage.setItem('theme', newTheme);
      document.querySelector('.theme-toggle').textContent = newTheme === 'dark' ? '☀️' : '🌙';
    }
    const savedTheme = localStorage.getItem('theme') || 'dark';
    document.body.setAttribute('data-theme', savedTheme);
    document.querySelector('.theme-toggle').textContent = savedTheme === 'dark' ? '☀️' : '🌙';
  </script>
</body>

</html>