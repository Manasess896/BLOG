<?php
require_once 'session_setup.php';

use OTPHP\TOTP;
use MongoDB\Client;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

if (empty($_SESSION['2fa_id']) || empty($_SESSION['2fa_email'])) {
  header('Location: login');
  exit;
}

if (isset($_SESSION['last_ua']) && $_SESSION['last_ua'] !== ($_SERVER['HTTP_USER_AGENT'] ?? '')) {
  session_unset();
  session_destroy();
  session_start();
  header('Location: login'); //force re-login if session hijacking suspected
  exit;
}

//CSRF token generate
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
//check if 2fa id exsist in DB
$user = $collection->findOne(['_id' => new ObjectId($_SESSION['2fa_id'])]);
if (!$user) {
  session_unset();
  header('Location: login');
  exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  if (empty($_SESSION['csrf_token']) || !isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
    $error = 'Invalid CSRF token.';
  } else {
    $code = trim($_POST['code'] ?? '');
    $totp = TOTP::create($user['twofa_secret']);
    if ($code !== '' && $totp->verify($code)) {
      session_regenerate_id(true);

      //create valid session and auth token for dashboard access
      $_SESSION['user_id'] = (string)$user['_id'];
      $_SESSION['username'] = $user['username'] ?? '';
      $_SESSION['email'] = $user['email'] ?? '';
      $_SESSION['type'] = 'dashboard';

      if (!empty($user['je_wewe_ni_admin'])) {
        $_SESSION['je_wewe_ni_admin'] = true;
        $_SESSION['role'] = 'admin';
      }

      //create or refresh long-lived auth token for dashboard access
      try {
        $db = getAdminDb();
        $authTokens = $db->selectCollection('auth_tokens');

        //ensure old dashboard tokens for this user are cleaned up
        $authTokens->deleteMany([
          'user_id' => $user['_id'],
          'session_type' => 'dashboard',
        ]);

        $tokenLifetime = isset($_ENV['AUTH_TOKEN_LIFETIME']) ? (int)$_ENV['AUTH_TOKEN_LIFETIME'] : 7200; // default 2 hours
        if ($tokenLifetime <= 0) {
          $tokenLifetime = 7200;
        }
        $expiry = time() + $tokenLifetime;

        $authToken = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $authToken);

        $authTokens->insertOne([
          'token_hash'   => $tokenHash,
          'user_id'      => $user['_id'],
          'session_type' => 'dashboard',
          'created_at'   => new UTCDateTime(),
          'last_used'    => new UTCDateTime(),
          'expires_at'   => new UTCDateTime($expiry * 1000),
          'ip_address'   => $_SERVER['REMOTE_ADDR'] ?? null,
          'user_agent'   => $_SERVER['HTTP_USER_AGENT'] ?? null,
        ]);

        setcookie('AUTH_TOKEN', $authToken, [
          'expires'  => $expiry,
          'path'     => '/',
          'domain'   => '',
          'secure'   => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
          'httponly' => true,
          'samesite' => 'Strict',
        ]);
      } catch (Exception $e) {
        //If token creation fails, fall back to session-only auth but do not block login
        logDevEvent('auth_token_issue', 'fail', ['reason' => 'token_create_failed', 'message' => $e->getMessage()]);
      }

      //cleanup temp 2FA session vars
      unset($_SESSION['2fa_id'], $_SESSION['2fa_email'], $_SESSION['pending_2fa_user_id']);

      //redirect to dashboard
      header('Location: dashboard');
      exit;
    } else {
      $error = 'Invalid authentication code.';
      logDevEvent('2fa_verify_fail', 'fail', ['email' => $user['email']]);
    }
  }
}
?>
<!DOCTYPE html>
<html lang="en">

<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>2FA Verification - Manasess.Space</title>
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
      max-width: 400px;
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
    <img src="../images/company_logo.jpeg" alt="Logo" class="brand-logo">
    <h3 class="mb-4">Two-Factor Authentication</h3>
    <p class="mb-4" style="color: var(--text-muted);">Enter the 6-digit code from your authenticator app.</p>

    <?php if (isset($error)): ?>
      <div class="alert-minimal"><?= htmlspecialchars($error) ?></div>
    <?php endif; ?>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">

      <div class="mb-3">
        <input type="text" inputmode="numeric" pattern="[0-9]*" maxlength="6" class="form-control-minimal" name="code" placeholder="000000" required autofocus autocomplete="one-time-code">
      </div>

      <button type="submit" class="btn-primary-minimal">Verify</button>
      <a href="login" class="d-block mt-3" style="color: var(--text-muted); text-decoration: none; font-size: 0.9rem;">Back to Login</a>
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