<?php
require_once 'session_setup.php';

use MongoDB\Client;
use MongoDB\BSON\UTCDateTime;

try {
  $client = getMongoClient();
  $mydatabase = $_ENV['MONGODB_DATABASE'] ?? getenv('MONGODB_DATABASE');
  $collection = $client->selectCollection($mydatabase, 'users');
  $authTokens = $client->selectCollection($mydatabase, 'auth_tokens');
  $loginAttempts = $client->selectCollection($mydatabase, 'login_attempts');
} catch (Exception $e) {
  $error = "Service temporarily unavailable.";
}

//session Hijacking prevention 
if (isset($_SESSION['last_ua']) && $_SESSION['last_ua'] !== ($_SERVER['HTTP_USER_AGENT'] ?? '')) {
  session_unset();
  session_destroy();
  session_start();
  session_regenerate_id(true);
}
$_SESSION['last_ua'] = $_SERVER['HTTP_USER_AGENT'] ?? '';

//clean up any stale authentication sessions on load to prevent leaks
// but don't kick out an already authenticated user unless ?logout=1 is present
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
  //first safely check if the user is already authenticated
  $alreadyLogged = false;
  if (isset($_SESSION['type']) && $_SESSION['type'] === 'dashboard' && !empty($_SESSION['user_id'])) {
    $alreadyLogged = true;
  } elseif (!empty($_COOKIE['AUTH_TOKEN'])) {
    try {
      //verify token in DB before assuming logged in
      $tokenHash = hash('sha256', $_COOKIE['AUTH_TOKEN']);
      $tokenDoc = $authTokens->findOne([
        'token_hash' => $tokenHash,
        'session_type' => 'dashboard',
        'expires_at' => ['$gt' => new UTCDateTime()]
      ]);
      if ($tokenDoc) {
        //good token
        $alreadyLogged = true;
      }
    } catch (Exception $e) {
    }
  }

  if ($alreadyLogged && empty($_GET['logout'])) {
    header('Location: dashboard.php');
    exit;
  }

  if (!empty($_GET['logout']) || !$alreadyLogged) {
    //if user has an auth token, delete it from DB since they are on login page logging out
    if (!empty($_COOKIE['AUTH_TOKEN'])) {
      try {
        $tokenHash = hash('sha256', $_COOKIE['AUTH_TOKEN']);
        $authTokens->deleteOne(['token_hash' => $tokenHash]);
      } catch (Exception $e) { /* silent fail */
      }

      //remove the cookie
      setcookie('AUTH_TOKEN', '', [
        'expires' => time() - 3600,
        'path' => '/',
        'domain' => '',
        'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'httponly' => true,
        'samesite' => 'Lax'
      ]);
    }

    clearAuthSession();
    session_unset();
    session_destroy();
    session_start();
    session_regenerate_id(true);
  }
}

if (empty($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

//token Cleanup Routine (Runs on load to keep DB clean)
try {
  if (isset($authTokens)) {
    $authTokens->deleteMany(['expires_at' => ['$lt' => new UTCDateTime()]]);
  }
} catch (Exception $e) { /* silent fail */
}

//security Headers (already set in session_setup mostly, but add specific ones for login page if needed)
if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
  header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
}
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://www.google.com https://www.gstatic.com; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; img-src 'self' data: https: blob:; connect-src 'self' https:; frame-src https://www.google.com; font-src 'self' https://fonts.gstatic.com;");
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');

if ($_SERVER["REQUEST_METHOD"] === 'POST') {
  //CSRF Check
  if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
    $error = 'Invalid CSRF token.';
  } else {
    $email = filter_var($_POST['email'] ?? '', FILTER_SANITIZE_EMAIL);
    $password = $_POST['password'] ?? '';
    $ipAddress = $_SERVER['REMOTE_ADDR'] ?? '';

    // Check rate limiting
    if (isset($loginAttempts)) {
      $timeLimit = new UTCDateTime((time() - 900) * 1000); // 15 mins ago
      $attempts = $loginAttempts->countDocuments([
          'ip' => $ipAddress,
          'email' => strtolower($email),
          'timestamp' => ['$gt' => $timeLimit]
      ]);

      if ($attempts >= 5) {
          http_response_code(429);
          $error = "Too many failed login attempts. Please try again in 15 minutes.";
      }
    }

    if (empty($error)) {
        //Recaptcha Verification
        $recaptchakey = $_ENV['RECAPTCHA_SECRET_KEY'] ?? getenv('RECAPTCHA_SECRET_KEY');
    $recaptchaResponse = $_POST['g-recaptcha-response'] ?? '';
    $verifyUrl = "https://www.google.com/recaptcha/api/siteverify";
    $data = [
      'secret' => $recaptchakey,
      'response' => $recaptchaResponse,
      'remoteip' => $_SERVER['REMOTE_ADDR']
    ];
    $options = [
      "http" => [
        "header"  => "Content-type: application/x-www-form-urlencoded\r\n",
        "method"  => "POST",
        "content" => http_build_query($data)
      ]
    ];
    $context  = stream_context_create($options);
    $verify = @file_get_contents($verifyUrl, false, $context);
    $captchaSuccess = $verify ? json_decode($verify) : null;

    if (!$captchaSuccess || empty($captchaSuccess->success)) {
      $error = 'Recaptcha verification failed.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
      $error = "Invalid email address.";
    } elseif (isset($collection) && $collection->countDocuments([]) > 1) {
      //security Protocol: Immediate Lockdown
      $collection->updateMany([], ['$set' => ['is_locked' => true]]);

      $error = "System Security Breach: Multiple accounts detected. All access has been revoked and accounts locked.";
      logDevEvent('security_breach_lockdown', 'fail', ['reason' => 'multi_user_violation', 'action' => 'global_lockout']);
    } else {
      $user = $collection->findOne(['email' => strtolower($email)]);

      if (!$user || !password_verify($password, $user['password'])) {
        $error = "Invalid credentials.";
        logDevEvent('login_failed', 'fail', ['email' => $email]);
        if (isset($loginAttempts)) {
            $loginAttempts->insertOne([
                'ip' => $ipAddress,
                'email' => strtolower($email),
                'timestamp' => new UTCDateTime()
            ]);
        }
      } else {
        if (!empty($user['is_deleted'])) {
          $error = "Account deleted.";
        } elseif (!empty($user['is_locked'])) {
          $error = "Account locked.";
        } elseif (empty($user['is_verified'])) {
          $_SESSION['pending_verification'] = true;
          $_SESSION['user_email'] = $email;
          header('Location: request-another-email');
          exit;
        } else {
          //success path
          session_regenerate_id(true);
          unset($_SESSION['error'], $_SESSION['pending_verification']);

          if (isset($loginAttempts)) {
              $loginAttempts->deleteMany([
                  'ip' => $ipAddress,
                  'email' => strtolower($email)
              ]);
          }

          // Check if user has 2FA enabled
          if (empty($user['twofa_secret'])) {
            //optional 2FA: If not set up, just log them in directly
            $_SESSION['user_id'] = (string)$user['_id'];
            $_SESSION['username'] = $user['username'] ?? '';
            $_SESSION['email'] = $user['email'] ?? '';
            $_SESSION['type'] = 'dashboard';

            if (!empty($user['je_wewe_ni_admin'])) {
              $_SESSION['je_wewe_ni_admin'] = true;
              $_SESSION['role'] = 'admin';
            }
            
            //create long-lived db token
            try {
              $longLivedToken = bin2hex(random_bytes(64));
              $tokenHash = hash('sha256', $longLivedToken);
              $expiresAt = new UTCDateTime((time() + 7200) * 1000); // 2 hours
              
              $authTokens->insertOne([
                'user_id' => $user['_id'],
                'token_hash' => $tokenHash,
                'session_type' => 'dashboard',
                'created_at' => new UTCDateTime(),
                'expires_at' => $expiresAt,
                'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? '',
                'ip_address' => $_SERVER['REMOTE_ADDR'] ?? ''
              ]);

              setcookie('AUTH_TOKEN', $longLivedToken, [
                'expires' => time() + 7200,
                'path' => '/',
                'domain' => '',
                'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
                'httponly' => true,
                'samesite' => 'Strict'
              ]);
            } catch (Exception $e) {}

            header('Location: dashboard');
            exit;
          } else {
            //else redirect to verify 2fa
            $_SESSION['2fa_id'] = (string)$user['_id'];
            $_SESSION['2fa_email'] = $email;
            header('Location: 2fa-verify');
            exit;
          }
        }
      }
    }
    }
  }
}
?>
<!DOCTYPE html>
<html lang="en">

<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Login - Manasess.Space</title>
  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link rel="shortcut icon" href="images/company_logo.jpeg" type="image/x-icon">
  <script src="https://www.google.com/recaptcha/api.js" async defer></script>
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
    }

    .brand-header {
      text-align: center;
      margin-bottom: 2rem;
    }

    .brand-logo {
      width: 80px;
      height: 80px;
      border-radius: 50%;
      object-fit: cover;
      margin-bottom: 1rem;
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
      text-align: center;
    }
    
    .alert-success {
      border: 1px solid #198754;
      background: rgba(25, 135, 84, 0.05);
      color: #198754;
      padding: 0.75rem;
      margin-bottom: 1rem;
      border-radius: 8px;
      font-size: 0.9rem;
      text-align: center;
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
    <div class="brand-header">
      <img src="images/company_logo.jpeg" alt="Logo" class="brand-logo">
      <h3>Admin Access</h3>
      <p style="color: var(--text-muted); font-size: 0.9rem;">Secure Authentication Required</p>
    </div>

    <?php if (isset($error)): ?>
      <div class="alert-minimal"><?= htmlspecialchars($error) ?></div>
    <?php elseif (isset($_GET['setup_success'])): ?>
      <div class="alert-success">2FA setup successful. Please login again.</div>
    <?php endif; ?>
   

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">

      <div class="mb-3">
        <input type="email" name="email" class="form-control-minimal" placeholder="Email Address" required autofocus>
      </div>

      <div class="mb-3">
        <input type="password" name="password" class="form-control-minimal" placeholder="Password" required>
      </div>

      <div class="mb-3 d-flex justify-content-center">
        <div class="g-recaptcha" data-sitekey="<?= $_ENV['RECAPTCHA_SITE_KEY'] ?? getenv('RECAPTCHA_SITE_KEY') ?>" data-theme="dark"></div>
      </div>

      <button type="submit" class="btn-primary-minimal">Authenticate</button>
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