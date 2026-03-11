<?php

$cookieParams = session_get_cookie_params();
session_set_cookie_params([
  'lifetime' => 0,
  'path' => $cookieParams['path'] ?? '/',
  'domain' => $cookieParams['domain'] ?? '',
  'secure' => isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
  'httponly' => true,
  'samesite' => 'Lax'
]);
session_start();

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ||
  (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');

if (!$isHttps) {
  $httpsUrl = 'https://' . ($_SERVER['HTTP_HOST'] ?? '') . ($_SERVER['REQUEST_URI'] ?? '/');
  header('Location: ' . $httpsUrl, true, 301);
  exit;
}
header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');

header("Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.jsdelivr.net https://www.google.com https://www.gstatic.com https://cdn.jsdelivr.net/npm 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; img-src 'self' data: https: blob:; connect-src 'self' https:; frame-src https://www.google.com; frame-ancestors 'self'; font-src 'self' https://fonts.gstatic.com;");
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: strict-origin-when-cross-origin');
require_once 'vendor/autoload.php';
$dotenv = Dotenv\Dotenv::createImmutable(__DIR__);
$dotenv->safeLoad();

use MongoDB\Client;

try {
  $url = $_ENV['MONGODB_URI'] ?? getenv('MONGODB_URI');
  $mydatabase = $_ENV['MONGODB_DATABASE'] ?? getenv('MONGODB_DATABASE');
  $client = new Client($url);
  $collection = $client->selectCollection($mydatabase, 'contacts');
  $dev_logs = $client->selectCollection($mydatabase, 'dev-logs');
} catch (\Exception $e) {
  error_log('MongoDB connection failed: ' . $e->getMessage());
  if ((isset($_SERVER['HTTP_ACCEPT']) && strpos($_SERVER['HTTP_ACCEPT'], 'application/json') !== false) ||
    (!empty($_SERVER['HTTP_X_REQUESTED_WITH']) && strtolower($_SERVER['HTTP_X_REQUESTED_WITH']) === 'xmlhttprequest')
  ) {
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Failed to connect to the database.']);
    exit;
  }
  die('Failed to connect to the database. Please contact the developer.');
}

if (empty($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$isAjax = !empty($_SERVER['HTTP_X_REQUESTED_WITH']) && strtolower($_SERVER['HTTP_X_REQUESTED_WITH']) === 'xmlhttprequest';

function jsonResponse($statusCode, $payload)
{
  http_response_code($statusCode);
  header('Content-Type: application/json; charset=utf-8');
  echo json_encode($payload, JSON_UNESCAPED_UNICODE);
  exit;
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

  $recaptchakey = $_ENV['RECAPTCHA_SECRET_KEY'] ?? getenv('RECAPTCHA_SECRET_KEY');
  $recaptchaResponse = $_POST['g-recaptcha-response'] ?? '';
  $verifyUrl = "https://www.google.com/recaptcha/api/siteverify";
  $postData = http_build_query([
    'secret' => $recaptchakey,
    'response' => $recaptchaResponse,
    'remoteip' => $_SERVER['REMOTE_ADDR'] ?? ''
  ]);
  $ch = curl_init($verifyUrl);
  curl_setopt($ch, CURLOPT_POST, true);
  curl_setopt($ch, CURLOPT_POSTFIELDS, $postData);
  curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
  curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
  curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
  $verify = curl_exec($ch);
  $curlErr = curl_error($ch);
  // curl_close is no longer required in PHP 8.0+
  if ($verify === false) {
    $captchaSuccess = (object)['success' => false];
  } else {
    $captchaSuccess = json_decode($verify);
  }

  if (!empty($captchaSuccess->success)) {

    if (!isset($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
      if ($isAjax) {
        jsonResponse(403, ['success' => false, 'message' => 'CSRF token validation failed']);
      }
      die('CSRF token validation failed');
    }
    function clean_input($data)
    {
      return htmlspecialchars(strip_tags(trim($data)), ENT_QUOTES, 'UTF-8');
    }

    $name = clean_input($_POST['name'] ?? '');
    $email = clean_input($_POST['email'] ?? '');
    $subject = clean_input($_POST['subject'] ?? '');
    $message = clean_input($_POST['message'] ?? '');
    $consent = isset($_POST['consent']);
    $ip = $_SERVER['REMOTE_ADDR'] ?? ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '');
    $error = '';

    if (empty($name) || empty($email) || empty($subject) || empty($message)) {
      $error = 'All fields are required.';
    } elseif (!$consent) {
      $error = 'You must agree to the privacy policy.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
      $error = 'Invalid email address.';
    } elseif (strlen($message) > 1000) {
      $error = 'Message is too long (maximum 1000 characters).';
    } elseif (strlen($subject) > 100) {
      $error = 'Subject is too long (maximum 100 characters).';
    } elseif (strlen($name) > 100) {
      $error = 'Name is too long (maximum 100 characters).';
    }

    //log validation error
    if (!empty($error)) {
      try {
        $dev_logs->insertOne([
          'event' => 'contact_form_validation_error',
          'details' => "Validation failed: $error",
          'email' => $email ?? null,
          'ip_address' => $ip,
          'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown',
          'timestamp' => new MongoDB\BSON\UTCDateTime()
        ]);
      } catch (\Exception $e) {
      }
    }

    if (empty($error)) {
      try {
        //simple rate limit: max 5 submissions per IP per hour
        $oneHourAgo = new MongoDB\BSON\UTCDateTime((time() - 3600) * 1000);
        $recentCount = $collection->countDocuments(['ip' => $ip, 'created_at' => ['$gte' => $oneHourAgo]]);
        if ($recentCount >= 10) {
          throw new \Exception('Too many submissions from this IP. Please try again later.');
        }

        $collection->insertOne([
          'name' => $name,
          'email' => strtolower($email),
          'subject' => $subject,
          'message' => $message,
          'ip' => $ip,
          'created_at' => new MongoDB\BSON\UTCDateTime()
        ]);
        try {
          $dev_logs->insertOne([
            'event' => 'contact_form_success',
            'details' => "Contact form submitted by " . strtolower($email),
            'email' => strtolower($email),
            'ip_address' => $ip,
            'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown',
            'timestamp' => new MongoDB\BSON\UTCDateTime()
          ]);
        } catch (\Exception $e) {
          error_log('Failed to write dev log: ' . $e->getMessage());
        }

        try {
          $apiKey = $_ENV['BREVO_API_KEY'] ?? getenv('BREVO_API_KEY');
          $mailFromAddress = $_ENV['MAIL_FROM_ADDRESS'] ?? getenv('MAIL_FROM_ADDRESS');
          $mailFromName = $_ENV['MAIL_FROM_NAME'] ?? getenv('MAIL_FROM_NAME') ;

          $data = [
            "sender" => [
              "name" => $mailFromName,
              "email" => $mailFromAddress
            ],
            "to" => [
              [
                "email" => $email,
                "name" => $name
              ]
            ],
            "subject" => 'Thank you for contacting us',
            "htmlContent" => "<p>Hi {$name},</p>
                                <p>Thank you for your message. We have received it and will get back to you shortly.</p>
                                <p><b>Your Subject:</b> {$subject}</p>
                                <p><b>Your Message:</b></p>
                                <p>{$message}</p>
                                <br>
                                <p>Best regards,</p>
                                <p>Manases Kamau</p>"
          ];

          $ch = curl_init("https://api.brevo.com/v3/smtp/email");

          curl_setopt($ch, CURLOPT_HTTPHEADER, [
            "api-key: $apiKey",
            "Content-Type: application/json",
            "Accept: application/json"
          ]);

          curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
          curl_setopt($ch, CURLOPT_POST, true);
          curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));

          $response = curl_exec($ch);
          $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);

          if (curl_errno($ch)) {
            throw new Exception('Curl error: ' . curl_error($ch));
          }

      

          if ($httpCode >= 200 && $httpCode < 300) {
            $success = 'Message sent successfully!';
          } else {
            //log the error response from Brevo
            error_log("Brevo API Error: " . $response);
            throw new Exception('Failed to send email via Brevo API.');
          }
        } catch (Exception $e) {
          $error = 'Message was saved, but failed to send a confirmation email.';
          //log the actual error for debugging
          error_log("Email sending error: " . $e->getMessage());
        }
      } catch (Exception $e) {
        $error = $e->getMessage() ?: 'Failed to send message. Please try again later.';
        try {
          $dev_logs->insertOne([
            'event' => 'contact_form_exception',
            'details' => "Exception: " . $error,
            'email' => $email ?? null,
            'ip_address' => $ip,
            'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown',
            'timestamp' => new MongoDB\BSON\UTCDateTime()
          ]);
        } catch (\Exception $ex) {
        }
      }
    }
  } else {
    $error = 'reCAPTCHA verification failed. Please try again.';
    try {
      $dev_logs->insertOne([
        'event' => 'contact_recaptcha_failed',
        'details' => 'reCAPTCHA verification failed',
        'ip_address' => $_SERVER['REMOTE_ADDR'] ?? 'Unknown',
        'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown',
        'timestamp' => new MongoDB\BSON\UTCDateTime()
      ]);
    } catch (\Exception $ex) {
    }
  }

  if (isset($isAjax) && $isAjax) {
    if (!empty($error)) {
      jsonResponse(400, ['success' => false, 'message' => $error]);
    }
    jsonResponse(200, ['success' => true, 'message' => $success ?? 'Your message has been received we will get back to you shortly  ']);
  }
}

//get theme preference
$theme = isset($_COOKIE['theme']) ? htmlspecialchars($_COOKIE['theme'], ENT_QUOTES, 'UTF-8') : 'dark';
if (!in_array($theme, ['dark', 'light'])) {
  $theme = 'dark';
}
?>
<!DOCTYPE html>
<html lang="en" data-bs-theme="<?= $theme ?>">

<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  

  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <!-- <link rel="shortcut icon" href="images/logo.jpeg" type="image/x-icon"> -->
  <link href="https://cdn.jsdelivr.net/npm/@sweetalert2/theme-dark@4/dark.css" rel="stylesheet">
  <!-- <link href="styles.css" rel="stylesheet"> -->
  <style>
    .contact-container {
      max-width: 800px;
      margin: 3rem auto;
      padding: 0 15px;
    }
    .contact-card {
      border-radius: 15px;
      padding: 2rem 1.5rem;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.1);
      background-color: var(--bs-body-bg);
      border: 1px solid var(--bs-border-color-translucent);
    }
    html[data-bs-theme="dark"] .contact-card {
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.5);
    }
    @media (min-width: 768px) {
      .contact-container {
        padding: 0 2rem;
      }
      .contact-card {
        padding: 3rem 2.5rem;
      }
    }
    .back-link {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      text-decoration: none;
      font-weight: 500;
      margin-bottom: 1.5rem;
      color: var(--bs-primary);
    }
    .contact-header {
      text-align: center;
      margin-bottom: 2.5rem;
    }
    .g-recaptcha {
      display: flex;
      justify-content: center;
      margin: 1.5rem 0;
    }
  </style>
</head>

<body class="<?= $theme ?>-mode">
  <nav class="navbar navbar-expand-lg navbar-dark">
    <div class="container">
     
      </a>
      <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav">
        <span class="navbar-toggler-icon"></span>
      </button>
      <div class="collapse navbar-collapse" id="navbarNav">
        <ul class="navbar-nav ms-auto">
          <li class="nav-item">
            <a class="nav-link" href="home">
              <i class="fas fa-home me-1"></i> Home
            </a>
          </li>
          <li class="nav-item">
            <a class="nav-link active" href="contact-us">
              <i class="fas fa-envelope me-1"></i> Contact
            </a>
          </li>
        </ul>
      </div>
    </div>
  </nav>

  <!-- Contact Form -->
  <div class="contact-container">
    <a href="home" class="back-link">
      <i class="fas fa-arrow-left"></i>
      <span>Back to Home</span>
    </a>

    <div class="contact-card">
      <div class="contact-header">
        <h1><i class="fas fa-paper-plane me-2"></i>Get In Touch</h1>
        <p>We'd love to hear from you! Send us a message and we'll respond as soon as possible.</p>
      </div>

      <form id="contactForm" action="contact-us" method="POST">
        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">

        <div class="mb-3">
          <label for="name" class="form-label">Your Name</label>
          <input type="text" class="form-control" id="name" name="name" placeholder="John Doe" required maxlength="100">
        </div>

        <div class="mb-3">
          <label for="email" class="form-label">Email Address</label>
          <input type="email" class="form-control" id="email" name="email" placeholder="john@example.com" required>
        </div>

        <div class="mb-3">
          <label for="subject" class="form-label">Subject</label>
          <input type="text" class="form-control" id="subject" name="subject" placeholder="How can we help?" required maxlength="100">
        </div>

        <div class="mb-3">
          <label for="message" class="form-label">Message</label>
          <textarea class="form-control" id="message" name="message" rows="5" placeholder="Tell us what's on your mind..." required maxlength="1000"></textarea>
          <small class="text-muted" id="charCount">0 / 1000 characters</small>
        </div>

        <div class="g-recaptcha" data-sitekey="<?= $_ENV['RECAPTCHA_SITE_KEY'] ?? getenv('RECAPTCHA_SITE_KEY') ?>"></div>

        <div class="form-check">
          <input type="checkbox" class="form-check-input" name="consent" id="consent" required>
          <label for="consent" class="form-check-label">
            I agree to the privacy policy and consent to my information being stored for contact purposes.
          </label>
        </div>

        <button type="submit" class="btn btn-primary" id="submitBtn">
          <i class="fas fa-paper-plane me-2"></i>
          <span id="btnText">Send Message</span>
          <span id="btnSpinner" class="spinner-border spinner-border-sm d-none ms-2" role="status" aria-hidden="true"></span>
        </button>
      </form>
    </div>
  </div>
  <a href="https://manases.space/" target="_blank" style="position: fixed; bottom: 10px; right: 10px; display: flex; align-items: center; background: white; padding: 5px 10px; border-radius: 5px; box-shadow: 0 2px 5px hsla(0, 0%, 0%, 0.20); text-decoration: none; color: #333; z-index: 9999; font-size: 12px; font-weight: bold; border: 1px solid #ddd;">
    website by manases
  </a>
  <script src="https://www.google.com/recaptcha/api.js" async defer></script>
  <script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>
  <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>

  <script>
    //character counter for message field
    document.addEventListener('DOMContentLoaded', function() {
      const messageField = document.getElementById('message');
      const charCount = document.getElementById('charCount');

      if (messageField && charCount) {
        messageField.addEventListener('input', function() {
          const count = this.value.length;
          charCount.textContent = `${count} / 1000 characters`;
          if (count > 900) {
            charCount.style.color = '#dc3545';
          } else {
            charCount.style.color = '#888';
          }
        });
      }

      //handle form submission
      const form = document.getElementById('contactForm');
      const submitBtn = document.getElementById('submitBtn');
      const btnText = document.getElementById('btnText');
      const btnSpinner = document.getElementById('btnSpinner');

      if (!form) return;

      form.addEventListener('submit', async function(e) {
        e.preventDefault();

        //validate reCAPTCHA
        if (typeof grecaptcha !== 'undefined') {
          const recaptchaResponse = grecaptcha.getResponse();
          if (!recaptchaResponse) {
            Swal.fire({
              icon: 'warning',
              title: 'Verification Required',
              text: 'Please complete the reCAPTCHA verification',
              background: document.body.classList.contains('dark-mode') ? '#1a1a1a' : '#fff',
              color: document.body.classList.contains('dark-mode') ? '#fff' : '#333',
              confirmButtonColor: '#01b4e4'
            });
            return;
          }
        }

        //disable button and show spinner
        submitBtn.disabled = true;
        btnText.textContent = 'Sending...';
        btnSpinner.classList.remove('d-none');

        const formData = new FormData(form);

        try {
          const response = await fetch(form.action, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'X-Requested-With': 'XMLHttpRequest'
            },
            body: formData
          });

          const json = await response.json();

          if (json && json.success) {
            await Swal.fire({
              icon: 'success',
              title: 'Message Sent!',
              text: json.message || 'Thank you for contacting us. We\'ll get back to you soon!',
              background: document.body.classList.contains('dark-mode') ? '#1a1a1a' : '#fff',
              color: document.body.classList.contains('dark-mode') ? '#fff' : '#333',
              confirmButtonColor: '#01b4e4'
            });
            form.reset();
            charCount.textContent = '0 / 1000 characters';
            if (typeof grecaptcha !== 'undefined') grecaptcha.reset();
          } else {
            await Swal.fire({
              icon: 'error',
              title: 'Error',
              text: (json && json.message) ? json.message : 'Failed to send message. Please try again.',
              background: document.body.classList.contains('dark-mode') ? '#1a1a1a' : '#fff',
              color: document.body.classList.contains('dark-mode') ? '#fff' : '#333',
              confirmButtonColor: '#01b4e4'
            });
            if (typeof grecaptcha !== 'undefined') grecaptcha.reset();
          }
        } catch (err) {
          await Swal.fire({
            icon: 'error',
            title: 'Error',
            text: 'An unexpected error occurred. Please try again.',
            background: document.body.classList.contains('dark-mode') ? '#1a1a1a' : '#fff',
            color: document.body.classList.contains('dark-mode') ? '#fff' : '#333',
            confirmButtonColor: '#01b4e4'
          });
          if (typeof grecaptcha !== 'undefined') grecaptcha.reset();
        } finally {
          submitBtn.disabled = false;
          btnText.textContent = 'Send Message';
          btnSpinner.classList.add('d-none');
        }
      });
    });

    //Show error/success from server side 
    <?php if (isset($error)): ?>
      Swal.fire({
        icon: 'error',
        title: 'Oops...',
        text: '<?= addslashes($error) ?>',
        background: document.body.classList.contains('dark-mode') ? '#1a1a1a' : '#fff',
        color: document.body.classList.contains('dark-mode') ? '#fff' : '#333',
        confirmButtonColor: '#01b4e4'
      });
    <?php elseif (isset($success)): ?>
      Swal.fire({
        icon: 'success',
        title: 'Success!',
        text: '<?= addslashes($success) ?>',
        background: document.body.classList.contains('dark-mode') ? '#1a1a1a' : '#fff',
        color: document.body.classList.contains('dark-mode') ? '#fff' : '#333',
        confirmButtonColor: '#01b4e4'
      });
    <?php endif; ?>
  </script>
</body>

</html>