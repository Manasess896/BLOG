<?php
//secure session settings for admin panel
$sessionTimeout = 7200; // 2 hours

$isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';

session_set_cookie_params([
  'lifetime' => 0, 
  'path' => '/',
  'domain' => '',
  'secure' => $isHttps,
  'httponly' => true,
  'samesite' => 'Strict'
]);

ini_set('session.gc_maxlifetime', (string)$sessionTimeout);
ini_set('session.use_strict_mode', '1');
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_secure', $isHttps ? '1' : '0');

if (session_status() === PHP_SESSION_NONE) {
  session_start();
}

// Check session expiration
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity'] > $sessionTimeout)) {
    session_unset();
    session_destroy();
    session_start();
}
$_SESSION['last_activity'] = time();

if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} else if (time() - $_SESSION['created_at'] > 1800) {
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

$current_ua = $_SERVER['HTTP_USER_AGENT'] ?? 'unknown';
$current_ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';

if (isset($_SESSION['user_agent']) && $_SESSION['user_agent'] !== $current_ua) {
    session_unset();
    session_destroy();
    session_start();
}
$_SESSION['user_agent'] = $current_ua;

if (isset($_SESSION['user_ip']) && $_SESSION['user_ip'] !== $current_ip) {
    session_unset();
    session_destroy();
    session_start();
}
$_SESSION['user_ip'] = $current_ip;

//prevent direct browser access to logic files
if (basename($_SERVER['SCRIPT_FILENAME']) === basename(__FILE__)) {
    header("HTTP/1.0 404 Not Found");
    if (file_exists(__DIR__ . '/../404.php')) {
        include __DIR__ . '/../404.php';
    }
    exit;
}

require_once __DIR__ . '/../vendor/autoload.php';

use Dotenv\Dotenv;
use MongoDB\Client;
use MongoDB\BSON\UTCDateTime;

//load env
$dotenv_path = __DIR__ . '/../';
if (file_exists($dotenv_path . '.env')) {
    $dotenv = Dotenv::createImmutable($dotenv_path);
    $dotenv->safeLoad();
}

// Common Database Connection Helper
function getMongoClient()
{
  $url = $_ENV['MONGODB_URI'] ?? getenv('MONGODB_URI');
  return new Client($url);
}

function getAdminDb()
{
  $client = getMongoClient();
  $dbName = $_ENV['MONGODB_DATABASE'] ?? getenv('MONGODB_DATABASE');
  return $client->selectDatabase($dbName);
}

function logDevEvent($event, $status, $details = [])
{
  try {
    $db = getAdminDb();
    $collection = $db->selectCollection('dev-logs');
    $collection->insertOne([
      'event' => $event,
      'status' => $status,
      'details' => $details,
      'timestamp' => new UTCDateTime(),
      'ip_address' => $_SERVER['REMOTE_ADDR'] ?? 'unknown',
      'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'unknown'
    ]);

    //also log failed logins to separate collection for banning if needed
    if ($status === 'fail' && $event === 'login_failed') {
      
    }
  } catch (Exception $e) {
    //silent fail for logs
  }
}

//session Cleanup Helper
function clearAuthSession()
{
  $keys = [
    'pending_verification',
    'user_email',
    'error',
    '2fa_id',
    '2fa_email',
    'pending_2fa_user_id',
    'pending_2fa_is_admin',
    '2fa_requires_setup',
    '2fa_user_id',
    'twofa_setup_secret',
    'twofa_setup_uri'
  ];

  foreach ($keys as $key) {
    if (isset($_SESSION[$key])) {
      unset($_SESSION[$key]);
    }
  }
}
