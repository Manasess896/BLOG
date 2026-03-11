<?php
require_once 'session_setup.php';

use MongoDB\Client as MongoClient;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

//prevent empty or browser GET access
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header("HTTP/1.0 404 Not Found");
    if (file_exists(__DIR__ . '../404.php')) {
        include __DIR__ . '../404.php';
    }
    exit;
}

function isAjax()
{
  return (!empty($_SERVER['HTTP_X_REQUESTED_WITH']) && strtolower($_SERVER['HTTP_X_REQUESTED_WITH']) === 'xmlhttprequest')
    || (strpos($_SERVER['HTTP_ACCEPT'] ?? '', 'application/json') !== false)
    || ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['image']));
}

$authenticated = false;

try {
  $mongo = new MongoClient($_ENV['MONGODB_URI'] ?? getenv('MONGODB_URI'));
  $db = $mongo->selectDatabase($_ENV['MONGODB_DATABASE'] ?? getenv('MONGODB_DATABASE'));
  if (isset($_SESSION['type']) && $_SESSION['type'] === 'dashboard' && !empty($_SESSION['user_id'])) {
    try {
      $user = $db->users->findOne(['_id' => new ObjectId($_SESSION['user_id'])]);
      if ($user && empty($user['is_deleted']) && empty($user['is_locked'])) {
        $authenticated = true;
        if (!empty($user['je_wewe_ni_admin'])) {
          $_SESSION['je_wewe_ni_admin'] = true;
          $_SESSION['role'] = 'admin';
        } else {
          unset($_SESSION['je_wewe_ni_admin']);
          if (isset($_SESSION['role']) && $_SESSION['role'] === 'admin') unset($_SESSION['role']);
        }
      }
    } catch (Exception $e) {
    }
  } else {
    if (!empty($_COOKIE['AUTH_TOKEN'])) {
      $authToken = $_COOKIE['AUTH_TOKEN'];
      $tokenHash = hash('sha256', $authToken);
      $tokenDoc = $db->auth_tokens->findOne([
        'token_hash' => $tokenHash,
        'session_type' => 'dashboard',
        'expires_at' => ['$gt' => new UTCDateTime()]
      ]);

      if ($tokenDoc) {
        $user = $db->users->findOne(['_id' => $tokenDoc['user_id']]);
        if ($user && empty($user['is_deleted']) && empty($user['is_locked'])) {
          session_regenerate_id(true);
          $_SESSION['user_id'] = (string)$user['_id'];
          $_SESSION['username'] = $user['name'] ?? '';
          $_SESSION['email'] = $user['email'] ?? '';
          $_SESSION['type'] = 'dashboard';
          if (!empty($user['je_wewe_ni_admin'])) {
            $_SESSION['je_wewe_ni_admin'] = true;
          }
          $authenticated = true;
        }
      }
    }
  }
} catch (Exception $e) {
}

if (!$authenticated || empty($_SESSION['je_wewe_ni_admin'])) {
  http_response_code(401);
  echo json_encode(['success' => false, 'message' => 'Unauthorized']);
  exit;
}

if ($_SERVER["REQUEST_METHOD"] === "POST" && isset($_FILES["image"])) {
  $fileError = $_FILES['image']['error'];

  if ($fileError === UPLOAD_ERR_OK) {
    $fileTmpName = $_FILES['image']['tmp_name'];
    $fileSize = $_FILES['image']['size'];
    $fileName = basename($_FILES['image']['name']);

    if ($fileSize > 5 * 1024 * 1024) {
      http_response_code(400);
      echo json_encode(['success' => false, 'message' => 'Image too large. Maximum 5MB allowed.']);
      exit;
    }

    // Security: Use finfo to get the actual MIME type from the file's magic bytes
    // $_FILES['image']['type'] is easily spoofable by attackers
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $realMimeType = $finfo->file($fileTmpName);

    $allowedTypes = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
    if (!$realMimeType || !in_array($realMimeType, $allowedTypes)) {
      http_response_code(400);
      echo json_encode(['success' => false, 'message' => 'Invalid image type.']);
      exit;
    }

    try {
      $bucket = $db->selectGridFSBucket();
      $stream = fopen($fileTmpName, 'rb');
      $imageId = $bucket->uploadFromStream($fileName, $stream, [
        'metadata' => [
          'contentType' => $realMimeType,
          'uploadedBy' => new ObjectId($_SESSION['user_id']),
          'uploadedAt' => new UTCDateTime(),
          'type' => 'content_image'
        ]
      ]);
      fclose($stream);

      $imageUrl = "serve_image.php?id=" . (string)$imageId;

      echo json_encode(['success' => true, 'url' => $imageUrl]);
      exit;
    } catch (Exception $e) {
      http_response_code(500);
      echo json_encode(['success' => false, 'message' => 'Database error on upload.']);
      exit;
    }
  } else {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Upload failed.']);
    exit;
  }
} else {
  http_response_code(400);
  echo json_encode(['success' => false, 'message' => 'No image provided.']);
  exit;
}
