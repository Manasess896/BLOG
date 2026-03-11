<?php
require_once 'vendor/autoload.php';
$dotenv = Dotenv\Dotenv::createImmutable(__DIR__);
$dotenv->safeLoad();

use MongoDB\Client;
use MongoDB\BSON\UTCDateTime;

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    // echo json_encode(['success' => false, 'message' => 'Method not allowed']);
    header('Location: 404');
    exit;
}

$rawEmail = $_POST['email'] ?? '';
$sanitizedEmail = filter_var(trim($rawEmail), FILTER_SANITIZE_EMAIL);
$email = filter_var($sanitizedEmail, FILTER_VALIDATE_EMAIL);

if (!$email) {
    http_response_code(400);
    echo json_encode(['success' => false, 'message' => 'Invalid email address']);
    exit;
}

try {
    $url = $_ENV['MONGODB_URI'] ?? getenv('MONGODB_URI');
    $mydatabase = $_ENV['MONGODB_DATABASE'] ?? getenv('MONGODB_DATABASE');
    $client = new Client($url);
    $subscribers = $client->selectCollection($mydatabase, 'subscribers');

    $existing = $subscribers->findOne(['email' => $email]);
    if ($existing) {
        $token = $existing['unsubscribe_token'] ?? bin2hex(random_bytes(32));
        if (!empty($existing['unsubscribed'])) {
            $subscribers->updateOne(
                ['email' => $email],
                ['$unset' => ['unsubscribed' => ''], '$set' => ['updated_at' => new UTCDateTime(), 'unsubscribe_token' => $token]]
            );
            echo json_encode(['success' => true, 'message' => 'Resubscribed successfully!']);
        } else {
            // just to ensure they have a token if they didn't
            if (empty($existing['unsubscribe_token'])) {
                $subscribers->updateOne(['email' => $email], ['$set' => ['unsubscribe_token' => $token]]);
            }
            echo json_encode(['success' => true, 'message' => 'You are already subscribed!']);
        }
    } else {
        $subscribers->insertOne([
            'email' => $email,
            'unsubscribe_token' => bin2hex(random_bytes(32)),
            'created_at' => new UTCDateTime()
        ]);
        echo json_encode(['success' => true, 'message' => 'Subscribed successfully!']);
    }
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Internal server error']);
}
