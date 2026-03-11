<?php
require_once 'admin/session_setup.php';

use MongoDB\BSON\ObjectId;

$id = $_GET['id'] ?? '';

if (!is_string($id) || !preg_match('/^[a-f\d]{24}$/i', $id)) {
    header("HTTP/1.0 404 Not Found");
    exit;
}

if (empty($id)) {
    header("HTTP/1.0 404 Not Found");
    exit;
}

try {
    $db = getAdminDb();
    $bucket = $db->selectGridFSBucket();
    $objectId = new ObjectId($id);
    $stream = $bucket->openDownloadStream($objectId);
    $fileDocument = $bucket->getFileDocumentForStream($stream);
    $mimeType = $fileDocument['metadata']['contentType'] ?? 'image/jpeg';
    header('Content-Type: ' . $mimeType);
    header('X-Content-Type-Options: nosniff');
    if (isset($fileDocument['length'])) {
        header('Content-Length: ' . $fileDocument['length']);
    }
    header('Cache-Control: public, max-age=86400'); //i have added the c ache for 1 day
    fpassthru($stream);
    exit;
    
} catch (Exception $e) {
    header("HTTP/1.0 404 Not Found");
    exit;
}
