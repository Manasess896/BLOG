<?php
require_once 'session_setup.php';

use MongoDB\Client;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

$authenticated = false;

try {
  $client = getMongoClient();
  $db = getAdminDb();
  $users = $db->users;
  $authTokens = $db->auth_tokens;

  //cleanup expired DB tokens occasionally
  if (mt_rand(1, 100) <= 5) {
      $authTokens->deleteMany(['expires_at' => ['$lt' => new UTCDateTime()]]);
  }

  //auth processing
  if (isset($_SESSION['type']) && $_SESSION['type'] === 'dashboard' && !empty($_SESSION['user_id'])) {
      $user = $users->findOne(['_id' => new ObjectId($_SESSION['user_id'])]);
      if ($user && empty($user['is_locked'])) {
          $authenticated = true;
      }
  } elseif (!empty($_COOKIE['AUTH_TOKEN'])) {
      $tokenHash = hash('sha256', $_COOKIE['AUTH_TOKEN']);
      $tokenDoc = $authTokens->findOne([
          'token_hash' => $tokenHash,
          'session_type' => 'dashboard',
          'expires_at' => ['$gt' => new UTCDateTime()]
      ]);

      if ($tokenDoc) {
          $user = $users->findOne(['_id' => $tokenDoc['user_id']]);
          if ($user && empty($user['is_locked'])) {
              session_regenerate_id(true);
              $_SESSION['user_id'] = (string)$user['_id'];
              $_SESSION['type'] = 'dashboard';
              $authenticated = true;
          }
      }
  }
} catch (Exception $e) {
  die('Service disabled.');
}

if (!$authenticated || empty($_SESSION['je_wewe_ni_admin'])) {
    header('Location: login');
    exit;
}

//handle 2FA Actions
$message = '';
$isAjax = !empty($_SERVER['HTTP_X_REQUESTED_WITH']) && strtolower($_SERVER['HTTP_X_REQUESTED_WITH']) === 'xmlhttprequest';

function sendResponse($success, $msg) {
    global $isAjax, $message;
    if ($isAjax) {
        header('Content-Type: application/json');
        echo json_encode(['success' => $success, 'message' => $msg]);
        exit;
    }
    $message = $msg;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'])) {
        sendResponse(false, 'Invalid request.');
    } else {
        if ($_POST['action'] === 'enable_2fa') {
            $_SESSION['2fa_requires_setup'] = true;
            $_SESSION['2fa_user_id'] = $_SESSION['user_id'];
            
            // destroy dashboard sessions and tokens
            $authTokens->deleteMany([
                'user_id' => new ObjectId($_SESSION['2fa_user_id']),
                'session_type' => 'dashboard'
            ]);
            unset($_SESSION['type']);
            unset($_SESSION['user_id']);
            setcookie('AUTH_TOKEN', '', time() - 3600, '/');

            header('Location: 2fa-setup');
            exit;
        } elseif ($_POST['action'] === 'disable_2fa') {
            $users->updateOne(
                ['_id' => new ObjectId($_SESSION['user_id'])],
                ['$unset' => ['twofa_secret' => '']]
            );
            $user['twofa_secret'] = null;
            sendResponse(true, "2FA disabled successfully.");
        } elseif ($_POST['action'] === 'reply_contact') {
            $contactId = $_POST['contact_id'] ?? '';
            $replyMessage = $_POST['reply_message'] ?? '';
            
            if ($contactId && $replyMessage) {
                try {
                    $contact = $db->contacts->findOne(['_id' => new ObjectId($contactId)]);
                    if ($contact) {
                        $apiKey = $_ENV['BREVO_API_KEY'] ?? getenv('BREVO_API_KEY');
                        $mailFromAddress = $_ENV['MAIL_FROM_ADDRESS'] ?? getenv('MAIL_FROM_ADDRESS');
                        $mailFromName = $_ENV['MAIL_FROM_NAME'] ?? getenv('MAIL_FROM_NAME');
                        
                        $data = [
                            "sender" => [
                                "name" => $mailFromName,
                                "email" => $mailFromAddress
                            ],
                            "to" => [
                                [
                                    "email" => $contact['email'],
                                    "name" => $contact['name']
                                ]
                            ],
                            "subject" => 'Re: ' . $contact['subject'],
                            "htmlContent" => nl2br(htmlspecialchars($replyMessage)) . "<br><br><small>Original message:<br>" . nl2br(htmlspecialchars($contact['message'])) . "</small>"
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
                        // curl_close is no longer required in PHP 8.0+

                        if ($httpCode >= 200 && $httpCode < 300) {
                            $db->contacts->updateOne(
                                ['_id' => new ObjectId($contactId)],
                                ['$set' => ['replied' => true, 'reply_date' => new UTCDateTime()]]
                            );
                            sendResponse(true, 'Reply sent successfully!');
                        } else {
                            sendResponse(false, 'Failed to send reply via Brevo API.');
                        }
                    } else {
                        sendResponse(false, 'Contact not found.');
                    }
                } catch (Exception $e) {
                    sendResponse(false, 'Error sending reply: ' . $e->getMessage());
                }
            } else {
                sendResponse(false, 'Missing required fields.');
            }
        } elseif ($_POST['action'] === 'send_newsletter') {
            $newsletterSubject = $_POST['newsletterSubject'] ?? '';
            $newsletterMessage = $_POST['newsletterMessage'] ?? '';
            $newsletterBlogId = $_POST['newsletterBlogId'] ?? '';
            
            if ($newsletterSubject && $newsletterMessage) {
                try {
                    $blogLinkHtml = '';
                    if (!empty($newsletterBlogId)) {
                        $blog = $db->blogs->findOne(['_id' => new ObjectId($newsletterBlogId)]);
                        if ($blog) {
                            $baseUrl = rtrim($_ENV['BASE_URL'] ?? getenv('BASE_URL'), '/');
                            $blogUrl = $baseUrl . "/blog?id=" . (string)$blog['_id'];
                            $blogTitle = htmlspecialchars($blog['title'] ?? 'Read our new post');
                            $blogLinkHtml = "<br><br><a href='{$blogUrl}' style='display:inline-block;padding:10px 20px;background-color:#0d6efd;color:#fff;text-decoration:none;border-radius:5px;'>{$blogTitle}</a>";
                        }
                    }

                    $subscribers = $db->subscribers->find(['unsubscribed' => ['$exists' => false]])->toArray();
                    
                    if (count($subscribers) > 0) {
                        $apiKey = $_ENV['BREVO_API_KEY'] ?? getenv('BREVO_API_KEY');
                        $mailFromAddress = $_ENV['MAIL_FROM_ADDRESS'] ?? getenv('MAIL_FROM_ADDRESS');
                        $mailFromName = $_ENV['MAIL_FROM_NAME'] ?? getenv('MAIL_FROM_NAME');
                        
                        $messageVersions = [];
                        foreach ($subscribers as $sub) {
                            $token = $sub['unsubscribe_token'] ?? null;
                            if (!$token) {
                                $token = bin2hex(random_bytes(32));
                                $db->subscribers->updateOne(['_id' => $sub['_id']], ['$set' => ['unsubscribe_token' => $token]]);
                            }
                            $unsubLink = rtrim($_ENV['BASE_URL'] ?? getenv('BASE_URL'), '/') . '/unsubscribe.php?token=' . $token;
                            $messageVersions[] = [
                                "to" => [ ["email" => $sub['email']] ],
                                "params" => [ "UNSUBSCRIBE_LINK" => $unsubLink ]
                            ];
                        }
                        
                        $data = [
                            "sender" => [
                                "name" => $mailFromName,
                                "email" => $mailFromAddress
                            ],
                            "messageVersions" => $messageVersions,
                            "subject" => $newsletterSubject,
                            "htmlContent" => nl2br(htmlspecialchars($newsletterMessage)) . $blogLinkHtml . "<br><br><br><small><a href='{{params.UNSUBSCRIBE_LINK}}'>Unsubscribe</a></small>"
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
                        // curl_close is no longer required in PHP 8.0+

                        if ($httpCode >= 200 && $httpCode < 300) {
                            $db->newsletters->insertOne([
                                'subject' => $newsletterSubject,
                                'message' => $newsletterMessage,
                                'blog_id' => $newsletterBlogId ? new ObjectId($newsletterBlogId) : null,
                                'sent_at' => new UTCDateTime(),
                                'subscriber_count' => count($subscribers),
                            ]);
                            sendResponse(true, 'Newsletter sent successfully to ' . count($subscribers) . ' subscribers!');
                        } else {
                            sendResponse(false, 'Failed to send newsletter via Brevo API.');
                        }
                    } else {
                        sendResponse(false, 'No active subscribers found.');
                    }
                } catch (Exception $e) {
                    sendResponse(false, 'Error sending newsletter: ' . $e->getMessage());
                }
            } else {
                sendResponse(false, 'Subject and message are required.');
            }
        }
    }
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$has2FA = !empty($user['twofa_secret']);

// Fetch Database Stats
try {
    $publishedCount = $db->blogs->countDocuments(['status' => 'published']);
    $draftCount = $db->blogs->countDocuments(['status' => 'draft']);
    
    $pipeline = [
        ['$group' => ['_id' => null, 'totalViews' => ['$sum' => '$views']]]
    ];
    $viewsResult = $db->blogs->aggregate($pipeline)->toArray();
    $totalViews = !empty($viewsResult) ? $viewsResult[0]['totalViews'] : 0;

    $recentPosts = $db->blogs->find([], ['sort' => ['created_at' => -1], 'limit' => 5])->toArray();
    $allPublishedPosts = $db->blogs->find(['status' => 'published'], ['sort' => ['created_at' => -1]])->toArray();
    $recentContacts = $db->contacts->find([], ['sort' => ['created_at' => -1]])->toArray();
    $allSubscribers = $db->subscribers->find(['unsubscribed' => ['$exists' => false]], ['sort' => ['_id' => -1]])->toArray();
    $allNewsletters = $db->newsletters->find([], ['sort' => ['sent_at' => -1]])->toArray();
} catch (Exception $e) {
    $publishedCount = 0;
    $draftCount = 0;
    $totalViews = 0;
    $recentPosts = [];
    $recentContacts = [];
    $allSubscribers = [];
    $allNewsletters = [];
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Dashboard</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/@sweetalert2/theme-dark@4/dark.css" rel="stylesheet">
  <style>
    :root {
      --bg-body: #f8f9fa;
      --text-main: #212529;
      --card-bg: #fff;
      --border-color: #dee2e6;
    }
    [data-theme="dark"] {
      --bg-body: #121212;
      --text-main: #e0e0e0;
      --card-bg: #1e1e1e;
      --border-color: #333333;
    }
    body {
      font-family: 'Space Grotesk', sans-serif;
      background-color: var(--bg-body);
      color: var(--text-main);
      margin: 0;
      padding: 0;
    }
    .top-nav {
      background-color: var(--card-bg);
      border-bottom: 1px solid var(--border-color);
      padding: 1rem 2rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .brand-logo {
      font-weight: 700;
      font-size: 1.25rem;
      color: var(--text-main);
      text-decoration: none;
    }
    .dashboard-layout {
      display: flex;
      min-height: calc(100vh - 70px);
    }
    .sidebar {
      width: 250px;
      background-color: var(--card-bg);
      border-right: 1px solid var(--border-color);
      padding: 2rem 1rem;
    }
    .sidebar-link {
      display: block;
      padding: 0.75rem 1rem;
      color: var(--text-main);
      text-decoration: none;
      border-radius: 6px;
      margin-bottom: 0.5rem;
      transition: background 0.3s;
    }
    .sidebar-link:hover, .sidebar-link.active {
      background-color: var(--border-color);
    }
    .main-content {
      flex: 1;
      padding: 2rem;
      max-width: 1200px;
    }
    .card {
      background-color: var(--card-bg);
      border: 1px solid var(--border-color);
      border-radius: 8px;
    }
    .stat-card {
      padding: 1.5rem;
      text-align: center;
    }
    .stat-card h3 {
      font-size: 2rem;
      margin: 0;
      color: #0d6efd;
    }
    [data-theme="dark"] .stat-card h3 {
      color: #3d8bfd;
    }
    .stat-card p {
      margin: 0;
      color: var(--text-main);
      opacity: 0.8;
    }
    .theme-toggle {
      cursor: pointer;
      font-size: 1.25rem;
    }
    .dashboard-section {
      display: none;
    }
    .dashboard-section.active {
      display: block;
    }
  </style>
</head>
<body data-theme="dark">

  <nav class="top-nav">
    <a href="#" class="brand-logo">Blogger Dashboard</a>
    <div class="d-flex align-items-center gap-4">
      <button class="btn btn-sm btn-outline-secondary theme-toggle-btn" onclick="toggleTheme()">Toggle Theme</button>
      <a href="login?logout=1" class="btn btn-outline-danger btn-sm">Logout</a>
    </div>
  </nav>
<!-- dashboard menu  -->
  <div class="dashboard-layout">
    <aside class="sidebar d-none d-md-block">
      <a href="#" onclick="showSection('overview'); return false;" class="sidebar-link active" id="tab-overview">Overview</a>
      <a href="#" onclick="showSection('messages'); return false;" class="sidebar-link" id="tab-messages">Messages</a>
      <a href="#" onclick="showSection('newsletter'); return false;" class="sidebar-link" id="tab-newsletter">Newsletter</a>
      <a href="write" class="sidebar-link">Write Post</a>
      <a href="../" target="_blank" class="sidebar-link">View Blog</a>
    </aside>

    <main class="main-content">
      <div class="d-flex justify-content-between align-items-center mb-4">
        <h2>Welcome back, <?= htmlspecialchars($user['username'] ?? 'Blogger') ?>!</h2>
        <a href="write" class="btn btn-primary d-flex align-items-center gap-2">
          Create New Post
        </a>
      </div>

      <?php if ($message): ?>
        <div class="alert alert-info alert-dismissible fade show" role="alert">
          <?= htmlspecialchars($message) ?>
          <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
        </div>
      <?php endif; ?>

      <div id="section-overview" class="dashboard-section active">
        <div class="row g-4 mb-4">
          <div class="col-md-4">
          <div class="card stat-card">
            <h3><?= number_format($publishedCount) ?></h3>
            <p>Published Posts</p>
          </div>
        </div>
        <div class="col-md-4">
          <div class="card stat-card">
            <h3><?= number_format($draftCount) ?></h3>
            <p>Drafts</p>
          </div>
        </div>
        <div class="col-md-4">
          <div class="card stat-card">
            <h3><?= number_format($totalViews) ?></h3>
            <p>Total Views</p>
          </div>
        </div>
      </div>

      <div class="row g-4">
        <div class="col-lg-8">
          <div class="card p-4 h-100">
            <h4 class="mb-3">Recent Activity</h4>
            <div class="table-responsive">
              <table class="table table-borderless align-middle" style="color: inherit;">
                <thead>
                  <tr style="border-bottom: 1px solid var(--border-color);">
                    <th>Title</th>
                    <th>Status</th>
                    <th>Date</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  <?php if (!empty($recentPosts)): ?>
                    <?php foreach ($recentPosts as $post): ?>
                      <tr>
                        <td><strong><?= htmlspecialchars($post['title'] ?? 'Untitled') ?></strong></td>
                        <td>
                          <?php if (($post['status'] ?? '') === 'published'): ?>
                            <span class="badge bg-success">Published</span>
                          <?php else: ?>
                            <span class="badge bg-warning text-dark">Draft</span>
                          <?php endif; ?>
                        </td>
                        <td><?= isset($post['created_at']) ? $post['created_at']->toDateTime()->format('M j, Y') : 'Unknown' ?></td>
                        <td>
                          <a href="../blog?id=<?= (string)$post['_id'] ?>" target="_blank" class="btn btn-sm btn-outline-primary me-1">View</a>
                          <a href="write?id=<?= (string)$post['_id'] ?>" class="btn btn-sm btn-outline-secondary">Edit</a>
                        </td>
                      </tr>
                    <?php endforeach; ?>
                  <?php else: ?>
                    <tr><td colspan="4" class="text-center text-muted">No posts found.</td></tr>
                  <?php endif; ?>
                </tbody>
              </table>
            </div>
            <div class="mt-3">
              <a href="write" class="btn btn-outline-primary">Continue Writing</a>
            </div>
          </div>
        </div>
<!-- 2fa sttings  -->
        <div class="col-lg-4">
          <div class="card p-4 h-100">
            <h4 class="mb-3">Quick Settings</h4>
            
            <div class="mb-4">
              <p class="mb-2"><strong>Account Security (2FA)</strong></p>
              <p class="text-muted small">Protect your account by requiring an extra authentication step.</p>
              <form method="POST">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
                <?php if ($has2FA): ?>
                  <div class="d-flex align-items-center gap-2 mb-2">
                    <span class="badge bg-success">Status: Enabled</span>
                  </div>
                  <input type="hidden" name="action" value="disable_2fa">
                  <button type="button" class="btn btn-danger btn-sm w-100" onclick="submitAjaxForm(this.form, 'Disable Two-Factor Authentication?', '2FA Disabled!')">Disable 2FA</button>
                <?php else: ?>
                  <div class="d-flex align-items-center gap-2 mb-2">
                    <span class="badge bg-secondary">Status: Disabled</span>
                  </div>
                  <input type="hidden" name="action" value="enable_2fa">
                  <button type="submit" class="btn btn-primary btn-sm w-100" onclick="return confirm('Are you sure you want to enable Two-Factor Authentication? You will be asked to log in again.');">Enable 2FA</button>
                <?php endif; ?>
              </form>
            </div>

          </div>
        </div>
      </div>
      </div>

      <div id="section-messages" class="dashboard-section">
      <div class="row g-4 mt-2">
        <div class="col-12">
          <div class="card p-4" style="max-height: 500px; overflow-y: auto;">
            <h4 class="mb-3">All Contact Messages</h4>
            <div class="table-responsive">
              <table class="table table-borderless align-middle" style="color: inherit;">
                <thead>
                  <tr style="border-bottom: 1px solid var(--border-color);">
                    <th>Name</th>
                    <th>Email</th>
                    <th>Subject</th>
                    <th>Date</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  <?php if (!empty($recentContacts)): ?>
                    <?php foreach ($recentContacts as $contact): ?>
                      <tr>
                        <td><strong><?= htmlspecialchars($contact['name'] ?? 'Unknown') ?></strong></td>
                        <td><?= htmlspecialchars($contact['email'] ?? '') ?></td>
                        <td><?= htmlspecialchars(substr($contact['subject'] ?? '', 0, 40)) ?><?= strlen($contact['subject'] ?? '') > 40 ? '...' : '' ?></td>
                        <td><?= isset($contact['created_at']) ? $contact['created_at']->toDateTime()->format('M j, Y H:i') : 'Unknown' ?></td>
                        <td>
                          <?php if (!empty($contact['replied'])): ?>
                            <span class="badge bg-success">Replied</span>
                          <?php else: ?>
                            <span class="badge bg-warning text-dark">Pending</span>
                          <?php endif; ?>
                        </td>
                        <td>
                          <button type="button" class="btn btn-sm btn-outline-primary"
                                  data-bs-toggle="modal" data-bs-target="#contactModal"
                                  data-id="<?= (string)$contact['_id'] ?>"
                                  data-name="<?= htmlspecialchars($contact['name'] ?? '') ?>"
                                  data-email="<?= htmlspecialchars($contact['email'] ?? '') ?>"
                                  data-subject="<?= htmlspecialchars($contact['subject'] ?? '') ?>"
                                  data-message="<?= htmlspecialchars($contact['message'] ?? '') ?>">
                            View & Reply
                          </button>
                        </td>
                      </tr>
                    <?php endforeach; ?>
                  <?php else: ?>
                    <tr><td colspan="6" class="text-center text-muted">No contact messages found.</td></tr>
                  <?php endif; ?>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
      </div>

      <div id="section-newsletter" class="dashboard-section">
      <div class="row g-4 mt-2">
        <div class="col-12">
          <div class="card p-4">
            <h4 class="mb-3">Send Newsletter</h4>
            <form method="POST">
              <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
              <input type="hidden" name="action" value="send_newsletter">
              <div class="mb-3">
                <label for="newsletterSubject" class="form-label">Subject</label>
                <input type="text" class="form-control" id="newsletterSubject" name="newsletterSubject" style="background-color: var(--card-bg); color: var(--text-main); border: 1px solid var(--border-color);" required placeholder="E.g., New Blog Published!">
              </div>
              <div class="mb-3">
                <label for="newsletterMessage" class="form-label">Message</label>
                <textarea class="form-control" id="newsletterMessage" name="newsletterMessage" rows="5" style="background-color: var(--card-bg); color: var(--text-main); border: 1px solid var(--border-color);" required placeholder="Write your newsletter here..."></textarea>
              </div>
              <div class="mb-3">
                <label for="newsletterBlogId" class="form-label">Attach a Blog Link (Optional)</label>
                <select class="form-select" id="newsletterBlogId" name="newsletterBlogId" style="background-color: var(--card-bg); color: var(--text-main); border: 1px solid var(--border-color);">
                  <option value="">-- No blog attached --</option>
                  <?php if (!empty($allPublishedPosts)): ?>
                      <?php foreach ($allPublishedPosts as $p): ?>
                        <option value="<?= (string)$p['_id'] ?>"><?= htmlspecialchars($p['title']) ?></option>
                      <?php endforeach; ?>
                  <?php endif; ?>
                </select>
                <small class="text-muted">An eye-catching button linking to the selected post will be appended to the email.</small>
              </div>
              <div class="d-flex justify-content-between">
                <button type="button" class="btn btn-outline-info" id="aiGenerateNewsletterBtn" onclick="generateAiNewsletter()"> Draft with AI</button>
                <button type="button" class="btn btn-primary" onclick="submitAjaxForm(this.form, 'Are you sure you want to send this newsletter to all subscribers?', 'Newsletter sent!')">Send to All Subscribers</button>
              </div>
              <div class="mt-2 small text-muted" id="aiPromptContainer" style="display:none;">
                <label for="newsletterPrompt" class="form-label mb-1">What should the newsletter be about?</label>
                <div class="d-flex gap-2">
                    <input type="text" id="newsletterPrompt" class="form-control form-control-sm" placeholder="e.g., Explain my new post on healthy eating..." style="background-color: var(--card-bg); color: var(--text-main); border: 1px solid var(--border-color);">
                    <button type="button" class="btn btn-sm btn-info" onclick="fetchAiNewsletter()">Generate</button>
                </div>
              </div>
            </form>
          </div>
        </div>
      </div>

      <div class="row g-4 mt-2">
        <div class="col-lg-6">
          <div class="card p-4" style="max-height: 500px; overflow-y: auto;">
            <h4 class="mb-3">Subscribed Users</h4>
            <div class="table-responsive">
              <table class="table table-borderless align-middle" style="color: inherit;">
                <thead>
                  <tr style="border-bottom: 1px solid var(--border-color);">
                    <th>Email</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  <?php if (!empty($allSubscribers)): ?>
                    <?php foreach ($allSubscribers as $sub): ?>
                      <tr>
                        <td><?= htmlspecialchars($sub['email'] ?? 'Unknown email') ?></td>
                        <td>
                          <?php if (!isset($sub['unsubscribed']) || !$sub['unsubscribed']): ?>
                            <span class="badge bg-success">Subscribed</span>
                          <?php else: ?>
                            <span class="badge bg-danger">Unsubscribed</span>
                          <?php endif; ?>
                        </td>
                      </tr>
                    <?php endforeach; ?>
                  <?php else: ?>
                    <tr><td colspan="2" class="text-center text-muted">No subscribers found.</td></tr>
                  <?php endif; ?>
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div class="col-lg-6">
          <div class="card p-4" style="max-height: 500px; overflow-y: auto;">
            <h4 class="mb-3">Sent Newsletters</h4>
            <div class="table-responsive">
              <table class="table table-borderless align-middle" style="color: inherit;">
                <thead>
                  <tr style="border-bottom: 1px solid var(--border-color);">
                    <th>Subject</th>
                    <th>Date Sent</th>
                    <th>Recipients</th>
                  </tr>
                </thead>
                <tbody>
                  <?php if (!empty($allNewsletters)): ?>
                    <?php foreach ($allNewsletters as $news): ?>
                      <tr>
                        <td><strong><?= htmlspecialchars(substr($news['subject'] ?? 'No Subject', 0, 40)) ?><?= strlen($news['subject'] ?? '') > 40 ? '...' : '' ?></strong></td>
                        <td><?= isset($news['sent_at']) ? $news['sent_at']->toDateTime()->format('M j, Y H:i') : 'Unknown' ?></td>
                        <td><span class="badge bg-info text-dark"><?= intval($news['subscriber_count'] ?? 0) ?></span></td>
                      </tr>
                    <?php endforeach; ?>
                  <?php else: ?>
                    <tr><td colspan="3" class="text-center text-muted">No newsletters sent yet.</td></tr>
                  <?php endif; ?>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
      </div>

    </main>
  </div>

  <!--contact eeply' -->
  <div class="modal fade" id="contactModal" tabindex="-1" aria-labelledby="contactModalLabel" aria-hidden="true">
    <div class="modal-dialog modal-lg">
      <div class="modal-content" style="background-color: var(--card-bg); color: var(--text-main); border: 1px solid var(--border-color);">
        <form method="POST">
          <div class="modal-header" style="border-bottom: 1px solid var(--border-color);">
            <h5 class="modal-title" id="contactModalLabel">View & Reply to Message</h5>
            <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close" style="filter: invert(1) grayscale(100%) brightness(200%);"></button>
          </div>
          <div class="modal-body">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
            <input type="hidden" name="action" value="reply_contact">
            <input type="hidden" name="contact_id" id="modalContactId">
            
            <div class="mb-3">
              <strong>From:</strong> <span id="modalContactName"></span> &lt;<span id="modalContactEmail"></span>&gt;
            </div>
            <div class="mb-3">
              <strong>Subject:</strong> <span id="modalContactSubject"></span>
            </div>
            <div class="mb-3 border p-3 rounded" style="background-color: var(--bg-body); max-height: 200px; overflow-y: auto;">
              <strong>Message:</strong><br>
              <div id="modalContactMessage" style="white-space: pre-wrap; font-size: 0.95rem; margin-top: 10px;"></div>
            </div>

            <hr style="border-color: var(--border-color);">

            <div class="mb-3">
              <label class="form-label d-flex justify-content-between">
                <strong>Your Reply</strong>
                <button type="button" class="btn btn-sm btn-outline-info" id="aiGenerateReplyBtn" onclick="generateAiReply()">
                   Generate AI Reply
                </button>
              </label>
              <textarea name="reply_message" id="modalReplyMessage" class="form-control" rows="6" required style="background-color: var(--bg-body); color: var(--text-main); border-color: var(--border-color);"></textarea>
            </div>

          </div>
          <div class="modal-footer" style="border-top: 1px solid var(--border-color);">
            <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
            <button type="button" class="btn btn-primary d-flex align-items-center gap-2" onclick="submitAjaxForm(this.form, 'Send this reply?', 'Reply sent!')">
              <i class="fas fa-paper-plane"></i> Send Reply
            </button>
          </div>
        </form>
      </div>
    </div>
  </div>

  <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
  <!-- SweetAlert2 -->
  <script src="https://cdn.jsdelivr.net/npm/sweetalert2@11"></script>
  <script>
    function showSection(sectionId) {
        document.querySelectorAll('.dashboard-section').forEach(el => {
            el.classList.remove('active');
        });
        document.getElementById('section-' + sectionId).classList.add('active');

        document.querySelectorAll('.sidebar-link').forEach(el => {
            el.classList.remove('active');
        });
        document.getElementById('tab-' + sectionId).classList.add('active');
        
        // Save to localStorage
        localStorage.setItem('activeDashboardTab', sectionId);
    }
    
    // Restore tab on reload
    document.addEventListener('DOMContentLoaded', () => {
        const activeTab = localStorage.getItem('activeDashboardTab') || 'overview';
        if(document.getElementById('section-' + activeTab)) {
            showSection(activeTab);
        }
    });

    function submitAjaxForm(form, confirmMessage, successMessage) {
        Swal.fire({
            title: 'Are you sure?',
            text: confirmMessage,
            icon: 'question',
            showCancelButton: true,
            confirmButtonColor: '#3085d6',
            cancelButtonColor: '#d33',
            confirmButtonText: 'Yes, proceed!'
        }).then((result) => {
            if (result.isConfirmed) {
                Swal.fire({
                    title: 'Processing...',
                    text: 'Please wait...',
                    allowOutsideClick: false,
                    didOpen: () => {
                        Swal.showLoading()
                    }
                });

                const formData = new FormData(form);

                fetch(window.location.href, {
                    method: 'POST',
                    body: formData,
                    headers: {
                        'X-Requested-With': 'XMLHttpRequest'
                    }
                })
                .then(response => response.json())
                .then(data => {
                    if (data.success) {
                        Swal.fire({
                            title: 'Success!',
                            text: data.message || successMessage,
                            icon: 'success'
                        }).then(() => {
                            window.location.reload();
                        });
                    } else {
                        Swal.fire({
                            title: 'Error!',
                            text: data.message || 'An error occurred.',
                            icon: 'error'
                        });
                    }
                })
                .catch(error => {
                    console.error('Error:', error);
                    Swal.fire({
                        title: 'Error!',
                        text: 'An unexpected error occurred.',
                        icon: 'error'
                    });
                });
            }
        });
    }

    document.getElementById('contactModal').addEventListener('show.bs.modal', function (event) {
      const button = event.relatedTarget;
      
      this.querySelector('#modalContactId').value = button.getAttribute('data-id');
      this.querySelector('#modalContactName').textContent = button.getAttribute('data-name');
      this.querySelector('#modalContactEmail').textContent = button.getAttribute('data-email');
      this.querySelector('#modalContactSubject').textContent = button.getAttribute('data-subject');
      this.querySelector('#modalContactMessage').textContent = button.getAttribute('data-message');
      this.querySelector('#modalReplyMessage').value = '';
    });

    async function generateAiReply() {
      const message = document.getElementById('modalContactMessage').textContent;
      if (!message) return;

      const btn = document.getElementById('aiGenerateReplyBtn');
      const originalText = btn.innerHTML;
      btn.innerHTML = ' Generating...';
      btn.disabled = true;

      try {
        const response = await fetch('ai_assistant.php', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            action: 'reply_email',
            text: message
          })
        });
        const data = await response.json();
        if (data.success && data.text) {
          document.getElementById('modalReplyMessage').value = data.text;
        } else {
          alert('Failed to generate reply: ' + (data.message || 'Unknown error'));
        }
      } catch (err) {
        alert('Error generating reply.');
      } finally {
        btn.innerHTML = originalText;
        btn.disabled = false;
      }
    }

    function generateAiNewsletter() {
        document.getElementById('aiPromptContainer').style.display = 'block';
    }

    async function fetchAiNewsletter() {
        const promptInput = document.getElementById('newsletterPrompt').value;
        if (!promptInput) {
            alert('Please provide a prompt for the newsletter.');
            return;
        }

        const btn = document.querySelector('#aiPromptContainer button');
        const originalText = btn.innerHTML;
        btn.innerHTML = 'Generating...';
        btn.disabled = true;

        try {
            const response = await fetch('ai_assistant.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    action: 'generate_newsletter',
                    text: promptInput
                })
            });
            const data = await response.json();
            if (data.success && data.text) {
                document.getElementById('newsletterMessage').value = data.text;
                document.getElementById('aiPromptContainer').style.display = 'none';
                document.getElementById('newsletterPrompt').value = '';
            } else {
                alert('Failed to generate newsletter: ' + (data.message || 'Unknown error'));
            }
        } catch (err) {
            alert('Error generating newsletter.');
        } finally {
            btn.innerHTML = originalText;
            btn.disabled = false;
        }
    }

    function toggleTheme() {
      const body = document.body;
      const current = body.getAttribute('data-theme');
      const next = current === 'dark' ? 'light' : 'dark';
      body.setAttribute('data-theme', next);
      localStorage.setItem('theme', next);
    }
    const savedTheme = localStorage.getItem('theme') || 'dark';
    document.body.setAttribute('data-theme', savedTheme);
  </script>
</body>
</html>
