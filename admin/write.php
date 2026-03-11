<?php
require_once 'session_setup.php';

use MongoDB\Client as MongoClient;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

//ensure logged in & Admin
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
        }
      }
    } catch (Exception $e) {
    }
  } elseif (!empty($_COOKIE['AUTH_TOKEN'])) {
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
        $_SESSION['type'] = 'dashboard';
        if (!empty($user['je_wewe_ni_admin'])) {
          $_SESSION['je_wewe_ni_admin'] = true;
          $_SESSION['role'] = 'admin';
        }
        $authenticated = true;
      }
    }
  }
} catch (Exception $e) {
}

if (!$authenticated || empty($_SESSION['je_wewe_ni_admin'])) {
  header('Location: login');
  exit;
}

if (empty($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(16));
}

$blogId = $_GET['id'] ?? null;
$blog = null;

if ($blogId) {
  try {
    $blog = $db->blogs->findOne(['_id' => new ObjectId($blogId)]);
  } catch (Exception $e) {
  }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'save_blog') {
  header('Content-Type: application/json');
  if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
    echo json_encode(['success' => false, 'message' => 'Invalid CSRF token.']);
    exit;
  }

  $title = trim((string)($_POST['title'] ?? ''));
  $content = (string)($_POST['content'] ?? '');

  // Sanitize the content to prevent XSS
  $config = HTMLPurifier_Config::createDefault();
  $purifier = new HTMLPurifier($config);
  $content = $purifier->purify($content);

  if ($title === '') {
    echo json_encode(['success' => false, 'message' => 'Title is required.']);
    exit;
  }

  if ($content === '') {
    echo json_encode(['success' => false, 'message' => 'Content is required.']);
    exit;
  }

  $excerpt = trim((string)($_POST['excerpt'] ?? ''));
  $category = trim((string)($_POST['category'] ?? 'General'));
  $tags = trim((string)($_POST['tags'] ?? ''));
  $status = trim((string)($_POST['status'] ?? 'draft')); // draft or published

  // SEO fields
  $slug = trim((string)($_POST['slug'] ?? ''));
  if ($slug === '') {
    $slug = strtolower(trim(preg_replace('/[^A-Za-z0-9-]+/', '-', $title), '-'));
  }
  $metaTitle = trim((string)($_POST['meta_title'] ?? ''));
  $metaDescription = trim((string)($_POST['meta_description'] ?? ''));
  $keywords = trim((string)($_POST['keywords'] ?? ''));

  $updateData = [
    'title' => $title,
    'content' => $content,
    'excerpt' => $excerpt ?: substr(strip_tags($content), 0, 150) . '...',
    'category' => $category,
    'tags' => array_filter(array_map('trim', explode(',', $tags))),
    'status' => $status,
    'slug' => $slug,
    'meta_title' => $metaTitle,
    'meta_description' => $metaDescription,
    'keywords' => $keywords,
    'updated_at' => new UTCDateTime()
  ];

  // Handle featured image upload
  if (!empty($_FILES['featured_image']['tmp_name'])) {
    $fileError = $_FILES['featured_image']['error'];
    if ($fileError === UPLOAD_ERR_OK) {
      $fileTmpName = $_FILES['featured_image']['tmp_name'];
      $fileName = basename($_FILES['featured_image']['name']);

      $finfo = new finfo(FILEINFO_MIME_TYPE);
      $realMimeType = $finfo->file($fileTmpName);

      $allowedTypes = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
      if ($realMimeType && in_array($realMimeType, $allowedTypes)) {
        $bucket = $db->selectGridFSBucket();
        $stream = fopen($fileTmpName, 'rb');
        $featuredImageId = $bucket->uploadFromStream($fileName, $stream, [
          'metadata' => [
            'contentType' => $realMimeType,
            'uploadedBy' => new ObjectId($_SESSION['user_id']),
            'uploadedAt' => new UTCDateTime(),
          ]
        ]);
        fclose($stream);
        $updateData['featured_image_id'] = $featuredImageId;
      }
    }
  }

  try {
    if ($_POST['blog_id'] ?? false) {
      $blogObjectId = new ObjectId($_POST['blog_id']);

      // Save Revision history before updating
      $existingBlog = $db->blogs->findOne(['_id' => $blogObjectId]);
      if ($existingBlog) {
        $db->blog_revisions->insertOne([
          'blog_id' => $existingBlog['_id'],
          'title' => $existingBlog['title'] ?? '',
          'content' => $existingBlog['content'] ?? '',
          'saved_at' => new UTCDateTime()
        ]);
      }

      $db->blogs->updateOne(['_id' => $blogObjectId], ['$set' => $updateData]);
      $returnId = $_POST['blog_id'];
    } else {
      $authorId = new ObjectId($_SESSION['user_id']);
      $finalAuthorName = !empty($_SESSION['username']) ? $_SESSION['username'] : ($_SESSION['email'] ?? 'Admin');

      $updateData['author_id'] = $authorId;
      $updateData['author_name'] = $finalAuthorName;
      $updateData['author_email'] = $_SESSION['email'] ?? '';
      $updateData['views'] = 0;
      $updateData['created_at'] = new UTCDateTime();

      $insert = $db->blogs->insertOne($updateData);
      $returnId = (string)$insert->getInsertedId();
    }

    echo json_encode(['success' => true, 'blog_id' => $returnId, 'message' => 'Saved successfully', 'status' => $status]);
  } catch (Exception $e) {
    echo json_encode(['success' => false, 'message' => 'Database error']);
  }
  exit;
}

?>
<!DOCTYPE html>
<html lang="en">

<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title><?= $blog ? 'Edit Blog' : 'Write New Blog' ?> </title>
  <link rel="shortcut icon" href="images/company_logo.jpeg" type="image/x-icon">
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/quill@2.0.2/dist/quill.snow.css" rel="stylesheet">
  <style>
    :root {
      --bg: #ffffff;
      --text: #37352f;
      --text-muted: #787774;
      --border: #e9e9e7;
      --hover: #f1f1ef;
      --accent: #2383e2;
      --sidebar-width: 280px;
    }

    [data-theme="dark"] {
      --bg: #191919;
      --text: rgba(255, 255, 255, 0.81);
      --text-muted: #9b9a97;
      --border: #2f2f2f;
      --hover: #202020;
      --accent: #2eaadc;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, "Apple Color Emoji", Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      display: flex;
      height: 100vh;
      overflow: hidden;
      transition: background 0.2s, color 0.2s;
    }

    /* Top sticky bar inside editor */
    .editor-header {
      position: sticky;
      top: 0;
      background: var(--bg);
      z-index: 100;
      padding: 10px 40px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid var(--border);
    }

    .header-left {
      display: flex;
      align-items: center;
      gap: 15px;
    }

    .header-right {
      display: flex;
      align-items: center;
      gap: 15px;
    }

    .btn {
      background: transparent;
      color: var(--text);
      border: 1px solid var(--border);
      padding: 6px 12px;
      border-radius: 4px;
      cursor: pointer;
      font-size: 14px;
      font-weight: 500;
      transition: all 0.2s;
    }

    .btn:hover {
      background: var(--hover);
    }

    .btn-primary {
      background: var(--accent);
      color: #fff;
      border: none;
    }

    .btn-primary:hover {
      background: #1a6fb0;
    }

    .btn-ghost {
      border: none;
      color: var(--text-muted);
    }

    .main-wrapper {
      flex: 1;
      display: flex;
      flex-direction: column;
      overflow-y: auto;
    }

    .editor-container {
      max-width: 900px;
      margin: 0 auto;
      width: 100%;
      padding: 40px;
    }

    /* Inputs */
    input.title-input {
      width: 100%;
      font-size: 40px;
      font-weight: 700;
      border: none;
      outline: none;
      background: transparent;
      color: var(--text);
      margin-bottom: 20px;
      font-family: inherit;
    }

    input.title-input::placeholder {
      color: var(--border);
    }

    .ql-toolbar.ql-snow {
      border: none !important;
      border-bottom: 1px solid var(--border) !important;
      position: sticky;
      top: 53px;
      background: var(--bg);
      z-index: 99;
      padding: 10px 0 !important;
      margin-bottom: 20px;
    }

    .ql-container.ql-snow {
      border: none !important;
      font-size: 17px;
      font-family: inherit;
    }

    .ql-editor {
      padding: 0 !important;
      min-height: 500px;
      line-height: 1.6;
    }

    .ql-editor p {
      margin-bottom: 1em;
    }

    .ql-editor blockquote {
      border-left: 4px solid var(--border);
      padding-left: 16px;
      margin: 1.5em 0;
      color: var(--text-muted);
      font-style: italic;
      font-size: 1.1em;
      background: var(--hover);
      padding: 16px;
      border-radius: 0 8px 8px 0;
    }

    .ql-editor hr {
      border: none;
      border-top: 1px solid var(--border);
      margin: 2em 0;
    }

    .ql-editor img {
      max-width: 100%;
      height: auto;
    }

    [data-theme="dark"] .ql-stroke {
      stroke: var(--text) !important;
    }

    [data-theme="dark"] .ql-fill {
      fill: var(--text) !important;
    }

    [data-theme="dark"] .ql-picker-label {
      color: var(--text) !important;
    }

    [data-theme="dark"] .ql-picker-options {
      background: var(--bg);
      border-color: var(--border);
    }

    [data-theme="dark"] .ql-picker-item {
      color: var(--text);
    }

    [data-theme="dark"] .ql-picker-item:hover {
      color: var(--accent);
    }

    .seo-sidebar {
      width: var(--sidebar-width);
      border-left: 1px solid var(--border);
      padding: 20px;
      overflow-y: auto;
      background: var(--bg);
      font-size: 14px;
    }

    .seo-group {
      margin-bottom: 20px;
    }

    .seo-group label {
      display: block;
      font-weight: 600;
      margin-bottom: 8px;
      color: var(--text-muted);
    }

    .seo-group input,
    .seo-group textarea,
    .seo-group select {
      width: 100%;
      background: transparent;
      border: 1px solid var(--border);
      color: var(--text);
      padding: 8px;
      border-radius: 4px;
      outline: none;
      font-family: inherit;
    }

    .seo-group input:focus,
    .seo-group textarea:focus {
      border-color: var(--accent);
    }

    /* Table of Contents Floating */
    .toc-container {
      margin-top: 30px;
      padding-top: 20px;
      border-top: 1px solid var(--border);
    }

    .toc-list {
      list-style: none;
      padding-left: 0;
      margin-top: 10px;
    }

    .toc-list li {
      margin-bottom: 6px;
    }

    .toc-list a {
      color: var(--text-muted);
      text-decoration: none;
      transition: color 0.2s;
    }

    .toc-list a:hover {
      color: var(--text);
    }

    .toc-h1 {
      padding-left: 0;
      font-weight: 600;
    }

    .toc-h2 {
      padding-left: 15px;
    }

    .toc-h3 {
      padding-left: 30px;
    }

    .meta-status {
      font-size: 12px;
      color: var(--text-muted);
      display: flex;
      align-items: center;
      gap: 8px;
    }

    #save-status {
      display: inline-block;
      transition: opacity 0.3s;
    }

    /* Live Preview Modal */
    #preview-modal {
      position: fixed;
      top: 0;
      left: 0;
      width: 100%;
      height: 100%;
      background: var(--bg);
      z-index: 1000;
      overflow-y: auto;
      display: none;
      padding: 60px 20px;
    }

    #preview-modal.show {
      display: block;
    }

    .preview-close {
      position: fixed;
      top: 20px;
      right: 40px;
    }

    .preview-content {
      max-width: 800px;
      margin: 0 auto;
      font-family: 'Inter', sans-serif;
      font-size: 18px;
      line-height: 1.7;
    }

    .preview-content img {
      max-width: 100%;
      border-radius: 8px;
    }

    @media (max-width: 768px) {
      body {
        flex-direction: column;
        height: 100dvh;
      }

      .seo-sidebar {
        width: 100%;
        border-left: none;
        border-top: 1px solid var(--border);
        flex: 0 0 auto;
      }

      .main-wrapper {
        display: block;
        flex: 1;
        overflow-y: auto;
      }

      .editor-header {
        padding: 10px 20px;
        flex-wrap: wrap;
        gap: 10px;
        position: sticky;
        top: 0;
        z-index: 101;
      }

      .ql-toolbar.ql-snow {
        position: sticky !important;
        top: 55px !important;
        z-index: 100;
        display: flex;
        flex-wrap: nowrap;
        overflow-x: auto;
        -webkit-overflow-scrolling: touch;
      }
    }

    #toast-container {
      position: fixed;
      bottom: 30px;
      right: 30px;
      z-index: 10000;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .toast-msg {
      padding: 12px 20px;
      border-radius: 6px;
      background: var(--text);
      color: var(--bg);
      font-size: 14px;
      font-weight: 500;
      box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
      opacity: 0;
      transform: translateY(20px);
      transition: opacity 0.3s ease, transform 0.3s ease;
    }

    .toast-msg.show {
      opacity: 1;
      transform: translateY(0);
    }

    .toast-msg.danger {
      background: #dc3545;
      color: #fff;
    }

    .toast-msg.success {
      background: #198754;
      color: #fff;
    }

    .toast-msg.warning {
      background: #ffc107;
      color: #000;
    }

    @keyframes spin {
      100% {
        transform: rotate(360deg);
      }
    }
  </style>
</head>

<body data-theme="dark">
  <div id="toast-container"></div>
  <form id="blog-form" style="display: contents;">
    <input type="hidden" name="action" value="save_blog">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
    <input type="hidden" name="blog_id" value="<?= $blog ? (string)$blog['_id'] : '' ?>">

    <div class="main-wrapper" id="scroll-wrapper">
      <div class="editor-header">
        <div class="header-left">
          <a href="dashboard.php" class="btn btn-ghost">← Dashboard</a>
          <div class="meta-status">
            <span id="word-count">0 words</span>
            <span id="save-status">All changes saved locally</span>
          </div>
        </div>
        <div class="header-right">
          <button type="button" class="btn theme-toggle" onclick="toggleTheme()">☀️</button>
          <button type="button" class="btn" onclick="togglePreview()">Live Preview</button>
          <?php if ($blog && ($blog['status'] ?? '') === 'published'): ?>
            <button type="button" class="btn btn-primary" onclick="saveBlog('published')">Update Published</button>
            <button type="button" class="btn btn-ghost" onclick="saveBlog('draft')">Revert to Draft</button>
          <?php else: ?>
            <button type="button" class="btn" onclick="saveBlog('draft')">Save Draft</button>
            <button type="button" class="btn btn-primary" onclick="saveBlog('published')">Publish</button>
          <?php endif; ?>
        </div>
      </div>

      <div class="editor-container">
        <input type="text" name="title" id="title-input" class="title-input" placeholder="Post Title"
          value="<?= htmlspecialchars($blog['title'] ?? '') ?>" autocomplete="off" autofocus>

        <div class="ai-actions" style="margin-bottom: 15px; display: flex; gap: 10px;">
          <button type="button" class="btn" onclick="aiAction('continue')"> Continue Writing</button>
          <button type="button" class="btn" onclick="aiAction('expand')"> Expand Selection</button>
          <button type="button" class="btn" onclick="aiAction('rewrite')"> Rewrite Selection</button>
          <span id="ai-loading" style="display: none; align-items: center; font-size: 14px; color: var(--text-muted);">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="feather feather-loader" style="animation: spin 1s linear infinite; margin-right: 5px;">
              <line x1="12" y1="2" x2="12" y2="6"></line>
              <line x1="12" y1="18" x2="12" y2="22"></line>
              <line x1="4.93" y1="4.93" x2="7.76" y2="7.76"></line>
              <line x1="16.24" y1="16.24" x2="19.07" y2="19.07"></line>
              <line x1="2" y1="12" x2="6" y2="12"></line>
              <line x1="18" y1="12" x2="22" y2="12"></line>
              <line x1="4.93" y1="19.07" x2="7.76" y2="16.24"></line>
              <line x1="16.24" y1="7.76" x2="19.07" y2="4.93"></line>
            </svg>
            AI is thinking...
          </span>
        </div>

        <div id="editor"><?= $blog['content'] ?? '' ?></div>
      </div>
    </div>
    <div class="seo-sidebar">
      <h3 style="margin-top:0;">Blog Settings & SEO</h3>
      <button type="button" class="btn btn-primary" style="width: 100%; margin-bottom: 20px; font-weight: 600;" onclick="aiGenerateAllSEO(this)"> Auto-Fill All SEO via AI</button>

      <div class="seo-group">
        <label>Category</label>
        <input type="text" name="category" id="seo_category" value="<?= htmlspecialchars($blog['category'] ?? 'General') ?>">
      </div>

      <div class="seo-group">
        <label>Tags (comma separated)</label>
        <?php
        $tagsStr = '';
        if (!empty($blog['tags'])) {
          $tagsArray = is_object($blog['tags']) && method_exists($blog['tags'], 'getArrayCopy')
            ? $blog['tags']->getArrayCopy()
            : (is_iterable($blog['tags']) ? iterator_to_array($blog['tags']) : (array)$blog['tags']);
          $tagsStr = implode(', ', $tagsArray);
        }
        ?>
        <input type="text" name="tags" id="seo_tags" value="<?= htmlspecialchars($tagsStr) ?>">
      </div>

      <div class="seo-group">
        <label>Featured Image</label>
        <input type="file" name="featured_image" accept="image/*">
        <?php if (!empty($blog['featured_image_id'])): ?>
          <div style="margin-top: 10px;">
            <img src="../serve_image.php?id=<?= htmlspecialchars((string)$blog['featured_image_id']) ?>" style="width:100%; border-radius:4px;">
          </div>
        <?php endif; ?>
      </div>

      <div class="seo-group">
        <label>Excerpt <span style="font-weight: normal; font-size: 0.8rem;">(Optional - Auto-generated if empty)</span></label>
        <textarea name="excerpt" id="seo_excerpt" rows="2"><?= htmlspecialchars($blog['excerpt'] ?? '') ?></textarea>
      </div>

      <hr style="border:0; border-top: 1px solid var(--border); margin: 20px 0;">

      <div class="seo-group">
        <label>URL Slug</label>
        <input type="text" name="slug" placeholder="custom-url-slug" value="<?= htmlspecialchars($blog['slug'] ?? '') ?>">
        <small style="color: var(--text-muted);">Leave empty to auto-generate from title</small>
      </div>

      <div class="seo-group">
        <label>Meta Title <span id="mt-count" style="float:right;">0/60</span></label>
        <input type="text" name="meta_title" id="meta_title" maxlength="60" value="<?= htmlspecialchars($blog['meta_title'] ?? '') ?>">
      </div>

      <div class="seo-group">
        <label>Meta Description <span id="md-count" style="float:right;">0/160</span></label>
        <textarea name="meta_description" id="meta_description" rows="3" maxlength="160"><?= htmlspecialchars($blog['meta_description'] ?? '') ?></textarea>
      </div>

      <div class="seo-group">
        <label>Keywords</label>
        <input type="text" name="keywords" id="seo_keywords" placeholder="keyword1, keyword2" value="<?= htmlspecialchars($blog['keywords'] ?? '') ?>">
      </div>

      <div class="toc-container">
        <label style="font-weight: 600; color: var(--text-muted);">Table of Contents</label>
        <ul id="toc" class="toc-list">
          <li style="color:var(--border);">Start writing headings...</li>
        </ul>
      </div>
    </div>
  </form>
  <div id="preview-modal">
    <button class="btn preview-close" onclick="togglePreview()">Close Preview</button>
    <div class="preview-content">
      <h1 id="preview-title" style="font-size: 48px; font-weight: 800; margin-bottom: 40px;"></h1>
      <div id="preview-body" class="ql-editor"></div>
    </div>
  </div>

  <script src="https://cdn.jsdelivr.net/npm/quill@2.0.2/dist/quill.js"></script>
  <script src="https://unpkg.com/quill-blot-formatter@1.0.5/dist/quill-blot-formatter.min.js"></script>
  <script>
    function showFeedback(message, type = 'success') {
      let container = document.getElementById('toast-container');
      if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        document.body.appendChild(container);
      }

      const toast = document.createElement('div');
      toast.className = `toast-msg ${type}`;
      toast.innerText = message;

      container.appendChild(toast);

      setTimeout(() => toast.classList.add('show'), 10);
      setTimeout(() => {
        toast.classList.remove('show');
        setTimeout(() => toast.remove(), 300);
      }, 3500);
    }

    function toggleTheme() {
      const body = document.body;
      const currentTheme = body.getAttribute('data-theme');
      const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
      body.setAttribute('data-theme', newTheme);
      localStorage.setItem('theme', newTheme);
    }
    document.body.setAttribute('data-theme', localStorage.getItem('theme') || 'dark');

    function imageHandler() {
      var range = this.quill.getSelection();
      var value = prompt('What is the image URL? (Alternatively, drag and drop image directly)');
      if (value) {
        this.quill.insertEmbed(range.index, 'image', value, Quill.sources.USER);
      }
    }

    const BlockEmbed = Quill.import('blots/block/embed');
    class DividerBlot extends BlockEmbed {}
    DividerBlot.blotName = 'divider';
    DividerBlot.tagName = 'hr';
    Quill.register(DividerBlot);
    Quill.register('modules/blotFormatter', QuillBlotFormatter.default);
    const quill = new Quill('#editor', {
      theme: 'snow',
      placeholder: 'Start writing your story...',
      modules: {
        blotFormatter: {},
        toolbar: {
          container: [
            [{
              'font': []
            }, {
              'size': ['small', false, 'large', 'huge']
            }],
            [{
              'header': [1, 2, 3, 4, 5, 6, false]
            }],
            ['bold', 'italic', 'underline', 'strike'],
            [{
              'color': []
            }, {
              'background': []
            }],
            [{
              'script': 'sub'
            }, {
              'script': 'super'
            }],
            [{
              'align': []
            }],
            [{
              'list': 'ordered'
            }, {
              'list': 'bullet'
            }],
            [{
              'indent': '-1'
            }, {
              'indent': '+1'
            }],
            ['blockquote', 'code-block', 'divider'],
            ['link', 'image', 'video'],
            ['clean']
          ],
          handlers: {
            'divider': function() {
              let range = this.quill.getSelection(true);
              this.quill.insertText(range.index, '\n', Quill.sources.USER);
              this.quill.insertEmbed(range.index + 1, 'divider', true, Quill.sources.USER);
              this.quill.setSelection(range.index + 2, Quill.sources.SILENT);
            }
          }
        }
      }
    });

    const dividerButton = document.querySelector('.ql-divider');
    if (dividerButton) {
      dividerButton.innerHTML = '<svg viewBox="0 0 18 18"><line class="ql-stroke" x1="3" x2="15" y1="9" y2="9"></line></svg>';
    }
    quill.root.addEventListener('drop', e => {
      e.preventDefault();
      const files = e.dataTransfer.files;
      if (files.length > 0) uploadImage(files[0]);
    });

    quill.root.addEventListener('paste', e => {
      const items = e.clipboardData.items;
      for (let i = 0; i < items.length; i++) {
        if (items[i].type.indexOf('image') !== -1) {
          e.preventDefault();
          uploadImage(items[i].getAsFile());
        }
      }
    });

    function uploadImage(file) {
      let fd = new FormData();
      fd.append('image', file);

      let range = quill.getSelection(true);
      quill.insertText(range.index, 'Uploading image...', 'user');

      fetch('upload_image.php', {
          method: 'POST',
          body: fd
        })
        .then(r => r.json())
        .then(data => {
          quill.deleteText(range.index, 18);
          if (data.success) {
            quill.insertEmbed(range.index, 'image', data.url, 'user');
            showFeedback('Image uploaded successfully', 'success');
          } else {
            showFeedback('Upload failed: ' + data.message, 'danger');
          }
        })
        .catch(err => {
          quill.deleteText(range.index, 18);
          showFeedback('Network error during upload', 'danger');
        });
    }

    async function aiAction(action) {
      let text = '';
      let range = quill.getSelection();

      if (action === 'continue') {
        text = quill.getText(0, range ? range.index : quill.getLength());
      } else {
        if (!range || range.length === 0) {
          showFeedback('Please select some text first.', 'warning');
          return;
        }
        text = quill.getText(range.index, range.length);
      }

      if (!text.trim()) {
        showFeedback('Not enough text to process.', 'warning');
        return;
      }

      document.getElementById('ai-loading').style.display = 'inline-flex';

      try {
        const response = await fetch('ai_assistant.php', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            action,
            text
          })
        });
        const data = await response.json();

        if (data.success) {
          if (action === 'continue') {
            let insertIndex = range ? range.index : quill.getLength();
            quill.insertText(insertIndex, '\n' + data.text + '\n', 'user');
            quill.setSelection(insertIndex + data.text.length + 2);
          } else {
            quill.deleteText(range.index, range.length, 'user');
            quill.insertText(range.index, data.text, 'user');
            quill.setSelection(range.index, data.text.length);
          }
          showFeedback('AI text generated successfully!', 'success');
        } else {
          showFeedback(data.message || 'AI generation failed', 'danger');
        }
      } catch (err) {
        showFeedback('Network error calling AI', 'danger');
      } finally {
        document.getElementById('ai-loading').style.display = 'none';
      }
    }

    async function aiGenerateAllSEO(btn) {
      const text = quill.getText().trim();
      const title = document.getElementById('title-input').value.trim() || 'Untitled';

      if (!text || text.length < 50) {
        showFeedback('Please write at least a few sentences of content first.', 'warning');
        return;
      }

      const originalText = btn.innerText;
      btn.innerText = ' Analyzing & Generating...';
      btn.disabled = true;

      try {
        const response = await fetch('ai_assistant.php', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            action: 'generate_seo',
            title: title,
            text: text.substring(0, 5000) 
          })
        });
        const data = await response.json();

        if (data.success) {
          try {
            //strip any accidental markdown blocks that Gemini might include despite instructions
            let cleanJson = data.text.replace(/^```json/im, '').replace(/```$/m, '').trim();
            const seoData = JSON.parse(cleanJson);

            if (seoData.category) document.getElementById('seo_category').value = seoData.category;
            if (seoData.tags) document.getElementById('seo_tags').value = seoData.tags;
            if (seoData.excerpt) document.getElementById('seo_excerpt').value = seoData.excerpt;
            if (seoData.meta_title) document.getElementById('meta_title').value = seoData.meta_title;
            if (seoData.meta_description) document.getElementById('meta_description').value = seoData.meta_description;
            if (seoData.keywords) document.getElementById('seo_keywords').value = seoData.keywords;

            updateStats();
            document.getElementById('save-status').innerText = 'Unsaved changes...';
            document.getElementById('save-status').style.color = 'var(--text)';

            showFeedback('SEO & Settings automatically filled!', 'success');
          } catch (e) {
            console.error("AI Output Parse Error: ", data.text);
            showFeedback('AI returned an invalid format. Please try again.', 'danger');
          }
        } else {
          showFeedback(data.message || 'Failed to generate SEO data', 'danger');
        }
      } catch (err) {
        showFeedback('Network error calling AI', 'danger');
      } finally {
        btn.innerText = originalText;
        btn.disabled = false;
      }
    }

    quill.on('text-change', function(delta, oldDelta, source) {
      updateStats();
      document.getElementById('save-status').innerText = 'Unsaved changes...';
      document.getElementById('save-status').style.color = 'var(--text)';
    });

    document.getElementById('title-input').addEventListener('input', () => {
      document.getElementById('save-status').innerText = 'Unsaved changes...';
      document.getElementById('save-status').style.color = 'var(--text)';
    });

    function updateStats() {
      const text = quill.getText().trim();
      const words = text.length > 0 ? text.split(/\s+/).length : 0;
      document.getElementById('word-count').innerText = words + ' words';
      const mt = document.getElementById('meta_title').value.length;
      document.getElementById('mt-count').innerText = mt + '/60';
      const md = document.getElementById('meta_description').value.length;
      document.getElementById('md-count').innerText = md + '/160';

      generateTOC();
    }
    updateStats();

    function generateTOC() {
      const tocContainer = document.getElementById('toc');
      if (!tocContainer) return;
      tocContainer.innerHTML = '';
      const lines = quill.getLines();
      let foundHeader = false;

      lines.forEach((line, i) => {
        if (typeof line.formats === 'function') {
          const format = line.formats();
          if (format && format.header) {
            foundHeader = true;
            const text = line.domNode.innerText;
            if (text.trim() === '') return;

            const li = document.createElement('li');
            li.className = 'toc-h' + format.header;

            if (!line.domNode.id) {
              line.domNode.id = 'heading-' + i;
            }

            const a = document.createElement('a');
            a.href = '#' + line.domNode.id;
            a.innerText = text;
            a.onclick = (e) => {
              e.preventDefault();
              document.getElementById('scroll-wrapper').scrollTo({
                top: line.domNode.offsetTop - 100,
                behavior: 'smooth'
              });
            }

            li.appendChild(a);
            tocContainer.appendChild(li);
          }
        }
      });

      if (!foundHeader) {
        tocContainer.innerHTML = '<li style="color:var(--border);">No headings found.</li>';
      }
    }

    ['meta_title', 'meta_description'].forEach(id => {
      document.getElementById(id).addEventListener('input', updateStats);
    });

    // Local Storage Fallback for Crash Recovery
    const lsDraftKey = 'blog_draft_backup';

    // Restore from Local Storage if available and no blog ID is set yet
    window.addEventListener('DOMContentLoaded', () => {
      const blogIdInput = document.querySelector('input[name="blog_id"]').value;
      const savedDraft = localStorage.getItem(lsDraftKey);

      if (!blogIdInput && savedDraft) {
        try {
          const draftData = JSON.parse(savedDraft);
          if (draftData && (draftData.title || draftData.content)) {
            if (confirm('An unsaved draft was found from a previous session. Do you want to restore it?')) {
              if (draftData.title) document.getElementById('title-input').value = draftData.title;
              if (draftData.content) quill.root.innerHTML = draftData.content;
              updateStats();
              showFeedback('Draft restored successfully', 'success');
            } else {
              localStorage.removeItem(lsDraftKey);
            }
          }
        } catch (e) {
          console.error("Could not parse draft data");
        }
      }
    });

    let lastSaveData = '';

    function getFormData() {
      const blogForm = document.getElementById('blog-form');
      if (!blogForm) return '';
      const fd = new FormData(blogForm);
      fd.append('content', quill.root.innerHTML);
      return new URLSearchParams(fd).toString();
    }

    lastSaveData = getFormData();

    function autoSave() {
      // 1. Save to Database
      const currentData = getFormData();
      if (currentData !== lastSaveData) {
        saveBlog('draft', true);
      }

      // 2. Always persist current state to Local Storage just in case
      const blogIdInput = document.querySelector('input[name="blog_id"]').value;
      if (!blogIdInput) {
        // We only buffer entirely new posts. Alternatively, you could key by blog_id.
        localStorage.setItem(lsDraftKey, JSON.stringify({
          title: document.getElementById('title-input').value,
          content: quill.root.innerHTML
        }));
      }
    }

    setInterval(autoSave, 30000);

    async function saveBlog(status, isAuto = false) {
      if (!isAuto) {
        document.getElementById('save-status').innerText = 'Saving...';
        document.getElementById('save-status').style.color = 'var(--text)';
      }

      const blogForm = document.getElementById('blog-form');
      const fd = new FormData(blogForm);
      fd.append('content', quill.root.innerHTML);
      fd.append('status', status);

      if (!fd.get('excerpt') && quill.getText().trim().length > 0) {
        fd.set('excerpt', quill.getText().trim().substring(0, 150) + '...');
      }

      try {
        const res = await fetch('write.php', {
          method: 'POST',
          body: fd,
          headers: {
            'X-Requested-With': 'XMLHttpRequest'
          }
        });
        const data = await res.json();

        if (data.success) {
          lastSaveData = getFormData();
          document.querySelector('input[name="blog_id"]').value = data.blog_id;

          // Clear LocalStorage backup, changes are safely in DB now
          localStorage.removeItem(lsDraftKey);

          if (!window.location.search.includes('id=')) {
            window.history.replaceState({}, '', '?id=' + data.blog_id);
          }

          let text = isAuto ? 'Draft auto-saved' : 'Saved successfully';
          if (!isAuto && status === 'published') text = 'Published successfully!';

          document.getElementById('save-status').innerText = text;
          document.getElementById('save-status').style.color = '#4caf50';

          if (!isAuto && status === 'draft' && document.querySelector('button.btn-primary')) {
            location.reload();
          }
          if (!isAuto) showFeedback(text, 'success');
        } else {
          if (!isAuto) showFeedback(data.message, 'danger');
          document.getElementById('save-status').innerText = 'Save failed';
          document.getElementById('save-status').style.color = '#dc3545';
        }
      } catch (e) {
        if (!isAuto) {
          showFeedback('Network error saving blog.', 'danger');
          document.getElementById('save-status').innerText = 'Network Error';
          document.getElementById('save-status').style.color = '#dc3545';
        }
      }
    }

    function togglePreview() {
      const modal = document.getElementById('preview-modal');
      if (modal.classList.contains('show')) {
        modal.classList.remove('show');
      } else {
        document.getElementById('preview-title').innerText = document.getElementById('title-input').value || 'Untitled';
        document.getElementById('preview-body').innerHTML = quill.root.innerHTML;
        modal.classList.add('show');
      }
    }
  </script>
</body>

</html>