<?php
require_once 'admin/session_setup.php';

use MongoDB\BSON\UTCDateTime;

function slugify($text, string $divider = '-')
{
  $text = preg_replace('~[^\pL\d]+~u', $divider, $text);
  $text = iconv('utf-8', 'us-ascii//TRANSLIT', $text);
  $text = preg_replace('~[^-\w]+~', '', $text);
  $text = trim($text, $divider);
  $text = preg_replace('~-+~', $divider, $text);
  $text = strtolower($text);
  if (empty($text)) {
    return 'n-a';
  }
  return $text;
}



try {
  $db = getAdminDb();

  $totalCount     = $db->blogs->countDocuments([]);
  $publishedCount = $db->blogs->countDocuments(['status' => 'published']);

  $debugInfo['total_docs_in_blogs']     = $totalCount;
  $debugInfo['published_docs_in_blogs'] = $publishedCount;



  $blogs = $db->blogs->find(
    ['status' => 'published'],
    ['sort' => ['created_at' => -1], 'limit' => 100]
  );
  $debugInfo['count'] = $publishedCount;
} catch (Exception $e) {
  $debugInfo['error'] = $e->getMessage();
  $blogs = [];
}

$baseUrl = $_ENV['BASE_URL'] ?? getenv('BASE_URL');
$baseUrl = rtrim($baseUrl, '/') . '/';

$protocol = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' ? "https" : "http";
$baseUrl = preg_replace('/^https?:\/\//i', $protocol . '://', $baseUrl);

//Universal Template Variables change this as needed for different pages, currently set for blog listing page
$siteName = "Nourish & Thrive";
$authorName = "Jane Doe";
$authorRole = "Certified Nutritionist";
$siteDescription = "Expert advice on holistic nutrition, healthy recipes, and wellness tips for a vibrant life.";
$defaultImage = $baseUrl . "images/company_logo.jpeg";

$pageTitle = "Blog - " . $authorName;
$pageDesc = $siteDescription;
$pageUrl = $baseUrl . "blog";
$pageImage = $defaultImage;
?>
<!DOCTYPE html>
<html lang="en">

<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <base href="<?= htmlspecialchars($baseUrl) ?>">
  <title><?= htmlspecialchars($pageTitle) ?></title>
  <meta name="description" content="<?= htmlspecialchars($pageDesc) ?>">
  <meta name="author" content="<?= htmlspecialchars($authorName) ?>">
  <meta property="og:title" content="<?= htmlspecialchars($pageTitle) ?>">
  <meta property="og:description" content="<?= htmlspecialchars($pageDesc) ?>">
  <meta property="og:url" content="<?= htmlspecialchars($pageUrl) ?>">
  <meta property="og:image" content="<?= htmlspecialchars($pageImage) ?>">
  <meta property="og:type" content="website">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="<?= htmlspecialchars($pageTitle) ?>">
  <meta name="twitter:description" content="<?= htmlspecialchars($pageDesc) ?>">
  <meta name="twitter:image" content="<?= htmlspecialchars($pageImage) ?>">
  <link rel="icon" href="<?= htmlspecialchars($pageImage) ?>" type="image/jpeg">
  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600&family=Merriweather:ital,wght@0,300;0,400;0,700;1,300&display=swap" rel="stylesheet">
  <style>
    /* Make Google Translate responsive */
    #google_translate_element {
      overflow: hidden;
      max-width: 100%;
    }

    #google_translate_element select {
      max-width: 100%;
      padding: 5px;
      border-radius: 4px;
    }

    /* Hide the top Google Translate banner */
    .goog-te-banner-frame.skiptranslate {
      display: none !important;
    }

    body {
      top: 0px !important;
    }
  </style>
</head>

<body>


  <div class="container main-document">
    <header class="d-flex flex-wrap justify-content-between align-items-center py-4 mb-5 border-bottom">
      <div class="col-md-6 mb-2 mb-md-0">
        <a href="/" class="d-inline-flex flex-column link-body-emphasis text-decoration-none">
          <span class="fs-4 fw-bold text-uppercase name-brand"><?= htmlspecialchars($authorName) ?></span>
          <span class="small text-muted text-uppercase ls-1"><?= htmlspecialchars($authorRole) ?></span>
        </a>
      </div>
      <ul class="nav col-12 col-md-auto mb-2 justify-content-center mb-md-0">
        <li><a href="home" class="nav-link px-3 text-dark">Home</a></li>

        <li><a href="contact-us" class="nav-link px-3 text-dark">Contact</a></li>
        <li><a href="write" class="nav-link px-3 text-dark">Write (Demo)</a></li>
        <li><div id="google_translate_element" class="nav-link px-3"></div></li>

      </ul>
    </header>
<div style="color:black; border-radius:2px; border:2px black;font-size:15px;"> <a href="write.php">click here </a> to see a demo fo the writting interface ,this is for demo purposes only. in a production case this page is under the login page where it needs authentication  </div>
    <div class="row mb-5">
      <div class="col-lg-8">
        <h1 class="display-5 fw-normal mb-4 serif-font">Nutritional Insights</h1>
        <p class="lead text-secondary">Thoughts on healthy eating, mindful living, and nourishing your body.</p>
      </div>
      <div class="col-lg-4 text-end align-self-end">
        <?php if (isset($_SESSION['user_id'])): ?>

        <?php endif; ?>
      </div>
    </div>

    <?php if (!empty($blogs)): ?>
      <div class="row g-5">
        <?php foreach ($blogs as $blog): ?>
          <?php
          $excerpt = $blog['excerpt'] ?? '';
          if ($excerpt === '' && !empty($blog['content'])) {
            $excerpt = substr(strip_tags((string)$blog['content']), 0, 180) . '...';
          }
          $blogLink = "blog/" . (string)$blog['_id'] . "/" . slugify($blog['title'] ?? 'untitled');
          ?>
          <div class="col-md-12 border-bottom pb-4 mb-4">
            <div class="mb-2 text-uppercase small ls-1 text-muted">
              <?= isset($blog['created_at']) ? $blog['created_at']->toDateTime()->format('M j, Y') : '' ?>
              · <?= htmlspecialchars($blog['category'] ?? 'General') ?>
            </div>

            <?php if (!empty($blog['featured_image_id'])): ?>
              <div style="margin-bottom: 1rem;">
                <a href="<?= $blogLink ?>">
                  <img src="serve_image.php?id=<?= htmlspecialchars((string)$blog['featured_image_id']) ?>" alt="<?= htmlspecialchars($blog['title'] ?? 'Blog image') ?>" style="width: 100%; height: 240px; object-fit: cover; border-radius: 8px;">
                </a>
              </div>
            <?php endif; ?>

            <h2 class="serif-font mb-2">
              <a class="text-dark text-decoration-none hover-underline" href="<?= $blogLink ?>">
                <?= htmlspecialchars($blog['title'] ?? 'Untitled') ?>
              </a>
            </h2>
            <p class="mb-3 text-secondary"><?= htmlspecialchars($excerpt) ?></p>

            <?php if (!empty($blog['tags']) && is_array($blog['tags'])): ?>
              <div class="mb-3">
                <?php foreach ($blog['tags'] as $tag): ?>
                  <span class="stack-badge"><?= htmlspecialchars((string)$tag) ?></span>
                <?php endforeach; ?>
              </div>
            <?php endif; ?>

            <a href="<?= $blogLink ?>" class="text-decoration-none small fw-bold text-uppercase ls-1 text-dark">Read Article &rarr;</a>
          </div>
        <?php endforeach; ?>
      </div>
    <?php else: ?>
      <div class="alert alert-light border">No published blogs yet.</div>
    <?php endif; ?>

    <div class="p-5 mb-4 mt-5 bg-light rounded-3 text-center border">
      <h2 class="fw-bold mb-3 serif-font">Subscribe to our Newsletter</h2>
      <p class="text-secondary mb-4">Get the latest articles and insights delivered straight to your inbox.</p>
      <form id="subscribeForm" class="d-flex justify-content-center m-auto" style="max-width: 500px;" onsubmit="handleSubscribe(event)">
        <input type="email" id="subscribeEmail" class="form-control me-2" placeholder="Email address" required>
        <button type="submit" class="btn btn-dark" id="subscribeBtn">Subscribe</button>
      </form>
      <div id="subscribeMessage" class="mt-3 small d-none"></div>
    </div>

    <footer class="pt-5 mt-5 text-muted border-top">
      <div class="row">
        <div class="col-md-4 mb-3 mb-md-0">
          &copy; <?= date('Y') ?> <?= htmlspecialchars($authorName) ?>.
        </div>
        <div class="col-md-4 text-center mb-3 mb-md-0">
          <a href="#" class="text-muted text-decoration-none me-3" target="_blank">Instagram</a>
          <a href="#" class="text-muted text-decoration-none me-3" target="_blank">Facebook</a>
          <a href="#" class="text-muted text-decoration-none me-3" target="_blank">Pinterest</a>
          <a href="#" class="text-muted text-decoration-none" target="_blank">Twitter / X</a>
        </div>
        <div class="col-md-4 text-md-end">
          <a href="#" class="text-muted text-decoration-none">Back to top</a>
        </div>
      </div>
      <a href="https://manases.space/" target="_blank" style="position: fixed; bottom: 10px; right: 10px; display: flex; align-items: center; background: white; padding: 5px 10px; border-radius: 5px; box-shadow: 0 2px 5px rgba(0,0,0,0.2); text-decoration: none; color: #333; z-index: 9999; font-size: 12px; font-weight: bold; border: 1px solid #ddd;">
        website by manases
      </a>
    </footer>
  </div>
  
  <script>
    async function handleSubscribe(event) {
      event.preventDefault();
      let email = document.getElementById('subscribeEmail').value;
      email = email ? email.trim() : '';
      
      const btn = document.getElementById('subscribeBtn');
      const messageDiv = document.getElementById('subscribeMessage');
      
      if (!email || !/\S+@\S+\.\S+/.test(email)) {
          messageDiv.className = 'mt-3 small text-danger';
          messageDiv.innerText = 'Please enter a valid email address.';
          messageDiv.classList.remove('d-none');
          return;
      }
      
      btn.disabled = true;
      btn.innerText = 'Subscribing...';
      
      try {
        const formData = new FormData();
        formData.append('email', email);
        
        const response = await fetch('subscribe.php', {
          method: 'POST',
          body: formData
        });
        
        const result = await response.json();
        messageDiv.className = 'mt-3 small ' + (result.success ? 'text-success' : 'text-danger');
        messageDiv.innerText = result.message;
        if (result.success) document.getElementById('subscribeForm').reset();
      } catch (error) {
        messageDiv.className = 'mt-3 small text-danger';
        messageDiv.innerText = 'An error occurred. Please try again.';
      } finally {
        messageDiv.classList.remove('d-none');
        btn.disabled = false;
        btn.innerText = 'Subscribe';
      }
    }
  </script>
  <script type="text/javascript">
    function googleTranslateElementInit() {
      new google.translate.TranslateElement({
        pageLanguage: 'en'
      }, 'google_translate_element');
    }
  </script>
  <script type="text/javascript" src="//translate.google.com/translate_a/element.js?cb=googleTranslateElementInit"></script>
</body>

</html>
