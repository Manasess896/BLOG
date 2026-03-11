<?php
http_response_code(404);
$baseDir = str_replace('\\', '/', rtrim(dirname($_SERVER['SCRIPT_NAME']), '/\\'));
$baseUrl = !empty($baseDir) ? $baseDir . '/' : '/';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>404 - Page Not Found</title>
    <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600&family=Merriweather:ital,wght@0,300;0,400;0,700;1,300&display=swap" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        body {
            font-family: 'Inter', sans-serif;
            background-color: #f8f9fa;
            color: #212529;
            height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0;
        }
        h1, .h1 {
            font-family: 'Space Grotesk', sans-serif;
            font-weight: 700;
        }
        .error-code {
            font-size: 8rem;
            color: #adb5bd;
            line-height: 1;
        }
        .btn-home {
            background-color: #212529;
            color: white;
            padding: 0.75rem 1.5rem;
            border-radius: 5px;
            font-weight: 500;
            text-decoration: none;
            transition: background-color 0.2s;
        }
        .btn-home:hover {
            background-color: #343a40;
            color: white;
        }
    </style>
</head>
<body>
    <div class="text-center">
        <div class="error-code mb-3">404</div>
        <h1 class="mb-4">Oops! Page not found.</h1>
        <p class="lead mb-5 text-muted">The page you are looking for might have been removed, had its name changed, or is temporarily unavailable.</p>
        <a href="<?php echo $baseUrl; ?>home" class="btn-home">Return to Homepage</a>
    </div>
</body>
</html>
