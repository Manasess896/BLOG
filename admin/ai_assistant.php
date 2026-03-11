<?php
require_once 'session_setup.php';

header('Content-Type: application/json');

if (empty($_SESSION['je_wewe_ni_admin'])) {
  echo json_encode(['success' => false, 'message' => 'Unauthorized']);
  exit;
}

//prevent empty or browser GET access
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header("HTTP/1.0 404 Not Found");
    if (file_exists(__DIR__ . '../404.php')) {
        include __DIR__ . '../404.php';
    }
    exit;
}

$input = json_decode(file_get_contents('php://input'), true);
$action = $input['action'] ?? '';
$text = $input['text'] ?? '';

if (empty($text) && !in_array($action, ['continue', 'expand', 'rewrite', 'meta_description', 'generate_seo'])) {
  echo json_encode(['success' => false, 'message' => 'Prompt text is required']);
  exit;
}

$apiKey = $_ENV['GEMINI_API_KEY'] ?? getenv('GEMINI_API_KEY');
if (empty($apiKey)) {
  echo json_encode(['success' => false, 'message' => 'GEMINI_API_KEY is not configured in .env']);
  exit;
}

//build the prompt based on action
$prompt = '';
$systemInstruction = "You are a direct and capable AI writing assistant. You must ONLY return the exact text requested. No conversational filler, no greetings, no introductory phrases, no markdown formatting blocks around the text, and no explanations. Just output the final prepared text.";

switch ($action) {
  case 'continue':
    $prompt = "Please seamlessly continue the following text. Add 1-2 paragraphs that logically follow the narrative or argument. Do not repeat what is already there. Text to continue:\n\n" . $text;
    break;
  case 'expand':
    $prompt = "Expand the following text by adding more detail, elaboration, and examples, while maintaining the original tone and intent. Text to expand:\n\n" . $text;
    break;
  case 'rewrite':
    $prompt = "Rewrite the following text to improve clarity, flow, and professionalism. Fix any grammar issues but keep the original meaning intact. Text to rewrite:\n\n" . $text;
    break;
  case 'meta_description':
    $prompt = "Create a compelling and SEO-friendly meta description summarizing the following blog content. Constraints: Exactly 120-160 characters long. No quotes. Content:\n\n" . $text;
    break;
  case 'generate_newsletter':
    $prompt = "Act as an engaging, friendly blog administrator. Draft a short, warm newsletter email to subscribers based on the following instruction. No subject line, no placeholders like [Your Name]. Instruction:\n\n" . $text;
    break;
  case 'generate_seo':
    $title = $input['title'] ?? 'Untitled';
    $prompt = "Analyze the following blog content. Return ONLY a valid, raw JSON object (without markdown blocks) containing exactly these string keys: 'category' (1 best-fit word, e.g., Technology), 'tags' (3-5 comma-separated words), 'excerpt' (compelling summary max 150 chars), 'meta_title' (SEO title max 60 chars), 'meta_description' (SEO description 120-160 chars), 'keywords' (4-6 comma-separated SEO keywords). Do not include any other text.\n\nTitle: $title\n\nContent:\n$text";
    break;
  case 'reply_email':
    $prompt = "Please draft a professional and polite email reply to the following message received from a user via a contact form. Keep it helpful, concise, and friendly. Do not include any markdown format or placeholders like [Your Name]. Just the email body text. Message:\n\n" . $text;
    break;
  default:
    $prompt = $text;
}

//we will use gemini-2.5-flash as it is the current stable model for text generation its free
$model = "gemini-2.5-flash";
$url = "https://generativelanguage.googleapis.com/v1beta/models/{$model}:generateContent?key=" . $apiKey;

$data = [
  "system_instruction" => [
    "parts" => [
      ["text" => $systemInstruction]
    ]
  ],
  "contents" => [
    [
      "parts" => [
        [
          "text" => $prompt
        ]
      ]
    ]
  ],
  "generationConfig" => [
    "temperature" => 0.7,
    "maxOutputTokens" => 1024,
  ]
];

$ch = curl_init($url);
curl_setopt($ch, CURLOPT_HTTPHEADER, ['Content-Type: application/json']);
curl_setopt($ch, CURLOPT_POST, true);
curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);


$response = curl_exec($ch);

if (curl_errno($ch)) {
  echo json_encode(['success' => false, 'message' => 'cURL error: ' . curl_error($ch)]);
  // curl_close is no longer required in PHP 8.0+
  exit;
}

$result = json_decode($response, true);

if (isset($result['error'])) {
  echo json_encode(['success' => false, 'message' => 'Gemini API Error: ' . ($result['error']['message'] ?? 'Unknown error')]);
  exit;
}

$generatedText = '';
if (!empty($result['candidates'][0]['content']['parts'][0]['text'])) {
  $generatedText = $result['candidates'][0]['content']['parts'][0]['text'];

  $generatedText = preg_replace('/^```[\s\S]*?\n/', '', $generatedText);
  $generatedText = preg_replace('/```$/', '', $generatedText);
}

echo json_encode(['success' => true, 'text' => trim($generatedText)]);
