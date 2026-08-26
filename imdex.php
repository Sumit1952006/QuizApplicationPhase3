<?php
declare(strict_types=1);

/*
 * Quiz Application - Phase 3
 * A self-contained PHP 8.1+ example using PDO with SQLite.
 * Start it with: php -S localhost:8000
 * Set QUIZ_ADMIN_REGISTRATION_KEY before registering an admin account.
 */

$isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => $isHttps,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function normalise(string $value): string
{
    return preg_replace('/\s+/', ' ', trim($value)) ?? '';
}

function textLength(string $value): int
{
    return function_exists('mb_strlen') ? mb_strlen($value) : strlen($value);
}

function lowerCase(string $value): string
{
    return function_exists('mb_strtolower') ? mb_strtolower($value) : strtolower($value);
}

function csrfToken(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verifyCsrf(): void
{
    $submitted = (string) ($_POST['csrf_token'] ?? '');
    if (empty($_SESSION['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $submitted)) {
        http_response_code(400);
        exit('Invalid form request. Please go back and try again.');
    }
}

function redirectTo(string $url): never
{
    header('Location: ' . $url);
    exit;
}

function addFlash(string $type, string $message): void
{
    $_SESSION['flash'][] = ['type' => $type, 'message' => $message];
}

function takeFlash(): array
{
    $flash = $_SESSION['flash'] ?? [];
    unset($_SESSION['flash']);
    return $flash;
}

function allowedPageSize(mixed $value): int
{
    $size = filter_var($value, FILTER_VALIDATE_INT);
    return in_array($size, [5, 10, 20, 50], true) ? $size : 10;
}

function httpsRequest(): bool
{
    return !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
}

function savePageSizePreference(int $perPage): void
{
    // 30 days is a sensible, limited lifetime for a non-sensitive display preference.
    setcookie('questions_per_page', (string) $perPage, [
        'expires' => time() + (30 * 24 * 60 * 60),
        'path' => '/',
        'secure' => httpsRequest(), // Must be true in production HTTPS.
        'httponly' => true,          // The server, not JavaScript, reads this preference.
        'samesite' => 'Lax',
    ]);
}

function currentUser(PDO $pdo): ?array
{
    $userId = $_SESSION['user_id'] ?? null;
    if (!is_int($userId) && !ctype_digit((string) $userId)) {
        return null;
    }

    $statement = $pdo->prepare('SELECT id, name, email, role FROM users WHERE id = :id');
    $statement->execute([':id' => (int) $userId]);
    $user = $statement->fetch();

    if (!$user) {
        unset($_SESSION['user_id'], $_SESSION['role']);
        return null;
    }

    $_SESSION['role'] = $user['role'];
    return $user;
}

function requireLogin(PDO $pdo): array
{
    $user = currentUser($pdo);
    if (!$user) {
        addFlash('error', 'Please sign in first.');
        redirectTo('index.php?view=login');
    }
    return $user;
}

function requireAdmin(PDO $pdo): array
{
    $user = requireLogin($pdo);
    if ($user['role'] !== 'admin') {
        http_response_code(403);
        exit('Forbidden: this page is for administrators only.');
    }
    return $user;
}

function optionList(array $question): array
{
    $options = json_decode($question['options_json'], true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($options) || count($options) !== 4) {
        throw new RuntimeException('Stored question has invalid options.');
    }
    return $options;
}

function fetchQuestionsByIds(PDO $pdo, array $ids): array
{
    $ids = array_values(array_filter($ids, static fn ($id): bool => is_int($id) || ctype_digit((string) $id)));
    if ($ids === []) {
        return [];
    }
    $placeholders = implode(', ', array_fill(0, count($ids), '?'));
    $statement = $pdo->prepare("SELECT id, question, options_json, correct_option FROM questions WHERE id IN ($placeholders)");
    $statement->execute(array_map('intval', $ids));
    $byId = [];
    foreach ($statement->fetchAll() as $question) {
        $byId[(int) $question['id']] = $question;
    }

    // Preserve the random order saved in the session.
    $ordered = [];
    foreach ($ids as $id) {
        $id = (int) $id;
        if (isset($byId[$id])) {
            $ordered[] = $byId[$id];
        }
    }
    return $ordered;
}

$dataDirectory = __DIR__ . DIRECTORY_SEPARATOR . 'data';
if (!is_dir($dataDirectory) && !mkdir($dataDirectory, 0700, true) && !is_dir($dataDirectory)) {
    throw new RuntimeException('Cannot create the application data directory.');
}

$pdo = new PDO('sqlite:' . $dataDirectory . DIRECTORY_SEPARATOR . 'quiz.sqlite');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
$pdo->exec('PRAGMA foreign_keys = ON');
$pdo->exec(<<<'SQL'
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS questions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    question TEXT NOT NULL UNIQUE,
    options_json TEXT NOT NULL,
    correct_option INTEGER NOT NULL CHECK (correct_option BETWEEN 0 AND 3),
    created_by INTEGER NULL REFERENCES users(id),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS quiz_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NULL REFERENCES users(id),
    guest_attempt_token TEXT NULL,
    score INTEGER NOT NULL CHECK (score >= 0),
    total_questions INTEGER NOT NULL CHECK (total_questions > 0),
    attempted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (
        (user_id IS NOT NULL AND guest_attempt_token IS NULL)
        OR (user_id IS NULL AND guest_attempt_token IS NOT NULL)
    )
);
SQL);

$questionCount = (int) $pdo->query('SELECT COUNT(*) FROM questions')->fetchColumn();
if ($questionCount === 0) {
    $seed = $pdo->prepare(
        'INSERT INTO questions (question, options_json, correct_option, created_by) VALUES (:question, :options, :correct_option, NULL)'
    );
    $seedQuestions = [
        ['Which HTML element creates a hyperlink?', ['<link>', '<a>', '<href>', '<url>'], 1],
        ['Which PHP function starts a session?', ['start_session()', 'session_start()', 'open_session()', 'begin_session()'], 1],
        ['Which HTTP method creates a new question?', ['GET', 'POST', 'HEAD', 'OPTIONS'], 1],
        ['What protects a form from cross-site request forgery?', ['A CSRF token', 'A cookie name', 'A CSS class', 'A URL fragment'], 0],
        ['Which cookie flag blocks JavaScript access?', ['Secure', 'HttpOnly', 'SameSite', 'Path'], 1],
    ];
    foreach ($seedQuestions as [$question, $options, $correctOption]) {
        $seed->execute([
            ':question' => $question,
            ':options' => json_encode($options, JSON_THROW_ON_ERROR),
            ':correct_option' => $correctOption,
        ]);
    }
}

// A secret is required before anyone can register an administrator.
$adminRegistrationKey = getenv('QUIZ_ADMIN_REGISTRATION_KEY') ?: '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verifyCsrf();
    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'save_preference') {
        $perPage = allowedPageSize($_POST['per_page'] ?? null);
        savePageSizePreference($perPage);
        addFlash('success', "Question-list preference saved: {$perPage} per page.");
        redirectTo('index.php?view=questions');
    }

    if ($action === 'register') {
        $name = normalise((string) ($_POST['name'] ?? ''));
        $email = lowerCase(normalise((string) ($_POST['email'] ?? '')));
        $password = (string) ($_POST['password'] ?? '');
        $accountType = (string) ($_POST['account_type'] ?? 'user');
        $registrationKey = (string) ($_POST['admin_registration_key'] ?? '');
        $errors = [];

        if (textLength($name) < 2 || textLength($name) > 100) {
            $errors[] = 'Name must contain 2 to 100 characters.';
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || textLength($email) > 254) {
            $errors[] = 'Enter a valid email address.';
        }
        if (strlen($password) < 12 || strlen($password) > 72) {
            $errors[] = 'Password must contain 12 to 72 characters.';
        }
        if (!in_array($accountType, ['user', 'admin'], true)) {
            $errors[] = 'Invalid account type.';
        }
        if ($accountType === 'admin' && ($adminRegistrationKey === '' || !hash_equals($adminRegistrationKey, $registrationKey))) {
            $errors[] = 'The administrator registration key is invalid or has not been configured.';
        }

        if ($errors !== []) {
            $_SESSION['register_errors'] = $errors;
            $_SESSION['register_old'] = ['name' => $name, 'email' => $email, 'account_type' => $accountType];
            redirectTo('index.php?view=register');
        }

        try {
            $statement = $pdo->prepare(
                'INSERT INTO users (name, email, password_hash, role) VALUES (:name, :email, :password_hash, :role)'
            );
            $statement->execute([
                ':name' => $name,
                ':email' => $email,
                ':password_hash' => password_hash($password, PASSWORD_DEFAULT),
                ':role' => $accountType,
            ]);
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int) $pdo->lastInsertId();
            $_SESSION['role'] = $accountType;
            addFlash('success', 'Account created and signed in.');
            redirectTo($accountType === 'admin' ? 'index.php?view=admin' : 'index.php?view=profile');
        } catch (PDOException $exception) {
            $_SESSION['register_errors'] = ['That email address is already registered.'];
            $_SESSION['register_old'] = ['name' => $name, 'email' => $email, 'account_type' => $accountType];
            redirectTo('index.php?view=register');
        }
    }

    if ($action === 'login') {
        $email = lowerCase(normalise((string) ($_POST['email'] ?? '')));
        $password = (string) ($_POST['password'] ?? '');
        $statement = $pdo->prepare('SELECT id, password_hash, role FROM users WHERE email = :email');
        $statement->execute([':email' => $email]);
        $account = $statement->fetch();

        if (!$account || !password_verify($password, $account['password_hash'])) {
            addFlash('error', 'Invalid email or password.');
            redirectTo('index.php?view=login');
        }

        session_regenerate_id(true);
        $_SESSION['user_id'] = (int) $account['id'];
        $_SESSION['role'] = $account['role'];
        addFlash('success', 'Signed in successfully.');
        redirectTo($account['role'] === 'admin' ? 'index.php?view=admin' : 'index.php?view=profile');
    }

    if ($action === 'logout') {
        // Logout changes authentication state, so it is intentionally POST and CSRF-protected.
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], (bool) $params['secure'], (bool) $params['httponly']);
        }
        session_destroy();
        redirectTo('index.php');
    }

    if ($action === 'add_question') {
        $admin = requireAdmin($pdo);
        $questionText = normalise((string) ($_POST['question'] ?? ''));
        $optionsInput = $_POST['options'] ?? [];
        $options = is_array($optionsInput)
            ? array_map(static fn ($option): string => normalise((string) $option), $optionsInput)
            : [];
        $correctOption = filter_var($_POST['correct_option'] ?? null, FILTER_VALIDATE_INT);
        $errors = [];

        if ($questionText === '') {
            $errors[] = 'Question is required.';
        } elseif (textLength($questionText) > 50) {
            $errors[] = 'Question must be 50 characters or fewer.';
        }
        if (count($options) !== 4) {
            $errors[] = 'Exactly four options are required.';
        }
        foreach ($options as $number => $option) {
            if ($option === '') {
                $errors[] = 'Option ' . ($number + 1) . ' cannot be empty.';
            } elseif (textLength($option) > 50) {
                $errors[] = 'Option ' . ($number + 1) . ' must be 50 characters or fewer.';
            }
        }
        if ($correctOption === false || $correctOption < 0 || $correctOption > 3) {
            $errors[] = 'Choose exactly one correct option.';
        }

        $duplicate = $pdo->prepare('SELECT 1 FROM questions WHERE lower(question) = lower(:question)');
        $duplicate->execute([':question' => $questionText]);
        if ($duplicate->fetchColumn()) {
            $errors[] = 'This question already exists and was not added.';
        }

        if ($errors !== []) {
            $_SESSION['question_errors'] = $errors;
            $_SESSION['question_old'] = ['question' => $questionText, 'options' => $options, 'correct_option' => $correctOption];
            redirectTo('index.php?view=admin');
        }

        $statement = $pdo->prepare(
            'INSERT INTO questions (question, options_json, correct_option, created_by)
             VALUES (:question, :options, :correct_option, :created_by)'
        );
        $statement->execute([
            ':question' => $questionText,
            ':options' => json_encode($options, JSON_THROW_ON_ERROR),
            ':correct_option' => $correctOption,
            ':created_by' => (int) $admin['id'],
        ]);
        addFlash('success', 'Question added successfully.');
        redirectTo('index.php?view=admin');
    }

    if ($action === 'start_quiz') {
        $ids = $pdo->query('SELECT id FROM questions ORDER BY RANDOM() LIMIT 5')->fetchAll(PDO::FETCH_COLUMN);
        if ($ids === []) {
            addFlash('error', 'There are no questions available.');
            redirectTo('index.php?view=questions');
        }
        $_SESSION['quiz_question_ids'] = array_map('intval', $ids);
        redirectTo('index.php?view=take_quiz');
    }

    if ($action === 'submit_quiz') {
        $questions = fetchQuestionsByIds($pdo, $_SESSION['quiz_question_ids'] ?? []);
        if ($questions === []) {
            addFlash('error', 'Your quiz session expired. Please start again.');
            redirectTo('index.php?view=questions');
        }

        $answers = $_POST['answers'] ?? [];
        $answers = is_array($answers) ? $answers : [];
        $score = 0;
        foreach ($questions as $question) {
            $answer = filter_var($answers[$question['id']] ?? null, FILTER_VALIDATE_INT);
            if ($answer !== false && $answer === (int) $question['correct_option']) {
                $score++;
            }
        }

        $user = currentUser($pdo);
        $guestToken = null;
        if (!$user) {
            $_SESSION['guest_attempt_token'] ??= bin2hex(random_bytes(16));
            $guestToken = $_SESSION['guest_attempt_token'];
        }

        $statement = $pdo->prepare(
            'INSERT INTO quiz_attempts (user_id, guest_attempt_token, score, total_questions)
             VALUES (:user_id, :guest_attempt_token, :score, :total_questions)'
        );
        if ($user) {
            $statement->bindValue(':user_id', (int) $user['id'], PDO::PARAM_INT);
            $statement->bindValue(':guest_attempt_token', null, PDO::PARAM_NULL);
        } else {
            $statement->bindValue(':user_id', null, PDO::PARAM_NULL);
            $statement->bindValue(':guest_attempt_token', $guestToken, PDO::PARAM_STR);
        }
        $statement->bindValue(':score', $score, PDO::PARAM_INT);
        $statement->bindValue(':total_questions', count($questions), PDO::PARAM_INT);
        $statement->execute();

        unset($_SESSION['quiz_question_ids']);
        $_SESSION['last_result'] = ['score' => $score, 'total' => count($questions)];
        redirectTo($user ? 'index.php?view=profile' : 'index.php?view=results');
    }
}

$view = (string) ($_GET['view'] ?? 'home');
$user = currentUser($pdo);
$flash = takeFlash();

if ($view === 'questions') {
    $perPage = allowedPageSize($_COOKIE['questions_per_page'] ?? 10);
    $totalQuestions = (int) $pdo->query('SELECT COUNT(*) FROM questions')->fetchColumn();
    $totalPages = max(1, (int) ceil($totalQuestions / $perPage));
    $requestedPage = filter_var($_GET['page'] ?? 1, FILTER_VALIDATE_INT);
    $page = max(1, min($totalPages, $requestedPage === false ? 1 : $requestedPage));
    $offset = ($page - 1) * $perPage;
    $statement = $pdo->prepare('SELECT id, question, options_json, correct_option FROM questions ORDER BY id LIMIT :limit OFFSET :offset');
    $statement->bindValue(':limit', $perPage, PDO::PARAM_INT);
    $statement->bindValue(':offset', $offset, PDO::PARAM_INT);
    $statement->execute();
    $listedQuestions = $statement->fetchAll();
}

if ($view === 'take_quiz') {
    $quizQuestions = fetchQuestionsByIds($pdo, $_SESSION['quiz_question_ids'] ?? []);
    if ($quizQuestions === []) {
        addFlash('error', 'Start a quiz first.');
        redirectTo('index.php?view=questions');
    }
}

if ($view === 'profile') {
    $profileUser = requireLogin($pdo);
    $statement = $pdo->prepare(
        'SELECT score, total_questions, attempted_at FROM quiz_attempts WHERE user_id = :user_id ORDER BY attempted_at DESC'
    );
    $statement->execute([':user_id' => (int) $profileUser['id']]);
    $profileAttempts = $statement->fetchAll();
}

if ($view === 'admin') {
    $adminUser = requireAdmin($pdo);
    $questionErrors = $_SESSION['question_errors'] ?? [];
    $questionOld = $_SESSION['question_old'] ?? ['question' => '', 'options' => ['', '', '', ''], 'correct_option' => null];
    unset($_SESSION['question_errors'], $_SESSION['question_old']);
}

if ($view === 'dashboard') {
    $adminUser = requireAdmin($pdo);
    $dashboard = [
        'total_attempts' => (int) $pdo->query('SELECT COUNT(*) FROM quiz_attempts')->fetchColumn(),
        'guest_attempts' => (int) $pdo->query('SELECT COUNT(*) FROM quiz_attempts WHERE user_id IS NULL')->fetchColumn(),
        'registered_users' => (int) $pdo->query('SELECT COUNT(DISTINCT user_id) FROM quiz_attempts WHERE user_id IS NOT NULL')->fetchColumn(),
    ];
    $userAttempts = $pdo->query(
        'SELECT u.name, u.email, COUNT(a.id) AS attempt_count, ROUND(AVG(a.score), 2) AS average_score
         FROM users u LEFT JOIN quiz_attempts a ON a.user_id = u.id
         GROUP BY u.id, u.name, u.email
         ORDER BY attempt_count DESC, u.name'
    )->fetchAll();
    $recentAttempts = $pdo->query(
        'SELECT a.score, a.total_questions, a.attempted_at, u.name,
                CASE WHEN a.user_id IS NULL THEN \'Guest\' ELSE \'Registered\' END AS participant_type
         FROM quiz_attempts a LEFT JOIN users u ON u.id = a.user_id
         ORDER BY a.attempted_at DESC LIMIT 50'
    )->fetchAll();
}

if ($view === 'register') {
    $registerErrors = $_SESSION['register_errors'] ?? [];
    $registerOld = $_SESSION['register_old'] ?? ['name' => '', 'email' => '', 'account_type' => 'user'];
    unset($_SESSION['register_errors'], $_SESSION['register_old']);
}
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Quiz Application - Phase 3</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 1000px; margin: 2rem auto; padding: 0 1rem; color: #172033; }
    nav { display: flex; gap: .9rem; align-items: center; flex-wrap: wrap; border-bottom: 1px solid #d7dce5; padding-bottom: .8rem; }
    nav form { display: inline; } section, article { border: 1px solid #d7dce5; border-radius: 8px; padding: 1.2rem; margin: 1rem 0; }
    label { display: block; margin: .7rem 0; } input, select { width: min(100%, 560px); padding: .45rem; }
    .option { width: auto; } button { padding: .55rem .9rem; cursor: pointer; }
    .success { color: #075c34; } .error { color: #a71d2a; } .muted { color: #596579; }
    table { border-collapse: collapse; width: 100%; } th, td { border: 1px solid #d7dce5; padding: .5rem; text-align: left; }
    .stats { display: flex; gap: 1rem; flex-wrap: wrap; } .stat { padding: 1rem; border-radius: 7px; background: #eef3fa; min-width: 150px; }
  </style>
</head>
<body>
  <h1>Quiz Application - Phase 3</h1>
  <nav>
    <a href="index.php">Home</a>
    <a href="index.php?view=questions">Questions</a>
    <?php if ($user): ?>
      <a href="index.php?view=profile">My profile</a>
      <?php if ($user['role'] === 'admin'): ?>
        <a href="index.php?view=admin">Admin questions</a>
        <a href="index.php?view=dashboard">Dashboard</a>
      <?php endif; ?>
      <span class="muted">Signed in as <?= h($user['name']) ?> (<?= h($user['role']) ?>)</span>
      <form method="post" action="index.php">
        <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
        <button name="action" value="logout" type="submit">Log out</button>
      </form>
    <?php else: ?>
      <a href="index.php?view=login">Sign in</a>
      <a href="index.php?view=register">Register</a>
    <?php endif; ?>
  </nav>

  <?php foreach ($flash as $item): ?>
    <p class="<?= $item['type'] === 'error' ? 'error' : 'success' ?>"><?= h($item['message']) ?></p>
  <?php endforeach; ?>

  <?php if ($view === 'home'): ?>
    <section>
      <h2>Welcome</h2>
      <p>Guests and signed-in users can take the quiz. Only administrators can add questions and view the results dashboard.</p>
      <p><a href="index.php?view=questions">Browse questions and start a quiz</a>.</p>
    </section>

  <?php elseif ($view === 'questions'): ?>
    <section>
      <h2>Question list</h2>
      <form method="post" action="index.php">
        <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
        <label>Questions per page
          <select name="per_page">
            <?php foreach ([5, 10, 20, 50] as $size): ?>
              <option value="<?= $size ?>" <?= $perPage === $size ? 'selected' : '' ?>><?= $size ?></option>
            <?php endforeach; ?>
          </select>
        </label>
        <button name="action" value="save_preference" type="submit">Save preference</button>
      </form>

      <?php foreach ($listedQuestions as $number => $question): ?>
        <article>
          <strong><?= h((string) (($offset ?? 0) + $number + 1)) ?>.</strong> <?= h($question['question']) ?>
        </article>
      <?php endforeach; ?>

      <p>Page <?= $page ?> of <?= $totalPages ?>.</p>
      <?php if ($page > 1): ?><a href="index.php?view=questions&amp;page=<?= $page - 1 ?>">Previous</a><?php endif; ?>
      <?php if ($page < $totalPages): ?><a href="index.php?view=questions&amp;page=<?= $page + 1 ?>">Next</a><?php endif; ?>

      <form method="post" action="index.php" style="margin-top: 1rem;">
        <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
        <button name="action" value="start_quiz" type="submit">Start a random quiz</button>
      </form>
    </section>

  <?php elseif ($view === 'take_quiz'): ?>
    <section>
      <h2>Take the quiz</h2>
      <form method="post" action="index.php">
        <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
        <input type="hidden" name="action" value="submit_quiz">
        <?php foreach ($quizQuestions as $number => $question): ?>
          <?php $options = optionList($question); ?>
          <article>
            <h3><?= $number + 1 ?>. <?= h($question['question']) ?></h3>
            <?php foreach ($options as $index => $option): ?>
              <label><input class="option" type="radio" name="answers[<?= (int) $question['id'] ?>]" value="<?= $index ?>"> <?= h($option) ?></label>
            <?php endforeach; ?>
          </article>
        <?php endforeach; ?>
        <button type="submit">Submit quiz</button>
      </form>
    </section>

  <?php elseif ($view === 'results'): ?>
    <?php $lastResult = $_SESSION['last_result'] ?? null; ?>
    <section>
      <h2>Quiz result</h2>
      <?php if (is_array($lastResult)): ?>
        <p>You scored <strong><?= (int) $lastResult['score'] ?> / <?= (int) $lastResult['total'] ?></strong>.</p>
      <?php else: ?>
        <p>No recent quiz result is available.</p>
      <?php endif; ?>
      <p><a href="index.php?view=questions">Take another quiz</a> or <a href="index.php?view=register">register</a> to keep results in a profile.</p>
    </section>

  <?php elseif ($view === 'register'): ?>
    <section>
      <h2>Register</h2>
      <?php foreach ($registerErrors as $error): ?><p class="error"><?= h($error) ?></p><?php endforeach; ?>
      <form method="post" action="index.php" novalidate>
        <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
        <input type="hidden" name="action" value="register">
        <label>Name <input name="name" required maxlength="100" value="<?= h((string) $registerOld['name']) ?>"></label>
        <label>Email <input name="email" type="email" required maxlength="254" value="<?= h((string) $registerOld['email']) ?>"></label>
        <label>Password (12-72 characters) <input name="password" type="password" required minlength="12" maxlength="72"></label>
        <label>Account type
          <select name="account_type">
            <option value="user" <?= $registerOld['account_type'] === 'user' ? 'selected' : '' ?>>Authenticated quiz user</option>
            <option value="admin" <?= $registerOld['account_type'] === 'admin' ? 'selected' : '' ?>>Administrator</option>
          </select>
        </label>
        <label>Administrator registration key (required only for administrator)
          <input name="admin_registration_key" type="password">
        </label>
        <button type="submit">Create account</button>
      </form>
    </section>

  <?php elseif ($view === 'login'): ?>
    <section>
      <h2>Sign in</h2>
      <form method="post" action="index.php">
        <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
        <input type="hidden" name="action" value="login">
        <label>Email <input name="email" type="email" required maxlength="254"></label>
        <label>Password <input name="password" type="password" required></label>
        <button type="submit">Sign in</button>
      </form>
    </section>

  <?php elseif ($view === 'profile'): ?>
    <section>
      <h2><?= h($profileUser['name']) ?>'s profile</h2>
      <p>Only authenticated users can access this page.</p>
      <?php if ($profileAttempts === []): ?>
        <p>No quiz attempts yet.</p>
      <?php else: ?>
        <table>
          <thead><tr><th>Score</th><th>Total questions</th><th>Attempted at</th></tr></thead>
          <tbody>
          <?php foreach ($profileAttempts as $attempt): ?>
            <tr><td><?= (int) $attempt['score'] ?></td><td><?= (int) $attempt['total_questions'] ?></td><td><?= h($attempt['attempted_at']) ?></td></tr>
          <?php endforeach; ?>
          </tbody>
        </table>
      <?php endif; ?>
    </section>

  <?php elseif ($view === 'admin'): ?>
    <section>
      <h2>Admin: add a question</h2>
      <p>This page and its POST handler both require an authenticated administrator.</p>
      <?php foreach ($questionErrors as $error): ?><p class="error"><?= h($error) ?></p><?php endforeach; ?>
      <form method="post" action="index.php" novalidate>
        <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
        <input type="hidden" name="action" value="add_question">
        <label>Question (maximum 50 characters)
          <input name="question" required maxlength="50" value="<?= h((string) $questionOld['question']) ?>">
        </label>
        <?php for ($i = 0; $i < 4; $i++): ?>
          <label>Option <?= $i + 1 ?> (maximum 50 characters)
            <input name="options[]" required maxlength="50" value="<?= h((string) ($questionOld['options'][$i] ?? '')) ?>">
          </label>
        <?php endfor; ?>
        <label>Correct option
          <select name="correct_option" required>
            <option value="">Choose one</option>
            <?php for ($i = 0; $i < 4; $i++): ?>
              <option value="<?= $i ?>" <?= ((string) $questionOld['correct_option'] === (string) $i) ? 'selected' : '' ?>>Option <?= $i + 1 ?></option>
            <?php endfor; ?>
          </select>
        </label>
        <button type="submit">Add question</button>
      </form>
    </section>

  <?php elseif ($view === 'dashboard'): ?>
    <section>
      <h2>Admin dashboard</h2>
      <div class="stats">
        <div class="stat"><strong><?= $dashboard['total_attempts'] ?></strong><br>All attempts</div>
        <div class="stat"><strong><?= $dashboard['guest_attempts'] ?></strong><br>Guest attempts</div>
        <div class="stat"><strong><?= $dashboard['registered_users'] ?></strong><br>Registered users who attempted</div>
      </div>
    </section>
    <section>
      <h2>Attempts per registered user</h2>
      <table>
        <thead><tr><th>Name</th><th>Email</th><th>Attempts</th><th>Average score</th></tr></thead>
        <tbody>
        <?php foreach ($userAttempts as $attempt): ?>
          <tr><td><?= h($attempt['name']) ?></td><td><?= h($attempt['email']) ?></td><td><?= (int) $attempt['attempt_count'] ?></td><td><?= h((string) ($attempt['average_score'] ?? 'No attempts')) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </section>
    <section>
      <h2>Recent scores</h2>
      <table>
        <thead><tr><th>Participant</th><th>Type</th><th>Score</th><th>When</th></tr></thead>
        <tbody>
        <?php foreach ($recentAttempts as $attempt): ?>
          <tr><td><?= h((string) ($attempt['name'] ?? 'Anonymous guest')) ?></td><td><?= h($attempt['participant_type']) ?></td><td><?= (int) $attempt['score'] ?> / <?= (int) $attempt['total_questions'] ?></td><td><?= h($attempt['attempted_at']) ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </section>

  <?php else: ?>
    <section><h2>Page not found</h2><p><a href="index.php">Return home</a>.</p></section>
  <?php endif; ?>
</body>
</html>
