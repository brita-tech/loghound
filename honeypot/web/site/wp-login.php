<!doctype html>
<html lang="en-US">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>Log In &lsaquo; Staff Portal &mdash; WordPress</title>
  <!-- LogHound honeypot decoy: static HTML, no PHP runs here. Requests are only logged. -->
  <style>
    body { margin: 0; background: #f0f0f1; font-family: -apple-system, "Segoe UI", Roboto, sans-serif; color: #3c434a; }
    #login { width: 320px; margin: 8% auto 0; }
    h1 { text-align: center; font-size: 20px; margin-bottom: 24px; color: #1d2327; }
    form { background: #fff; border: 1px solid #c3c4c7; padding: 26px 24px; box-shadow: 0 1px 3px rgba(0,0,0,.04); }
    label { font-size: 14px; display: block; margin-bottom: 3px; }
    input[type=text], input[type=password] { width: 100%; box-sizing: border-box; font-size: 20px; padding: 3px 6px; margin: 0 0 16px; border: 1px solid #8c8f94; }
    .submit { text-align: right; }
    button { background: #2271b1; border: 1px solid #2271b1; color: #fff; padding: 0 12px; height: 32px; font-size: 13px; cursor: pointer; }
    p.nav { font-size: 13px; padding: 0 24px; }
    a { color: #50575e; }
  </style>
</head>
<body class="login">
  <div id="login">
    <h1>Staff Portal</h1>
    <form name="loginform" id="loginform" action="/wp-login.php" method="post">
      <label for="user_login">Username or Email Address</label>
      <input type="text" name="log" id="user_login" autocomplete="username">
      <label for="user_pass">Password</label>
      <input type="password" name="pwd" id="user_pass" autocomplete="current-password">
      <p class="submit"><button type="submit" name="wp-submit">Log In</button></p>
      <input type="hidden" name="redirect_to" value="/wp-admin/">
    </form>
    <p class="nav"><a href="/wp-login.php?action=lostpassword">Lost your password?</a></p>
  </div>
</body>
</html>
