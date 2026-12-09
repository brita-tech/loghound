<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="robots" content="noindex,nofollow">
  <title>phpMyAdmin</title>
  <!-- LogHound honeypot decoy: static HTML, no PHP or database behind it. Requests are only logged. -->
  <style>
    body { margin: 0; font-family: sans-serif; background: #fff; color: #444; }
    .container { width: 380px; margin: 60px auto; }
    h1 { font-size: 22px; font-weight: normal; text-align: center; }
    fieldset { border: 1px solid #aaa; padding: 16px 20px; background: #eee; }
    legend { font-weight: bold; padding: 0 6px; }
    label { display: inline-block; width: 110px; font-size: 13px; }
    input, select { margin: 6px 0; padding: 4px; width: 220px; }
    .actions { text-align: right; padding-top: 8px; }
    button { padding: 4px 14px; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Welcome to phpMyAdmin</h1>
    <form method="post" action="/phpmyadmin/index.php">
      <fieldset>
        <legend>Log in</legend>
        <div><label for="input_username">Username:</label><input type="text" name="pma_username" id="input_username" autocomplete="username"></div>
        <div><label for="input_password">Password:</label><input type="password" name="pma_password" id="input_password" autocomplete="current-password"></div>
        <div><label for="select_server">Server:</label><select name="server" id="select_server"><option value="1">localhost</option></select></div>
      </fieldset>
      <div class="actions"><button type="submit">Log in</button></div>
    </form>
  </div>
</body>
</html>
