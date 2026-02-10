Simple Card CMS
===============

A lightweight, secure PHP CMS for managing a single “business card” style
profile page (name, bio, contact info, links, and profile image).

Built with PHP + SQLite. No frameworks. Minimal dependencies.

------------------------------------------------------------

Features
--------

- Public profile page (index.php)
- Password-protected admin panel
- Edit profile details and upload profile image
- Secure authentication with password hashing
- CSRF protection on all state-changing actions
- Rate limiting for login and credential changes
- Secure file upload handling
- SQLite database (no external DB required)

------------------------------------------------------------

Requirements
------------

- PHP 8.0 or newer
- SQLite enabled
- Web server (Apache, Nginx, etc.)

------------------------------------------------------------

Installation
------------

1. Upload all files to your web root.
2. Visit /init_db.php once in your browser.
3. Save the generated admin credentials.
4. DELETE init_db.php immediately after setup.
5. Log in via /login.php and change the password.

------------------------------------------------------------

Security Notes
--------------

- Uses PDO prepared statements to prevent SQL injection
- Passwords are hashed using password_hash()
- CSRF tokens are required for all POST requests
- Login and password changes are rate-limited
- File uploads are validated by size, MIME type, extension, and dimensions
- Sessions are hardened (HttpOnly, SameSite=Strict, secure on HTTPS)

IMPORTANT:
For best security, ensure database.sqlite is not publicly accessible.
Move it outside the web root if possible or block access via server config.

------------------------------------------------------------

File Overview
-------------

index.php
  Public profile page

admin.php
  Admin editor (login required)

login.php / logout.php
  Authentication

change_credentials.php
  Change admin username and password

db.php
  Database connection, session setup, helpers

init_db.php
  One-time database initialization (DELETE AFTER USE)

uploads/
  Profile images

assets/style.css
  UI styling

------------------------------------------------------------

License
-------

MIT License / Free to use.
