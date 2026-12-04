# Simple CRM: clients + orders (Flask + SQLite)
import os
import secrets
import smtplib
import sqlite3
from email.message import EmailMessage
from io import BytesIO
from urllib.parse import quote

from flask import Flask, abort, g, redirect, render_template_string, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash
from fpdf import FPDF

app = Flask(__name__)

# Database file lives next to this script
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "crm.db")

# --- Session secret key ------------------------------------------------------
# Stored in a local file so sessions survive container restarts (if FS is preserved).
# Override via CRM_SECRET_KEY env var.
def _load_secret_key():
    key = os.environ.get("CRM_SECRET_KEY")
    if key:
        return key
    path = os.path.join(BASE_DIR, ".crm_secret")
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                k = f.read().strip()
                if k:
                    return k
        key = secrets.token_hex(32)
        with open(path, "w", encoding="utf-8") as f:
            f.write(key)
        return key
    except OSError:
        return secrets.token_hex(32)

app.secret_key = _load_secret_key()

# --- Default credentials (overridable via env) --------------------------------
AUTH_USER = os.environ.get("CRM_USER", "admin")
DEFAULT_PASSWORD = "admin123"          # пароль по умолчанию (меняй здесь)
# Если True — при каждом старте пароль принудительно сбрасывается на DEFAULT_PASSWORD.
# Поставь False после того, как восстановишь доступ, чтобы смена пароля сохранялась.
RESET_PASSWORD_ON_START = True

def _default_password_hash():
    return generate_password_hash(DEFAULT_PASSWORD)

# --- Session-based auth helpers ------------------------------------------------

def _get_password_hash():
    """Return the stored password hash for AUTH_USER, or the default."""
    db = sqlite3.connect(DATABASE)
    try:
        row = db.execute("SELECT value FROM settings WHERE key = ?", ("password_hash",)).fetchone()
        if row:
            return row[0]
    except Exception:
        pass
    return _default_password_hash()

def _save_password_hash(hash_value):
    """Persist a password hash to the settings table."""
    db = sqlite3.connect(DATABASE)
    try:
        db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                   ("password_hash", hash_value))
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()

def _get_username():
    """Return the stored login name, or the default AUTH_USER."""
    db = sqlite3.connect(DATABASE)
    try:
        row = db.execute("SELECT value FROM settings WHERE key = 'username'").fetchone()
        if row:
            return row[0]
    except Exception:
        pass
    return AUTH_USER

def _save_username(name):
    """Persist a login name to the settings table."""
    db = sqlite3.connect(DATABASE)
    try:
        db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                   ("username", name))
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()

def verify_password(password):
    """Return True if password matches the stored hash or the default."""
    stored = _get_password_hash()
    return check_password_hash(stored, password)

def is_logged_in():
    return session.get("username") == _get_username()

@app.before_request
def require_login():
    """Redirect unauthenticated users to /login (skip static, favicon, login itself)."""
    if request.endpoint in ("login", "static") or request.path == "/favicon.ico":
        return None
    if not is_logged_in():
        return redirect("/login")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("user", "").strip()
        password = request.form.get("password", "")
        current_user = _get_username()
        if user == current_user and verify_password(password):
            session["username"] = current_user
            return redirect("/")
        return render_template_string(LOGIN_TEMPLATE, error="Неверный логин или пароль")
    return render_template_string(LOGIN_TEMPLATE, error=None)

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")

@app.route("/profile", methods=["GET", "POST"])
def profile():
    """Show the profile page and handle password / username change."""
    ok = error = None
    current_user = _get_username()
    if request.method == "POST":
        action = request.form.get("action", "")

        if action == "change_password":
            current_pw = request.form.get("current", "")
            new_pw = request.form.get("new", "")
            confirm_pw = request.form.get("confirm", "")
            if not verify_password(current_pw):
                error = "Текущий пароль неверен."
            elif len(new_pw) < 6:
                error = "Новый пароль должен содержать минимум 6 символов."
            elif new_pw != confirm_pw:
                error = "Новый пароль и подтверждение не совпадают."
            else:
                _save_password_hash(generate_password_hash(new_pw))
                ok = "Пароль успешно изменён. Используйте его при следующем входе."

        elif action == "change_username":
            current_un = request.form.get("current_user", "").strip()
            new_un = request.form.get("new_user", "").strip()
            if current_un != current_user:
                error = "Текущий логин неверен."
            elif len(new_un) < 3:
                error = "Новый логин должен содержать минимум 3 символа."
            else:
                session["username"] = new_un
                _save_username(new_un)
                ok = "Логин успешно изменён. Вы не вышли из системы."

    return render_template_string(
        PROFILE_TEMPLATE,
        user=current_user,
        ok=ok,
        error=error,
        active="profile",
    )


# --- Email (SMTP) settings: fill in your own BEFORE sending works -------------
# Provider     | SMTP host          | port 465 (SSL) / 587 (STARTTLS)
# Yandex       | smtp.yandex.ru     | both supported
# Mail.ru      | smtp.mail.ru       | both supported
# Gmail        | smtp.gmail.com     | 587 recommended
# IMPORTANT: use a dedicated "app password" (пароль приложения), NOT your
# main mailbox password — Yandex/Mail.ru/Gmail reject plain passwords.
SMTP_HOST = "smtp.yandex.ru"
SMTP_PORT = 465                              # 465 = SSL, 587 = STARTTLS
SMTP_USER = "lelik19773070@yandex.ru"            # <-- впиши свой реальный адрес почты
SMTP_PASSWORD = "tkapjjlanoqgmxbc"       # <-- впиши 16-значный пароль приложения
SMTP_USE_SSL = True                          # True for 465, False for 587

# Allowed order statuses and their CSS badge colors
STATUSES = ["Новый", "В работе", "Выполнен"]
BADGE_CLASSES = {"Новый": "badge-new", "В работе": "badge-work", "Выполнен": "badge-done"}

# Name shown at the top of every invoice PDF
BUSINESS_NAME = "Мой Бизнес"

# TrueType fonts with Cyrillic support are bundled inside the project (fonts/),
# so PDF generation works on any OS — Windows, Linux servers, Docker, etc.
# fpdf2 built-in fonts (helvetica/times) are Latin-1 only and cannot render Cyrillic.
FONT_DIR = os.path.join(BASE_DIR, "fonts")
REGULAR_FONT = os.path.join(FONT_DIR, "PT_Sans-Regular.ttf")
BOLD_FONT = os.path.join(FONT_DIR, "PT_Sans-Bold.ttf")


def _pick_font(path):
    """Return the font path if the file exists, otherwise None."""
    return path if os.path.exists(path) else None


# --- Database helpers -------------------------------------------------------

def get_db():
    """Return a per-request SQLite connection (created lazily)."""
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row  # rows accessible by column name
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    """Close the connection when the request ends."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create the tables and migrate older databases if needed."""
    conn = sqlite3.connect(DATABASE)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT NOT NULL,
            email TEXT DEFAULT '',
            comment TEXT DEFAULT ''
        )
        """
    )
    # Migration: older crm.db files have no email column yet
    columns = [row[1] for row in conn.execute("PRAGMA table_info(clients)")]
    if "email" not in columns:
        conn.execute("ALTER TABLE clients ADD COLUMN email TEXT DEFAULT ''")
    # Orders table: each order is linked to a client via client_id
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id INTEGER NOT NULL REFERENCES clients(id),
            title TEXT NOT NULL,
            quantity INTEGER NOT NULL DEFAULT 1,
            amount REAL NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'Новый',
            created_at TEXT NOT NULL DEFAULT (datetime('now', 'localtime'))
        )
        """
    )
    # Settings table: stores the password hash (so it can be changed from the UI)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.commit()
    # Force-reset password on startup (useful after lockout / DB reset on free hosting)
    if RESET_PASSWORD_ON_START:
        try:
            conn.execute("DELETE FROM settings WHERE key = 'password_hash'")
            conn.commit()
        except Exception:
            pass
    conn.close()


# --- Shared page parts (styles + navigation) ---------------------------------

STYLE_HTML = """
    * { box-sizing: border-box; }
    body { font-family: Arial, sans-serif; max-width: 900px; margin: 30px auto; padding: 0 15px; }
    h1 { color: #333; }
    table { border-collapse: collapse; width: 100%; margin-bottom: 30px; }
    th, td { border: 1px solid #ccc; padding: 8px 10px; text-align: left; }
    th { background: #f2f2f2; }
    form { display: flex; flex-direction: column; gap: 10px; max-width: 400px; }
    input, textarea, select { padding: 8px; border: 1px solid #ccc; border-radius: 4px; font-size: 15px; }
    button { padding: 10px; background: #2c7be5; color: #fff; border: none; border-radius: 4px; cursor: pointer; font-size: 15px; }
    button:hover { background: #1a5fc4; }
    .actions { white-space: nowrap; }
    .actions form { display: inline; }
    .btn-small { padding: 5px 10px; font-size: 13px; }
    .btn-edit { background: #f0ad4e; }
    .btn-edit:hover { background: #ec971f; }
    .btn-danger { background: #d9534f; }
    .btn-danger:hover { background: #c9302c; }
    a.btn-link { color: #2c7be5; }
    nav { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 25px; align-items: stretch; }
    nav a { padding: 8px 16px; background: #eee; border-radius: 4px; text-decoration: none; color: #333; }
    nav a.active { background: #2c7be5; color: #fff; }
    .logout-form { display: inline; max-width: none; margin: 0; }
    .logout-btn { padding: 8px 16px; background: #eee; color: #d9534f; border-radius: 4px; font-size: 15px; }
    .logout-btn:hover { background: #f2dede; color: #a94442; }
    .badge { padding: 3px 8px; border-radius: 10px; font-size: 13px; }
    .badge-new { background: #d9edf7; }
    .badge-work { background: #fcf8e3; }
    .badge-done { background: #dff0d8; }
    .btn-send { background: #5cb85c; }
    .btn-send:hover { background: #449d44; }
    .link-btn { display: inline-block; text-decoration: none; color: #fff; padding: 5px 10px; font-size: 13px; border-radius: 4px; background: #2c7be5; }
    .link-btn:hover { background: #1a5fc4; }
    .link-btn.btn-send { background: #5cb85c; }
    .link-btn.btn-send:hover { background: #449d44; }
    .flash { padding: 10px 14px; border-radius: 4px; margin-bottom: 20px; }
    .flash-ok { background: #dff0d8; color: #3c763d; }
    .flash-fail { background: #f2dede; color: #a94442; }
    .muted { color: #777; font-size: 14px; }
    .table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; margin-bottom: 30px; }
    .table-wrap table { margin-bottom: 0; }
    .auth-card { max-width: 380px; margin: 60px auto; padding: 28px; background: #fff; border: 1px solid #e3e3e3; border-radius: 10px; box-shadow: 0 2px 12px rgba(0,0,0,0.06); }
    .auth-card h1 { font-size: 22px; margin-top: 0; text-align: center; }
    .auth-card form { max-width: 100%; }
    .auth-card label { font-size: 14px; color: #555; }
    .auth-card button { width: 100%; margin-top: 4px; }
    .auth-error { background: #f2dede; color: #a94442; padding: 10px 14px; border-radius: 4px; margin-bottom: 16px; font-size: 14px; }
    .auth-ok { background: #dff0d8; color: #3c763d; padding: 10px 14px; border-radius: 4px; margin-bottom: 16px; font-size: 14px; }
    @media (max-width: 640px) {
        body { margin: 12px auto; padding: 0 10px; }
        h1 { font-size: 22px; }
        h2 { font-size: 18px; }
        nav { gap: 6px; }
        nav a, .logout-btn { flex: 1 1 auto; text-align: center; padding: 9px 10px; }
        .logout-form { flex: 1 1 auto; display: flex; }
        .logout-btn { width: 100%; }
        th, td { padding: 6px 8px; font-size: 14px; }
        .table-wrap table { min-width: 560px; }
        form { max-width: 100%; }
        .auth-card { margin: 20px auto; padding: 20px; }
        .btn-small { font-size: 12px; padding: 6px 8px; }
    }
"""

# "active" highlights the current tab; it is passed from each route
NAV_HTML = """
<nav>
  <a href="/" class="{{ 'active' if active == 'clients' }}">Клиенты</a>
  <a href="/orders" class="{{ 'active' if active == 'orders' }}">Заказы</a>
  <a href="/profile" class="{{ 'active' if active == 'profile' }}">Профиль</a>
  <form method="post" action="/logout" class="logout-form">
    <button type="submit" class="logout-btn">Выйти</button>
  </form>
</nav>
"""


def page_shell(title):
    """Common head of every page: <head> with styles + navigation bar."""
    return (
        '<!doctype html>\n<html lang="ru">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<title>' + title + "</title>\n"
        "<style>" + STYLE_HTML + "</style>\n</head>\n<body>\n"
    ) + NAV_HTML


# --- Login page ----------------------------------------------------------------

LOGIN_TEMPLATE = """
<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CRM — Вход</title>
<style>""" + STYLE_HTML + """</style>
</head>
<body>
  <div class="auth-card">
    <h1>Вход в CRM</h1>
    {% if error %}<div class="auth-error">{{ error }}</div>{% endif %}
    <form method="post" action="/login">
      <label for="user">Логин</label>
      <input type="text" id="user" name="user" placeholder="admin" autocomplete="username" required autofocus>
      <label for="password">Пароль</label>
      <input type="password" id="password" name="password" placeholder="••••••" autocomplete="current-password" required>
      <button type="submit">Войти</button>
    </form>
  </div>
</body>
</html>
"""


# --- Profile / change password page -------------------------------------------

PROFILE_TEMPLATE = page_shell("CRM — Профиль") + """
  <h1>Профиль</h1>

  {% if ok %}<p class="flash flash-ok">{{ ok }}</p>{% endif %}
  {% if error %}<p class="flash flash-fail">{{ error }}</p>{% endif %}

  <p class="muted">Логин: <b>{{ user }}</b></p>

  <h2>Сменить логин</h2>
  <form method="post" action="/profile">
    <input type="hidden" name="action" value="change_username">
    <input type="text" name="current_user" value="{{ user }}" placeholder="Текущий логин" required>
    <input type="text" name="new_user" placeholder="Новый логин (мин. 3 символа)" minlength="3" required>
    <button type="submit">Сохранить новый логин</button>
  </form>

  <h2>Сменить пароль</h2>
  <form method="post" action="/profile">
    <input type="hidden" name="action" value="change_password">
    <input type="password" name="current" placeholder="Текущий пароль" autocomplete="current-password" required>
    <input type="password" name="new" placeholder="Новый пароль (мин. 6 символов)" autocomplete="new-password" required>
    <input type="password" name="confirm" placeholder="Повторите новый пароль" autocomplete="new-password" required>
    <button type="submit">Сохранить новый пароль</button>
  </form>
</body>
</html>
"""


# --- Clients list page --------------------------------------------------------

PAGE_TEMPLATE = page_shell("CRM — Клиенты") + """
  <h1>Клиенты ({{ clients|length }})</h1>

  <div class="table-wrap">
  <table>
    <tr><th>Имя</th><th>Телефон</th><th>Email</th><th>Комментарий</th><th>Действия</th></tr>
    {% for c in clients %}
    <tr>
      <td>{{ c['name'] }}</td>
      <td>{{ c['phone'] }}</td>
      <td>{{ c['email'] }}</td>
      <td>{{ c['comment'] }}</td>
      <td class="actions">
        <a href="/edit/{{ c['id'] }}"><button type="button" class="btn-small btn-edit">Редактировать</button></a>
        <form method="post" action="/delete/{{ c['id'] }}" onsubmit="return confirm('Удалить клиента {{ c['name'] }}?');">
          <button type="submit" class="btn-small btn-danger">Удалить</button>
        </form>
      </td>
    </tr>
    {% else %}
    <tr><td colspan="5">Пока нет ни одного клиента</td></tr>
    {% endfor %}
  </table>
  </div>

  <h2>Добавить клиента</h2>
  <form method="post" action="/add">
    <input type="text" name="name" placeholder="Имя" required>
    <input type="text" name="phone" placeholder="Телефон" required>
    <input type="email" name="email" placeholder="Email">
    <textarea name="comment" placeholder="Комментарий" rows="3"></textarea>
    <button type="submit">Сохранить</button>
  </form>
</body>
</html>
"""


# --- Edit client page ---------------------------------------------------------

EDIT_TEMPLATE = page_shell("CRM — Редактирование") + """
  <h1>Редактировать клиента</h1>
  <form method="post">
    <input type="text" name="name" value="{{ client['name'] }}" placeholder="Имя" required>
    <input type="text" name="phone" value="{{ client['phone'] }}" placeholder="Телефон" required>
    <input type="email" name="email" value="{{ client['email'] }}" placeholder="Email">
    <textarea name="comment" placeholder="Комментарий" rows="3">{{ client['comment'] }}</textarea>
    <button type="submit">Сохранить изменения</button>
  </form>
  <p><a class="btn-link" href="/">← Назад к списку</a></p>
</body>
</html>
"""


# --- Orders page ---------------------------------------------------------------

ORDERS_TEMPLATE = page_shell("CRM — Заказы") + """
  <h1>Заказы ({{ orders|length }})</h1>

  {% if request.args.get('sent') == 'ok' %}
  <p class="flash flash-ok">Письмо отправлено на {{ request.args.get('to') }}.</p>
  {% elif request.args.get('sent') == 'fail' %}
  <p class="flash flash-fail">Не удалось отправить письмо: {{ request.args.get('err') }}</p>
  {% elif request.args.get('sent') == 'no_email' %}
  <p class="flash flash-fail">Не указан email получателя.</p>
  {% endif %}

  <div class="table-wrap">
  <table>
    <tr><th>№</th><th>Клиент</th><th>Товар/услуга</th><th>Кол-во</th><th>Сумма</th><th>Статус</th><th>Дата создания</th><th>Действия</th></tr>
    {% for o in orders %}
    <tr>
      <td>{{ o['id'] }}</td>
      <td>{{ o['client_name'] or '—' }}</td>
      <td>{{ o['title'] }}</td>
      <td>{{ o['quantity'] }}</td>
      <td>{{ '%.2f'|format(o['amount']) }}</td>
      <td><span class="badge {{ badges[o['status']] }}">{{ o['status'] }}</span></td>
      <td>{{ o['created_at'] }}</td>
      <td class="actions">
        <a class="link-btn" href="/invoice/{{ o['id'] }}">Счёт (PDF)</a>
        <a class="link-btn btn-send" href="/send_invoice/{{ o['id'] }}">Отправить счёт</a>
      </td>
    </tr>
    {% else %}
    <tr><td colspan="8">Пока нет ни одного заказа</td></tr>
    {% endfor %}
  </table>
  </div>

  <h2>Добавить заказ</h2>
  {% if clients %}
  <form method="post">
    <select name="client_id" required>
      <option value="" disabled selected>Выберите клиента</option>
      {% for cl in clients %}
      <option value="{{ cl['id'] }}">{{ cl['name'] }} ({{ cl['phone'] }})</option>
      {% endfor %}
    </select>
    <input type="text" name="title" placeholder="Товар или услуга" required>
    <input type="number" name="quantity" placeholder="Количество" value="1" min="1" required>
    <input type="number" name="amount" placeholder="Сумма" step="0.01" min="0" required>
    <select name="status">
      {% for s in statuses %}
      <option>{{ s }}</option>
      {% endfor %}
    </select>
    <button type="submit">Добавить заказ</button>
  </form>
  {% else %}
  <p>Сначала <a class="btn-link" href="/">добавьте клиента</a> — заказ можно оформить только на существующего клиента.</p>
  {% endif %}
</body>
</html>
"""


# --- Send invoice by email page -------------------------------------------------

SEND_TEMPLATE = page_shell("CRM — Отправка счёта") + """
  <h1>Отправить счёт по заказу № {{ order['id'] }}</h1>
  <p class="muted">
    Клиент: {{ client_name }}<br>
    Заказ: {{ order['title'] }}, {{ order['quantity'] }} шт., {{ '%.2f'|format(order['amount']) }} руб.
  </p>

  <form method="post">
    <input type="email" name="email" value="{{ email }}" placeholder="Email получателя" required>
    <button type="submit">Отправить</button>
  </form>

  <p><a class="btn-link" href="/orders">← Назад к заказам</a></p>
</body>
</html>
"""


# --- Routes ------------------------------------------------------------------

@app.route("/")
def index():
    """Show the list of all clients."""
    clients = get_db().execute("SELECT * FROM clients ORDER BY id").fetchall()
    return render_template_string(PAGE_TEMPLATE, clients=clients, active="clients")


@app.route("/add", methods=["POST"])
def add():
    """Save a new client from the form and go back to the list."""
    name = request.form.get("name", "").strip()
    phone = request.form.get("phone", "").strip()
    email = request.form.get("email", "").strip()
    comment = request.form.get("comment", "").strip()
    if name and phone:  # name and phone are required
        db = get_db()
        db.execute(
            "INSERT INTO clients (name, phone, email, comment) VALUES (?, ?, ?, ?)",
            (name, phone, email, comment),
        )
        db.commit()
    return redirect("/")


def get_client_or_404(client_id):
    """Fetch one client by id or raise 404."""
    client = get_db().execute(
        "SELECT * FROM clients WHERE id = ?", (client_id,)
    ).fetchone()
    if client is None:
        abort(404)
    return client


@app.route("/edit/<int:client_id>", methods=["GET", "POST"])
def edit(client_id):
    """Show the edit form (GET) and save changes (POST)."""
    client = get_client_or_404(client_id)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        comment = request.form.get("comment", "").strip()
        if name and phone:  # name and phone are required
            db = get_db()
            db.execute(
                "UPDATE clients SET name = ?, phone = ?, email = ?, comment = ? WHERE id = ?",
                (name, phone, email, comment, client_id),
            )
            db.commit()
            return redirect("/")
        # If required fields are empty — show the form again with submitted values
        client = {"name": name, "phone": phone, "email": email, "comment": comment}
    return render_template_string(EDIT_TEMPLATE, client=client, active="clients")


@app.route("/delete/<int:client_id>", methods=["POST"])
def delete(client_id):
    """Remove a client and go back to the list."""
    db = get_db()
    db.execute("DELETE FROM clients WHERE id = ?", (client_id,))
    db.commit()
    return redirect("/")


@app.route("/orders", methods=["GET", "POST"])
def orders():
    """Show all orders (GET) and create a new order from the form (POST)."""
    db = get_db()
    if request.method == "POST":
        client_id = request.form.get("client_id", type=int)
        title = request.form.get("title", "").strip()
        quantity = request.form.get("quantity", type=int)
        amount = request.form.get("amount", type=float)
        status = request.form.get("status", STATUSES[0])
        if status not in STATUSES:  # protect from unexpected values
            status = STATUSES[0]
        # Client must exist, title is required, quantity/amount must be valid numbers
        client_exists = client_id and db.execute(
            "SELECT 1 FROM clients WHERE id = ?", (client_id,)
        ).fetchone()
        if client_exists and title and quantity and quantity > 0 and amount is not None and amount >= 0:
            db.execute(
                "INSERT INTO orders (client_id, title, quantity, amount, status) VALUES (?, ?, ?, ?, ?)",
                (client_id, title, quantity, amount, status),
            )
            db.commit()
        return redirect("/orders")

    # LEFT JOIN so orders are shown even if their client was deleted
    orders_list = db.execute(
        """
        SELECT o.*, c.name AS client_name
        FROM orders o LEFT JOIN clients c ON o.client_id = c.id
        ORDER BY o.id DESC
        """
    ).fetchall()
    clients = db.execute("SELECT * FROM clients ORDER BY name").fetchall()
    return render_template_string(
        ORDERS_TEMPLATE,
        orders=orders_list,
        clients=clients,
        statuses=STATUSES,
        badges=BADGE_CLASSES,
        active="orders",
    )


# --- Invoice PDF ---------------------------------------------------------------

def money(value):
    """Format a number like '1 234.56 руб.' (space as thousands separator)."""
    return f"{value:,.2f}".replace(",", " ") + " руб."


def make_invoice_pdf(order, client_name):
    """Build a printable A4 invoice for one order and return PDF bytes."""
    regular = _pick_font(REGULAR_FONT)
    if regular is None:  # fpdf2 needs a Unicode TTF font to render Cyrillic
        abort(500, "Не найден файл шрифта fonts/PT_Sans-Regular.ttf")

    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_font("Main", "", regular)
    pdf.add_font("Main", "B", _pick_font(BOLD_FONT) or regular)
    pdf.add_page()

    # Blue title bar
    pdf.set_fill_color(44, 123, 229)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Main", "B", 18)
    pdf.cell(0, 16, "  СЧЁТ НА ОПЛАТУ", fill=True)
    pdf.ln(22)

    # Business name and order details
    pdf.set_text_color(50, 50, 50)
    pdf.set_font("Main", "B", 14)
    pdf.cell(0, 9, BUSINESS_NAME)
    pdf.ln(13)
    pdf.set_font("Main", "", 11)
    pdf.cell(0, 7, f"Заказ № {order['id']}")
    pdf.ln(7)
    pdf.cell(0, 7, f"Дата: {order['created_at']}")
    pdf.ln(7)
    pdf.cell(0, 7, f"Клиент: {client_name}")
    pdf.ln(14)

    # Items table (one order = one line)
    widths = [90, 25, 35, 40]
    pdf.set_font("Main", "B", 11)
    pdf.set_fill_color(242, 242, 242)
    pdf.cell(widths[0], 9, "  Товар / услуга", border=1, fill=True)
    pdf.cell(widths[1], 9, "Кол-во", border=1, fill=True, align="C")
    pdf.cell(widths[2], 9, "Цена ", border=1, fill=True, align="R")
    pdf.cell(widths[3], 9, "Сумма ", border=1, fill=True, align="R")
    pdf.ln(9)

    quantity = order["quantity"] or 1
    amount = order["amount"] or 0
    unit_price = amount / quantity if quantity else amount
    pdf.set_font("Main", "", 11)
    pdf.cell(widths[0], 9, f" {order['title']}", border=1)
    pdf.cell(widths[1], 9, str(quantity), border=1, align="C")
    pdf.cell(widths[2], 9, money(unit_price), border=1, align="R")
    pdf.cell(widths[3], 9, money(amount), border=1, align="R")
    pdf.ln(9)

    # Total row
    pdf.set_font("Main", "B", 12)
    pdf.set_fill_color(223, 240, 216)
    pdf.cell(sum(widths[:3]), 10, "ИТОГО ", border=1, align="R", fill=True)
    pdf.cell(widths[3], 10, money(amount), border=1, align="R", fill=True)
    pdf.ln(20)

    pdf.set_font("Main", "", 9)
    pdf.set_text_color(140, 140, 140)
    pdf.cell(0, 6, "Документ сформирован автоматически в CRM.")
    return bytes(pdf.output())


@app.route("/invoice/<int:order_id>")
def invoice(order_id):
    """Generate and download the invoice PDF for one order."""
    order = get_db().execute(
        """
        SELECT o.*, c.name AS client_name
        FROM orders o LEFT JOIN clients c ON o.client_id = c.id
        WHERE o.id = ?
        """,
        (order_id,),
    ).fetchone()
    if order is None:
        abort(404)
    pdf_bytes = make_invoice_pdf(order, order["client_name"] or "Клиент удалён")
    return send_file(
        BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"invoice_{order_id}.pdf",
    )


# --- Send the invoice by email ---------------------------------------------------

def send_invoice_email(to_email, order, client_name, pdf_bytes):
    """Send the invoice PDF as an attachment. Raises on failure."""
    msg = EmailMessage()
    msg["Subject"] = f"Счёт № {order['id']} от {BUSINESS_NAME}"
    msg["From"] = SMTP_USER
    msg["To"] = to_email
    msg.set_content(
        f"Здравствуйте, {client_name}!\n\n"
        f"Во вложении счёт № {order['id']} "
        f"на {order['title']} ({order['quantity']} шт., "
        f"{money(order['amount'])}).\n\n"
        f"С уважением,\n{BUSINESS_NAME}"
    )
    # add_attachment sets the right MIME type and base64 encoding itself
    msg.add_attachment(
        pdf_bytes,
        maintype="application",
        subtype="pdf",
        filename=f"invoice_{order['id']}.pdf",
    )
    if SMTP_USE_SSL:
        server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=20)
    else:
        server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20)
        server.starttls()  # upgrade a plain connection to TLS
    try:
        server.login(SMTP_USER, SMTP_PASSWORD)
        server.send_message(msg)
    finally:
        server.quit()


def get_order_with_client(order_id):
    """Fetch an order plus its client name/email, or raise 404."""
    order = get_db().execute(
        """
        SELECT o.*, c.name AS client_name, c.email AS client_email
        FROM orders o LEFT JOIN clients c ON o.client_id = c.id
        WHERE o.id = ?
        """,
        (order_id,),
    ).fetchone()
    if order is None:
        abort(404)
    return order


@app.route("/send_invoice/<int:order_id>", methods=["GET", "POST"])
def send_invoice(order_id):
    """Show the email form (GET) and send the invoice PDF (POST)."""
    order = get_order_with_client(order_id)
    client_name = order["client_name"] or "Клиент удалён"

    if request.method == "POST":
        to_email = request.form.get("email", "").strip()
        if not to_email:
            return redirect("/orders?sent=no_email")
        pdf_bytes = make_invoice_pdf(order, client_name)
        try:
            send_invoice_email(to_email, order, client_name, pdf_bytes)
        except Exception as exc:  # show the reason instead of a blank error page
            app.logger.exception("SMTP send failed")
            return redirect("/orders?sent=fail&err=" + quote(str(exc)[:200]))
        return redirect("/orders?sent=ok&to=" + quote(to_email))

    # GET: prefill the field with the client's email from their card
    return render_template_string(
        SEND_TEMPLATE,
        order=order,
        client_name=client_name,
        email=order["client_email"] or "",
        active="orders",
    )


# --- Entry point --------------------------------------------------------------

init_db()  # runs on import (also for gunicorn on Render)

if __name__ == "__main__":
    app.run(debug=True)
