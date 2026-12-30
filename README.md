# Flask RBAC Cyber Simulation Suite

![tests](https://github.com/chloe071/flask_rbac_project/actions/workflows/tests.yml/badge.svg)

A role-based access control (RBAC) Flask web application that simulates cybersecurity incident-response exercises. Users take on roles (lead, analyst, observer) and work through scenarios with timed injects, action and forensic logs, chat, a threat feed, and PDF reports.

## Features

- Registration, login, and logout with hashed passwords (Flask-Bcrypt)
- Three roles: **lead** (admin), **analyst**, and **observer** (read only)
- Scenario management with timed injects, branching paths, and replay
- Action and forensic logging per scenario
- Real-time public chat and an encrypted lead-only secure channel (Flask-SocketIO + Fernet)
- Threat intelligence feed and achievement badges
- PDF report generation through a separate Node/Puppeteer service
- REST API secured with an API token
- Caching (Flask-Caching) and background jobs (Celery + Redis)

## Tech Stack

Flask, Flask-Login, Flask-Bcrypt, Flask-SQLAlchemy, Flask-Migrate, Flask-SocketIO, Flask-Caching, Celery, Redis, Bootstrap 5, Node.js (Express + Puppeteer), pytest, GitHub Actions.

## Quick Demo

```bash
git clone https://github.com/chloe071/flask_rbac_project.git
cd flask_rbac_project/flask_rbac_project      # the app is in the inner folder
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
python demo.py
```

On Windows, use `python -m venv venv` for the third line. The terminal prints the address and a fresh password for three accounts: `lead`, `analyst`, and `observer`.

1. Log in as `analyst`, open **Scenarios**, then **Stage 1: Ransomware outbreak**.
2. Click **Start exercise** and watch the timed events arrive over 20 seconds.
3. Log a **Containment** action within 5 minutes of starting the demo to earn a badge.
4. Click **Next stage**: it unlocks only after containment is logged.
5. Go back to Stage 1 and open **Replay** and **Analysis**.
6. While still the analyst, visit `/lead-dashboard`: access is refused (403).
7. Log in as `observer`: the scenario is visible, but there is no form to log actions.
8. Log in as `lead`: open a scenario's **Web report** and the encrypted **Lead chat**.

The demo uses its own database in `demo_data/`, which is recreated on every run. Redis, Celery, and Node are not needed. Page styles, charts, and chat load from the internet.

## Setup

```bash
git clone https://github.com/chloe071/flask_rbac_project.git
cd flask_rbac_project/flask_rbac_project
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Set environment variables:

```bash
export FLASK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export API_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(32))')"   # omit to disable the REST API
export NEWS_API_KEY="your-key"   # optional: adds live headlines to the threat feed
# Optional, for Celery/Redis:
export CELERY_BROKER_URL="redis://localhost:6379/0"
export CELERY_RESULT_BACKEND="redis://localhost:6379/0"
```

Create the database and run the app:

```bash
flask --app app.py db upgrade
python app.py
```

Open http://127.0.0.1:5002.

### Creating a lead (admin) account

Users can register as **analyst** or **observer** only. To make someone a lead, register them first, then run:

```bash
flask --app app.py make-lead <username>
```

### Optional services

```bash
redis-server                                          # background jobs
celery -A tasks.celery_app worker --loglevel=info     # async report tasks
cd pdf-service && npm install && node server.js       # PDF service on port 3000 (needs Node 22.12 or newer)
```

## Running Tests

```bash
pip install pytest
pytest -q
```

Tests use a temporary database, so they never modify your local data. They run automatically on every push via GitHub Actions.

## Security Design

| Control | How it works |
|---|---|
| Authentication | Flask-Login sessions; bcrypt-hashed passwords; minimum 8-character passwords |
| Authorization | `roles_required` / `admin_required` decorators on dashboards, scenario management, action logging, and reports |
| No self-promotion to admin | Registration only accepts `analyst` or `observer`; `lead` is granted by an operator via CLI |
| Chat identity | Socket handlers use the server-side session to identify the sender, not client-supplied user IDs |
| Secure channel | `/secure` namespace connections are rejected unless the user is a lead |
| Message access | Users can only read messages addressed to a role they hold |
| API | Token compared in constant time (`hmac.compare_digest`); API disabled if no token is configured |
| Secrets | Secret key, API token, and news API key come from environment variables; no insecure defaults |
| Cookies | `HttpOnly` and `SameSite=Lax` session cookies; debug mode off unless `FLASK_DEBUG=1` |
| PDF service | Node service binds to `127.0.0.1` only, so it can't be used from the network to render arbitrary pages |
| Dependencies | Dependabot checks Python and npm packages weekly; npm packages updated to patched versions (0 known vulnerabilities) |

### Security fix log

A review of the app found and fixed these issues, each with a regression test in `test_app.py`:

1. **Privilege escalation at registration** — anyone could choose the `lead` (admin) role when signing up. Registration now accepts only `analyst` or `observer`.
2. **Chat impersonation** — chat handlers trusted the `user` and `user_id` fields sent by the browser, so a user could post as someone else. They now use the logged-in session.
3. **Unrestricted secure channel** — any logged-in user could open the lead-only secure chat or read lead messages. Both are now restricted by role.
4. **Default credentials** — the app fell back to a hardcoded secret key and API token. Those defaults are gone.
5. **Hardcoded news API key** — a NewsAPI key was written in `app.py`. It now comes from `NEWS_API_KEY`.
6. **Script injection in replay** — logged text was inserted as HTML. It is now always shown as plain text.
7. **Observers could log actions** — the logging route accepted any logged-in user. It now requires analyst or lead.

## Known Issues & Future Improvements

- **CSRF protection** is not yet enabled on forms (planned: Flask-WTF).
- **Secure chat encryption key** is generated at startup, so encrypted messages can't be decrypted after a restart. Planned: load the key from an environment variable.
- **Unfinished pages**: the playbook, decision tree, user admin, timeline, metrics, and `Frontend.html` templates are not connected to routes yet.
- **Deployment**: not yet containerized (Docker).

## Project Structure

```text
flask_rbac_project/
├── app.py               # Flask app, models, routes, socket handlers, CLI
├── demo.py              # Starts the app with sample data
├── tasks.py             # Celery tasks
├── celery_worker.py     # Celery worker entry point
├── test_app.py          # Route and security tests
├── migrations/          # Flask-Migrate (Alembic) migrations
├── pdf-service/         # Node/Puppeteer PDF generator
├── templates/           # Jinja2 templates
└── requirements.txt
```

## License

MIT — see [MIT License.md](flask_rbac_project/MIT%20License.md).

## Author

Chloe Cedano

### Notes for Recruiters

This project demonstrates full-stack development with a focus on access control, real-time features, and background processing. The security fix log above documents issues I found during review, how I fixed them, and the tests that verify each fix.
