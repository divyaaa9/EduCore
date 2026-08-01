# FastAPI Auth Starter — Student Management System

Minimal, working login flow against the Supabase schema: single login page,
no role selection, role + JWT returned from the backend.

## Setup

```bash
cd fastapi_auth
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env
# edit .env: paste your Supabase DATABASE_URL and a generated JWT_SECRET
```

Generate a JWT secret:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

## Run

```bash
uvicorn main:app --reload
```

Docs at http://127.0.0.1:8000/docs

## Test against your seeded data

```bash
curl -X POST http://127.0.0.1:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "sasha", "password": "Password123!"}'
```

You should get back an `access_token`, `role: "STUDENT"`, `first_login: false`.

Then call a protected route with that token:

```bash
curl http://127.0.0.1:8000/student/dashboard \
  -H "Authorization: Bearer <paste access_token here>"
```

Try the admin account (`admin1` / `Password123!`) against `/admin/students` —
and confirm a student token gets a 403 if you try it there instead.

## What's in here

- `database.py` — asyncpg connection pool (reused across requests, not
  reopened per call)
- `auth.py` — bcrypt password verification/hashing, JWT create/decode,
  `require_role(...)` dependency for gating routes by role
- `main.py` — `/auth/login`, `/auth/change-password`, `/auth/me`, and two
  example role-gated routes to prove it works end-to-end

## Next steps

- Replace the two example routes with your real student/teacher/admin
  endpoints (attendance, marks, enrollments, course management)
- Add an admin "create account" endpoint that calls `hash_password()` and
  inserts into `users` + `students`/`teachers` in one transaction
- Move `ACCESS_TOKEN_EXPIRE_MINUTES` down for production and consider a
  refresh-token flow
- Never return `password_hash` from any endpoint, ever
