import os
import secrets
import time
from datetime import datetime, timedelta
from typing import Optional

import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.security import (HTTPBasic, HTTPBasicCredentials,
                              HTTPAuthorizationCredentials, HTTPBearer)
from passlib.context import CryptContext
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from database import get_db_connection
from models import (LoginData, TodoCreate, TodoOut, TodoUpdate, TokenResponse,
                    UserOut, UserRegister)

load_dotenv()

MODE = os.getenv("MODE", "DEV").upper()
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "secret")
SECRET_KEY = os.getenv("SECRET_KEY", "fallback-secret")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# --- Инициализация приложения ---
app = FastAPI(
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)

# --- Rate limiter ---
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# --- Хеширование паролей ---
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

# --- Безопасное получение пользователя ---
def get_user_by_username(username: str) -> Optional[dict]:
    conn = get_db_connection()
    # Используем точное совпадение, но сравнение через БД уже не подвержено timing attacks
    # Однако для демонстрации можно применить secrets.compare_digest при обходе, но проще так.
    user = conn.execute(
        "SELECT id, username, hashed_password, role FROM users WHERE username = ?",
        (username,)
    ).fetchone()
    conn.close()
    return dict(user) if user else None

# --- JWT утилиты ---
def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

# --- Зависимости аутентификации ---
security_basic = HTTPBasic()
security_jwt = HTTPBearer()

def auth_basic(credentials: HTTPBasicCredentials = Depends(security_basic)):
    user = get_user_by_username(credentials.username)
    if not user or not verify_password(credentials.password, user["hashed_password"]):
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return user

def auth_jwt(credentials: HTTPAuthorizationCredentials = Depends(security_jwt)):
    payload = decode_token(credentials.credentials)
    username = payload.get("sub")
    if not username:
        raise HTTPException(status_code=401, detail="Invalid token payload")
    user = get_user_by_username(username)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user

def get_current_user(user=Depends(auth_jwt)):
    return user

def require_role(required_role: str):
    def role_checker(user=Depends(get_current_user)):
        if user["role"] != required_role:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user
    return role_checker

# --- Middleware логирования ---
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.time()
    response = await call_next(request)
    process_time = time.time() - start_time
    log = app.logger
    if response.status_code >= 500:
        log.error(f"{request.method} {request.url} - Status: {response.status_code} - Time: {process_time:.3f}s")
    elif response.status_code >= 400:
        log.warning(f"{request.method} {request.url} - Status: {response.status_code} - Time: {process_time:.3f}s")
    else:
        log.info(f"{request.method} {request.url} - Status: {response.status_code} - Time: {process_time:.3f}s")
    return response

# --- Эндпоинты ---

# ---------- 6.1 + 6.2: Basic Auth ----------
@app.get("/secret")
async def secret(user: dict = Depends(auth_basic)):
    return {"message": "You got my secret, welcome"}

@app.get("/login_basic")
async def login_basic(user: dict = Depends(auth_basic)):
    return {"message": f"Welcome, {user['username']}!"}

# ---------- 6.4 / 6.5: JWT Auth ----------
@app.post("/register", status_code=201)
@limiter.limit("1/minute")
async def register(request: Request, data: UserRegister):
    if get_user_by_username(data.username):
        raise HTTPException(status_code=409, detail="User already exists")
    hashed = get_password_hash(data.password)
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, hashed_password, role) VALUES (?, ?, ?)",
            (data.username, hashed, "user")
        )
        conn.commit()
    except:
        raise HTTPException(status_code=400, detail="Registration failed")
    finally:
        conn.close()
    return {"message": "New user created"}

@app.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute")
async def login(request: Request, data: LoginData):
    user = get_user_by_username(data.username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if not verify_password(data.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail="Authorization failed")
    token = create_access_token({"sub": user["username"], "role": user["role"]})
    return {"access_token": token, "token_type": "bearer"}

@app.get("/protected_resource")
async def protected(user: dict = Depends(get_current_user)):
    return {"message": "Access granted", "user": user["username"]}

# ---------- 7.1: RBAC ----------
@app.get("/admin/users", response_model=list[UserOut])
async def list_users(admin: dict = Depends(require_role("admin"))):
    conn = get_db_connection()
    users = conn.execute("SELECT id, username, role FROM users").fetchall()
    conn.close()
    return [UserOut(**u) for u in users]

@app.post("/admin/create", status_code=201)
async def admin_create(admin: dict = Depends(require_role("admin"))):
    # пример конечной точки только для админа
    return {"message": "Resource created"}

@app.get("/guest/info")
async def guest_info(user: dict = Depends(require_role("guest"))):
    return {"message": "Read-only info"}

# ---------- 8.2: CRUD Todo ----------
@app.post("/todos", response_model=TodoOut, status_code=201)
async def create_todo(todo: TodoCreate, user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO todos (title, description, completed) VALUES (?, ?, ?)",
        (todo.title, todo.description, False)
    )
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return TodoOut(id=new_id, title=todo.title, description=todo.description, completed=False)

@app.get("/todos/{todo_id}", response_model=TodoOut)
async def get_todo(todo_id: int, user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    todo = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    conn.close()
    if not todo:
        raise HTTPException(status_code=404, detail="Todo not found")
    return TodoOut(**todo)

@app.put("/todos/{todo_id}", response_model=TodoOut)
async def update_todo(todo_id: int, data: TodoUpdate, user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    todo = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    if not todo:
        conn.close()
        raise HTTPException(status_code=404, detail="Todo not found")
    updates = data.dict(exclude_unset=True)
    if updates:
        set_clause = ", ".join(f"{k} = ?" for k in updates)
        values = list(updates.values()) + [todo_id]
        conn.execute(f"UPDATE todos SET {set_clause} WHERE id = ?", values)
        conn.commit()
    updated = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    conn.close()
    return TodoOut(**updated)

@app.delete("/todos/{todo_id}")
async def delete_todo(todo_id: int, user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
    deleted = cursor.rowcount
    conn.commit()
    conn.close()
    if deleted == 0:
        raise HTTPException(status_code=404, detail="Todo not found")
    return {"message": "Todo deleted"}

# ---------- 6.3: Документация в зависимости от MODE ----------
security_docs = HTTPBasic()

def verify_docs(credentials: HTTPBasicCredentials = Depends(security_docs)):
    is_user = secrets.compare_digest(credentials.username, DOCS_USER)
    is_pass = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
    if not (is_user and is_pass):
        raise HTTPException(status_code=401, detail="Invalid credentials", headers={"WWW-Authenticate": "Basic"})
    return True

if MODE == "DEV":
    @app.get("/docs", include_in_schema=False, dependencies=[Depends(verify_docs)])
    async def custom_docs():
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(verify_docs)])
    async def custom_openapi():
        return app.openapi()

elif MODE == "PROD":
    @app.get("/docs", include_in_schema=False)
    @app.get("/redoc", include_in_schema=False)
    @app.get("/openapi.json", include_in_schema=False)
    async def not_found():
        raise HTTPException(status_code=404, detail="Not Found")
else:
    raise ValueError("MODE must be DEV or PROD")