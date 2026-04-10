from pydantic import BaseModel
from typing import Optional

# --- Пользователь ---
class UserBase(BaseModel):
    username: str

class UserRegister(UserBase):
    password: str

class UserInDB(UserBase):
    hashed_password: str
    role: str = "user"

class UserOut(UserBase):
    id: int
    role: str

class LoginData(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

# --- Todo ---
class TodoCreate(BaseModel):
    title: str
    description: Optional[str] = None

class TodoUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None

class TodoOut(BaseModel):
    id: int
    title: str
    description: Optional[str] = None
    completed: bool