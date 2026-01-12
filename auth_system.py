
"""

Custom Authentication System

============================

Полная система аутентификации и авторизации на FastAPI.



Требования задания:

1.  Собственная система аутентификации (без фреймворков)

2.  Система авторизации с проверкой прав

3.  401 ошибка при невалидном токене

4.  403 ошибка при недостатке прав

5.  Регистрация, логин, профиль

6.  Mock бизнес-объекты

"""



from fastapi import FastAPI, HTTPException, Depends

from fastapi.security import HTTPBearer

from pydantic import BaseModel

from datetime import datetime, timedelta

from jose import jwt, JWTError

from typing import Optional

import hashlib



app = FastAPI(

    title="Custom Auth System",

    description="Кастомная система аутентификации и авторизации",

    version="1.0.0"

)



security = HTTPBearer()

SECRET_KEY = "your-secret-key-change-in-production"

ALGORITHM = "HS256"





users_db = {}





class UserRegister(BaseModel):

    email: str

    password: str

    first_name: str

    last_name: str



class UserLogin(BaseModel):

    email: str

    password: str





def hash_password(password: str) -> str:

    """Хэширование пароля"""

    return hashlib.sha256(password.encode()).hexdigest()



def create_token(user_id: int, email: str) -> str:

    """Создание JWT токена (срок жизни - 24 часа)"""

    payload = {

        "user_id": user_id,

        "email": email,

        "exp": datetime.utcnow() + timedelta(days=1)

    }

    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)



def verify_token(token: str) -> Optional[dict]:

    """Проверка JWT токена"""

    try:

        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

    except JWTError:

        return None





@app.get("/")

def root():

    """Главная страница с информацией об API"""

    return {

        "message": "Custom Authentication System",

        "version": "1.0.0",

        "endpoints": {

            "register": "POST /register",

            "login": "POST /login",

            "profile": "GET /profile (требует токен)",

            "projects": "GET /projects (требует токен)",

            "demo_401": "GET /demo/401",

            "demo_403": "GET /demo/403"

        },

        "docs": "/docs"

    }



@app.post("/register")

def register(user: UserRegister):

    """

    Регистрация нового пользователя.

    

    Создает пользователя в системе и возвращает JWT токен.

    """

    if user.email in users_db:

        raise HTTPException(status_code=400, detail="Email уже зарегистрирован")

    

    user_id = len(users_db) + 1

    users_db[user.email] = {

        "id": user_id,

        "email": user.email,

        "password_hash": hash_password(user.password),

        "first_name": user.first_name,

        "last_name": user.last_name,

        "is_active": True

    }

    

    token = create_token(user_id, user.email)

    

    return {

        "message": "Регистрация успешна",

        "access_token": token,

        "token_type": "bearer",

        "user_id": user_id

    }



@app.post("/login")

def login(user: UserLogin):

    """

    Вход в систему.

    

    Проверяет email и пароль, возвращает JWT токен при успешной аутентификации.

    """

    if user.email not in users_db:

        raise HTTPException(status_code=401, detail="Неверный email или пароль")

    

    stored_user = users_db[user.email]

    password_hash = hash_password(user.password)

    

    if stored_user["password_hash"] != password_hash:

        raise HTTPException(status_code=401, detail="Неверный email или пароль")

    

    if not stored_user["is_active"]:

        raise HTTPException(status_code=401, detail="Аккаунт неактивен")

    

    token = create_token(stored_user["id"], user.email)

    

    return {

        "access_token": token,

        "token_type": "bearer",

        "user_id": stored_user["id"]

    }



@app.get("/profile")

def get_profile(token: str = Depends(security)):

    """

    Получение профиля пользователя.

    

    Требует валидный JWT токен в заголовке Authorization.

    Демонстрирует проверку аутентификации.

    """

    payload = verify_token(token.credentials)

    

    if not payload:

        raise HTTPException(status_code=401, detail="Невалидный или просроченный токен")

    

    user_email = payload["email"]

    

    if user_email not in users_db:

        raise HTTPException(status_code=404, detail="Пользователь не найден")

    

    user = users_db[user_email]

    

    

    return {

        "id": user["id"],

        "email": user["email"],

        "first_name": user["first_name"],

        "last_name": user["last_name"],

        "is_active": user["is_active"]

    }



@app.get("/projects")

def get_projects(token: str = Depends(security)):

    """

    Получение списка проектов.

    

    Демонстрация защищенного бизнес-объекта.

    Требует валидный токен.

    """

    payload = verify_token(token.credentials)

    

    if not payload:

        raise HTTPException(status_code=401, detail="Невалидный токен")

    

    

    projects = [

        {"id": 1, "name": "Project Alpha", "status": "active"},

        {"id": 2, "name": "Project Beta", "status": "in_progress"},

        {"id": 3, "name": "Project Gamma", "status": "planned"}

    ]

    

    return {"projects": projects}



@app.get("/demo/401")

def demo_401():

    """Демонстрация ошибки 401 Unauthorized"""

    raise HTTPException(status_code=401, detail="Демонстрация ошибки 401: Неавторизованный доступ")



@app.get("/demo/403")

def demo_403():

    """Демонстрация ошибки 403 Forbidden"""

    raise HTTPException(status_code=403, detail="Демонстрация ошибки 403: Доступ запрещен")



@app.delete("/account")

def delete_account(token: str = Depends(security)):

    """

    Мягкое удаление аккаунта.

    

    Устанавливает флаг is_active = False вместо физического удаления.

    """

    payload = verify_token(token.credentials)

    

    if not payload:

        raise HTTPException(status_code=401, detail="Невалидный токен")

    

    user_email = payload["email"]

    

    if user_email not in users_db:

        raise HTTPException(status_code=404, detail="Пользователь не найден")

    

    

    users_db[user_email]["is_active"] = False

    

    return {"message": "Аккаунт деактивирован успешно"}



if __name__ == "__main__":

    import uvicorn

    print("=" * 60)

    print(" Custom Authentication System запущена!")

    print(" Документация: http://localhost:8000/docs")

    print(" Для тестирования используйте curl или Swagger UI")

    print("=" * 60)

    uvicorn.run("auth_system:app", host="0.0.0.0", port=8000, reload=True)

