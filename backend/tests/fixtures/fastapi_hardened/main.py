import os
from urllib.parse import urlparse

import jwt
import requests
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(debug=False)
app.add_middleware(CORSMiddleware, allow_origins=os.environ.get("CORS_ORIGIN", "").split(","), allow_credentials=True)

SECRET_KEY = os.environ["JWT_SECRET"]
WEBHOOK_URL = "https://hooks.example.com/notify"
ALLOWED_HOSTS = {"api.partner.example.com"}


class UserIn(BaseModel):
    name: str
    email: str


class UserOut(BaseModel):
    id: int
    name: str


def get_current_user(token: str = Depends(oauth2_scheme)):
    return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])


def require_admin(user=Depends(get_current_user)):
    if user.get("role") != "admin":
        raise HTTPException(status_code=403)
    return user


@app.exception_handler(Exception)
async def on_error(request, exc):
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


@app.post("/login", dependencies=[Depends(rate_limiter)])
def login(creds: dict):
    return {"token": jwt.encode({"sub": 1}, SECRET_KEY, algorithm="HS256")}


@app.get("/users/{user_id}", response_model=UserOut, dependencies=[Depends(get_current_user)])
def get_user(user_id: int, current_user=Depends(get_current_user), db=Depends(get_db)):
    item = db.get(User, user_id)
    if item.owner_id != current_user["id"]:
        raise HTTPException(status_code=404)
    return item


@app.post("/users", dependencies=[Depends(require_admin)])
def create_user(body: UserIn, db=Depends(get_db)):
    user = User(name=body.name, email=body.email)
    db.add(user)
    return {"id": user.id}


@app.delete("/admin/users/{user_id}", dependencies=[Depends(require_admin)])
def delete_user(user_id: int, db=Depends(get_db)):
    db.delete(user_id)


@app.get("/fetch", dependencies=[Depends(get_current_user)])
def fetch(url: str):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise HTTPException(status_code=400)
    return requests.get(url).text


def call_partner():
    return requests.get("https://partner.example.com/data", verify=True)
