import traceback

import jwt
import requests
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(debug=True)  # expect: KV-API8-DEBUG-LEAK
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)  # expect: KV-ZT-CORS

SECRET_KEY = "hardcoded-secret-key-123"  # expect: KV-API8-SECRET
STRIPE_KEY = "sk_live_abcdefghijklmnop1234"  # expect: KV-API8-SECRET
WEBHOOK_URL = "http://hooks.example.com/notify"  # expect: KV-ZT-TLS


class UserIn(BaseModel):
    name: str
    email: str
    is_admin: bool = False


class UserOut(BaseModel):
    id: int
    name: str
    hashed_password: str


def get_current_user(token: str = Depends(oauth2_scheme)):
    return jwt.decode(token, options={"verify_signature": False})  # expect: KV-API2-JWT-VERIFY


@app.exception_handler(Exception)
async def on_error(request, exc):
    return JSONResponse({"detail": traceback.format_exc()}, status_code=500)  # expect: KV-API8-DEBUG-LEAK


@app.post("/login")  # expect: KV-API4-RATELIMIT-AUTH
def login(creds: dict):
    return {"token": jwt.encode({"sub": 1}, "literal-secret-abc", algorithm="HS256")}  # expect: KV-API2-JWT-SECRET


@app.get("/users/{user_id}", response_model=UserOut, dependencies=[Depends(get_current_user)])  # expect: KV-API3-SENSITIVE-RESPONSE
def get_user(user_id: int, db=Depends(get_db)):
    return db.get(User, user_id)  # expect: KV-API1-BOLA


@app.post("/users", dependencies=[Depends(get_current_user)])  # expect: KV-ZT-AUTHZ
def create_user(body: UserIn, db=Depends(get_db)):
    user = User(**body.dict())  # expect: KV-API3-MASS-ASSIGN
    db.add(user)
    return {"id": user.id}


@app.delete("/admin/users/{user_id}")  # expect: KV-ZT-AUTHN
def delete_user(user_id: int, db=Depends(get_db)):
    db.delete(user_id)


@app.get("/fetch", dependencies=[Depends(get_current_user)])
def fetch(url: str):
    return requests.get(url).text  # expect: KV-API7-SSRF


def call_partner():
    return requests.get("https://partner.example.com/data", verify=False)  # expect: KV-API8-TLS-VERIFY
