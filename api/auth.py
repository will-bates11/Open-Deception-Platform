from datetime import datetime, timedelta, timezone
from uuid import uuid4

import bcrypt
import jwt

from api.config import settings

# Configuration
SECRET_KEY = settings.JWT_SECRET_KEY
ALGORITHM = settings.JWT_ALGORITHM
ACCESS_TOKEN_EXPIRE_MINUTES = settings.ACCESS_TOKEN_EXPIRE_MINUTES


def verify_password(plain_password: str, hashed_password: str) -> bool:
    pw = plain_password.encode() if isinstance(plain_password, str) else plain_password
    hp = hashed_password.encode() if isinstance(hashed_password, str) else hashed_password
    return bcrypt.checkpw(pw, hp)


def get_password_hash(password: str) -> str:
    pw = password.encode() if isinstance(password, str) else password
    return bcrypt.hashpw(pw, bcrypt.gensalt()).decode()


def create_access_token(data: dict):
    to_encode = data.copy()
    issued_at = datetime.now(timezone.utc)
    expire = issued_at + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire, "iat": issued_at, "jti": str(uuid4())})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt
