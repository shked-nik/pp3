from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.backends import default_backend
import hashlib
import os
import time

class CryptoManager:
    def __init__(self, secret_key):
        self.secret_key = secret_key.encode()
    
    def generate_hmac(self, message: str, timestamp: int) -> str:
        """Создание HMAC подписи для контроля целостности"""
        data = f"{message}:{timestamp}".encode()
        h = hmac.HMAC(self.secret_key, hashes.SHA256(), backend=default_backend())
        h.update(data)
        return h.finalize().hex()
    
    def verify_hmac(self, message: str, timestamp: int, signature: str) -> bool:
        """Проверка целостности сообщения"""
        try:
            expected = self.generate_hmac(message, timestamp)
            return hmac.compare_digest(expected, signature)
        except Exception:
            return False
    
    def generate_nonce(self) -> str:
        """Генерация уникального nonce для защиты от replay-атак"""
        return os.urandom(16).hex()
    
    def hash_password(self, password: str) -> str:
        """Хеширование пароля с солью"""
        salt = os.urandom(32)
        pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
        return salt.hex() + ':' + pwd_hash.hex()
    
    def verify_password(self, password: str, stored_hash: str) -> bool:
        """Проверка пароля"""
        try:
            salt_hex, pwd_hash_hex = stored_hash.split(':')
            salt = bytes.fromhex(salt_hex)
            pwd_hash = bytes.fromhex(pwd_hash_hex)
            new_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
            return hmac.compare_digest(new_hash, pwd_hash)
        except Exception:
            return False