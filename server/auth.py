from functools import wraps
from flask import request, jsonify, g
from datetime import datetime, timedelta
from database import db, User, SecurityLog

class AuthManager:
    def __init__(self, app):
        self.app = app
        self.max_attempts = 5
        self.lock_time = 30  # минут
    
    def log_security_event(self, user_id, event_type, description, success=True):
        """Журналирование событий безопасности"""
        log = SecurityLog(
            user_id=user_id,
            event_type=event_type,
            description=description,
            ip_address=request.remote_addr,
            success=success
        )
        db.session.add(log)
        db.session.commit()
    
    def check_account_lock(self, user):
        """Проверка блокировки аккаунта"""
        if user.locked_until and user.locked_until > datetime.utcnow():
            return False
        elif user.locked_until and user.locked_until <= datetime.utcnow():
            user.failed_attempts = 0
            user.locked_until = None
            db.session.commit()
        return True
    
    def record_failed_attempt(self, user):
        """Запись неудачной попытки входа"""
        user.failed_attempts += 1
        if user.failed_attempts >= self.max_attempts:
            user.locked_until = datetime.utcnow() + timedelta(minutes=self.lock_time)
            self.log_security_event(user.id, 'ACCOUNT_LOCKED', 
                                  f'Account locked after {user.failed_attempts} failed attempts')
        db.session.commit()
    
    def record_successful_login(self, user):
        """Запись успешного входа"""
        user.failed_attempts = 0
        user.locked_until = None
        db.session.commit()
        self.log_security_event(user.id, 'LOGIN_SUCCESS', 'Successful login')
    
    def require_auth(self, f):
        """Декоратор для защиты эндпоинтов"""
        @wraps(f)
        def decorated(*args, **kwargs):
            if 'user_id' not in g:
                self.log_security_event(None, 'UNAUTHORIZED_ACCESS', 
                                      f'Attempt to access {request.endpoint}', success=False)
                return jsonify({'error': 'Требуется аутентификация'}), 401
            return f(*args, **kwargs)
        return decorated
    
    def require_role(self, required_role):
        """Декоратор для проверки роли"""
        def decorator(f):
            @wraps(f)
            def decorated(*args, **kwargs):
                user = User.query.get(g.user_id)
                if not user or user.role != required_role:
                    self.log_security_event(g.user_id, 'FORBIDDEN_ACCESS', 
                                          f'Attempt to access admin function', success=False)
                    return jsonify({'error': 'Недостаточно прав'}), 403
                return f(*args, **kwargs)
            return decorated
        return decorator