# server/app.py
from flask import Flask, request, jsonify, g
from flask_cors import CORS
from database import db, User, Chat, ChatMembers, Message, SecurityLog
from auth import AuthManager
from crypto import CryptoManager
from datetime import datetime
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///messenger.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'change-this-in-production')

# Разрешаем CORS для всех (для разработки)
CORS(app, resources={r"/api/*": {"origins": "*"}})
db.init_app(app)

auth_manager = AuthManager(app)
crypto_manager = CryptoManager(app.config['SECRET_KEY'])

# Инициализация БД
with app.app_context():
    db.create_all()
    if not User.query.filter_by(username='admin').first():
        admin = User(username='admin', role='admin')
        admin.set_password('Admin123!')
        db.session.add(admin)
        db.session.commit()

@app.before_request
def before_request():
    token = request.headers.get('Authorization')
    if token and token.startswith('Bearer '):
        user_id = token.split(' ')[1]
        try:
            user = User.query.get(int(user_id))
            if user and auth_manager.check_account_lock(user):
                g.user_id = user.id
                g.user = user
        except (ValueError, TypeError):
            pass

@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'error': 'Требуется логин и пароль'}), 400
    
    if len(password) < 8:
        return jsonify({'error': 'Пароль должен быть не менее 8 символов'}), 400
    
    if User.query.filter_by(username=username).first():
        auth_manager.log_security_event(None, 'REGISTER_FAILED', 
                                      f'Duplicate username: {username}', success=False)
        return jsonify({'error': 'Пользователь уже существует'}), 409
    
    user = User(username=username, role='user')
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    
    auth_manager.log_security_event(user.id, 'REGISTER_SUCCESS', f'New user: {username}')
    return jsonify({'message': 'Пользователь зарегистрирован', 'user_id': user.id}), 201

@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    user = User.query.filter_by(username=username).first()
    
    if not user:
        auth_manager.log_security_event(None, 'LOGIN_FAILED', 
                                      f'Unknown user: {username}', success=False)
        return jsonify({'error': 'Неверный логин или пароль'}), 401
    
    if not auth_manager.check_account_lock(user):
        auth_manager.log_security_event(user.id, 'LOGIN_FAILED', 
                                      'Account locked', success=False)
        return jsonify({'error': 'Аккаунт заблокирован'}), 403
    
    if not user.check_password(password):
        auth_manager.record_failed_attempt(user)
        auth_manager.log_security_event(user.id, 'LOGIN_FAILED', 
                                      'Invalid password', success=False)
        return jsonify({'error': 'Неверный логин или пароль'}), 401
    
    auth_manager.record_successful_login(user)
    return jsonify({
        'message': 'Вход выполнен',
        'user_id': user.id,
        'username': user.username,
        'role': user.role,
        'token': str(user.id)
    }), 200

@app.route('/api/users', methods=['GET'])
@auth_manager.require_auth
def get_users():
    users = User.query.all()
    return jsonify([{
        'id': user.id,
        'username': user.username,
        'role': user.role
    } for user in users]), 200

@app.route('/api/chats', methods=['GET'])
@auth_manager.require_auth
def get_chats():
    user = User.query.get(g.user_id)
    chats = user.chats
    return jsonify([{
        'id': chat.id,
        'name': chat.name,
        'created_at': chat.created_at.isoformat()
    } for chat in chats]), 200

@app.route('/api/chats', methods=['POST'])
@auth_manager.require_auth
def create_chat():
    data = request.get_json()
    name = data.get('name')
    member_ids = data.get('members', [])
    
    if not name:
        return jsonify({'error': 'Требуется название чата'}), 400
    
    chat = Chat(name=name, created_by=g.user_id)
    db.session.add(chat)
    db.session.flush()
    
    chat.members.append(g.user)
    
    for member_id in member_ids:
        member = User.query.get(member_id)
        if member:
            chat.members.append(member)
    
    db.session.commit()
    
    auth_manager.log_security_event(g.user_id, 'CHAT_CREATED', f'Chat: {name}')
    return jsonify({'message': 'Чат создан', 'chat_id': chat.id}), 201

@app.route('/api/chats/<int:chat_id>/messages', methods=['GET'])
@auth_manager.require_auth
def get_messages(chat_id):
    user = User.query.get(g.user_id)
    chat = Chat.query.get(chat_id)
    
    if not chat or user not in chat.members:
        auth_manager.log_security_event(g.user_id, 'UNAUTHORIZED_CHAT_ACCESS', 
                                      f'Chat ID: {chat_id}', success=False)
        return jsonify({'error': 'Нет доступа к чату'}), 403
    
    messages = Message.query.filter_by(chat_id=chat_id, is_deleted=False)\
                           .order_by(Message.timestamp).all()
    
    return jsonify([{
        'id': msg.id,
        'content': msg.content,
        'sender': msg.sender.username,
        'timestamp': msg.timestamp.isoformat(),
        'signature': msg.hmac_signature
    } for msg in messages]), 200

@app.route('/api/chats/<int:chat_id>/messages', methods=['POST'])
@auth_manager.require_auth
def send_message(chat_id):
    data = request.get_json()
    content = data.get('content')
    
    if not content:
        return jsonify({'error': 'Пустое сообщение'}), 400
    
    user = User.query.get(g.user_id)
    chat = Chat.query.get(chat_id)
    
    if not chat or user not in chat.members:
        auth_manager.log_security_event(g.user_id, 'UNAUTHORIZED_MESSAGE_SEND', 
                                      f'Chat ID: {chat_id}', success=False)
        return jsonify({'error': 'Нет доступа к чату'}), 403
    
    timestamp = int(datetime.utcnow().timestamp())
    signature = crypto_manager.generate_hmac(content, timestamp)
    
    message = Message(
        chat_id=chat_id,
        user_id=g.user_id,
        content=content,
        hmac_signature=signature,
        timestamp=datetime.utcnow()
    )
    db.session.add(message)
    db.session.commit()
    
    auth_manager.log_security_event(g.user_id, 'MESSAGE_SENT', f'Chat: {chat_id}')
    return jsonify({'message': 'Сообщение отправлено', 'message_id': message.id}), 201

@app.route('/api/chats/<int:chat_id>/members', methods=['GET'])
@auth_manager.require_auth
def get_chat_members(chat_id):
    user = User.query.get(g.user_id)
    chat = Chat.query.get(chat_id)
    
    if not chat or user not in chat.members:
        auth_manager.log_security_event(g.user_id, 'UNAUTHORIZED_CHAT_ACCESS', 
                                      f'Chat ID: {chat_id}', success=False)
        return jsonify({'error': 'Нет доступа к чату'}), 403
    
    return jsonify([{
        'id': member.id,
        'username': member.username,
        'role': member.role
    } for member in chat.members]), 200

@app.route('/api/chats/<int:chat_id>/members', methods=['POST'])
@auth_manager.require_auth
def add_chat_member(chat_id):
    data = request.get_json()
    user_id = data.get('user_id')
    
    if not user_id:
        return jsonify({'error': 'Требуется ID пользователя'}), 400
    
    current_user = User.query.get(g.user_id)
    chat = Chat.query.get(chat_id)
    
    if not chat:
        return jsonify({'error': 'Чат не найден'}), 404
    
    if chat.created_by != g.user_id and current_user.role != 'admin':
        auth_manager.log_security_event(g.user_id, 'UNAUTHORIZED_MEMBER_ADD', 
                                      f'Chat ID: {chat_id}', success=False)
        return jsonify({'error': 'Недостаточно прав'}), 403
    
    new_member = User.query.get(user_id)
    if not new_member:
        return jsonify({'error': 'Пользователь не найден'}), 404
    
    if new_member in chat.members:
        return jsonify({'error': 'Пользователь уже в чате'}), 409
    
    chat.members.append(new_member)
    db.session.commit()
    
    auth_manager.log_security_event(g.user_id, 'MEMBER_ADDED', 
                                  f'User {user_id} added to chat {chat_id}')
    return jsonify({'message': 'Пользователь добавлен', 'user_id': user_id}), 200

@app.route('/api/chats/<int:chat_id>/members/<int:member_id>', methods=['DELETE'])
@auth_manager.require_auth
def remove_chat_member(chat_id, member_id):
    current_user = User.query.get(g.user_id)
    chat = Chat.query.get(chat_id)
    
    if not chat:
        return jsonify({'error': 'Чат не найден'}), 404
    
    if chat.created_by != g.user_id and current_user.role != 'admin':
        auth_manager.log_security_event(g.user_id, 'UNAUTHORIZED_MEMBER_REMOVE', 
                                      f'Chat ID: {chat_id}', success=False)
        return jsonify({'error': 'Недостаточно прав'}), 403
    
    member = User.query.get(member_id)
    if not member:
        return jsonify({'error': 'Пользователь не найден'}), 404
    
    if member not in chat.members:
        return jsonify({'error': 'Пользователь не в чате'}), 404
    
    if member.id == chat.created_by:
        return jsonify({'error': 'Нельзя удалить создателя чата'}), 403
    
    chat.members.remove(member)
    db.session.commit()
    
    auth_manager.log_security_event(g.user_id, 'MEMBER_REMOVED', 
                                  f'User {member_id} removed from chat {chat_id}')
    return jsonify({'message': 'Пользователь удалён', 'user_id': member_id}), 200

@app.route('/api/verify-message/<int:message_id>', methods=['POST'])
@auth_manager.require_auth
def verify_message(message_id):
    message = Message.query.get(message_id)
    if not message:
        return jsonify({'error': 'Сообщение не найдено'}), 404
    
    user = User.query.get(g.user_id)
    chat = Chat.query.get(message.chat_id)
    
    if not chat or user not in chat.members:
        return jsonify({'error': 'Нет доступа'}), 403
    
    timestamp = int(message.timestamp.timestamp())
    is_valid = crypto_manager.verify_hmac(
        message.content, 
        timestamp, 
        message.hmac_signature
    )
    
    return jsonify({
        'message_id': message_id,
        'integrity_valid': is_valid,
        'timestamp': message.timestamp.isoformat()
    }), 200

@app.route('/api/logs', methods=['GET'])
@auth_manager.require_auth
@auth_manager.require_role('admin')
def get_logs():
    logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).limit(100).all()
    return jsonify([{
        'id': log.id,
        'timestamp': log.timestamp.isoformat(),
        'user_id': log.user_id,
        'event_type': log.event_type,
        'description': log.description,
        'ip_address': log.ip_address,
        'success': log.success
    } for log in logs]), 200

@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({'status': 'ok', 'timestamp': datetime.utcnow().isoformat()}), 200

if __name__ == '__main__':
    # Для доступа с других компьютеров - host='0.0.0.0'
    app.run(host='0.0.0.0', port=5000, ssl_context='adhoc')