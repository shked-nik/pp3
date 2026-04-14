# client/client_gui.py
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import requests
import json
from datetime import datetime
import threading
import urllib3
import socket

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class SecureMessengerClient:
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 Защищённый Мессенджер")
        self.root.geometry("1000x750")
        
        # Автоматическое определение адреса сервера
        self.base_url = self.detect_server_url()
        self.token = None
        self.user_id = None
        self.username = None
        self.role = None
        self.current_chat = None
        self.last_message_count = 0
        self.auto_refresh_enabled = False
        self.refresh_interval = 2000  # 2 секунды
        
        self.requests_session = requests.Session()
        self.requests_session.verify = False
        
        self.setup_login_window()
    
    def detect_server_url(self):
        """Определяет URL сервера"""
        # Попробуем localhost
        try:
            response = requests.get('https://localhost:5000/api/health', 
                                   verify=False, timeout=2)
            if response.status_code == 200:
                return 'https://localhost:5000/api'
        except:
            pass
        
        # Попробуем IP компьютера
        try:
            hostname = socket.gethostname()
            ip = socket.gethostbyname(hostname)
            response = requests.get(f'https://{ip}:5000/api/health', 
                                   verify=False, timeout=2)
            if response.status_code == 200:
                return f'https://{ip}:5000/api'
        except:
            pass
        
        # По умолчанию localhost
        return 'https://localhost:5000/api'
    
    def setup_login_window(self):
        self.login_frame = ttk.Frame(self.root, padding="20")
        self.login_frame.pack(fill=tk.BOTH, expand=True)
        
        ttk.Label(self.login_frame, text="🔐 Вход в систему", 
                 font=('Arial', 16, 'bold')).pack(pady=20)
        
        ttk.Label(self.login_frame, text="Адрес сервера:").pack(anchor=tk.W)
        self.server_url_entry = ttk.Entry(self.login_frame, width=50)
        self.server_url_entry.insert(0, self.base_url.replace('/api', ':5000'))
        self.server_url_entry.pack(pady=5)
        
        ttk.Label(self.login_frame, text="Логин:").pack(anchor=tk.W)
        self.username_entry = ttk.Entry(self.login_frame, width=40)
        self.username_entry.pack(pady=5)
        
        ttk.Label(self.login_frame, text="Пароль:").pack(anchor=tk.W)
        self.password_entry = ttk.Entry(self.login_frame, width=40, show="*")
        self.password_entry.pack(pady=5)
        
        ttk.Button(self.login_frame, text="Войти", 
                  command=self.login).pack(pady=10)
        
        ttk.Button(self.login_frame, text="Регистрация", 
                  command=self.show_register).pack(pady=5)
        
        self.status_label = ttk.Label(self.login_frame, text="", foreground="red")
        self.status_label.pack(pady=10)
    
    def show_register(self):
        register_window = tk.Toplevel(self.root)
        register_window.title("Регистрация")
        register_window.geometry("400x300")
        
        ttk.Label(register_window, text="Регистрация", 
                 font=('Arial', 14, 'bold')).pack(pady=10)
        
        ttk.Label(register_window, text="Адрес сервера:").pack(anchor=tk.W, padx=20)
        reg_server = ttk.Entry(register_window, width=40)
        reg_server.insert(0, self.server_url_entry.get())
        reg_server.pack(padx=20, pady=5)
        
        ttk.Label(register_window, text="Логин:").pack(anchor=tk.W, padx=20)
        reg_username = ttk.Entry(register_window, width=40)
        reg_username.pack(padx=20, pady=5)
        
        ttk.Label(register_window, text="Пароль (мин. 8 символов):").pack(anchor=tk.W, padx=20)
        reg_password = ttk.Entry(register_window, width=40, show="*")
        reg_password.pack(padx=20, pady=5)
        
        def register():
            try:
                base_url = reg_server.get().rstrip('/')
                if not base_url.startswith('https://'):
                    base_url = 'https://' + base_url
                if ':5000' not in base_url:
                    base_url = base_url + ':5000'
                api_url = base_url + '/api'
                
                response = requests.post(
                    f"{api_url}/register",
                    json={
                        'username': reg_username.get(),
                        'password': reg_password.get()
                    },
                    verify=False,
                    timeout=10
                )
                data = response.json()
                if response.status_code == 201:
                    messagebox.showinfo("Успех", "Пользователь зарегистрирован!")
                    register_window.destroy()
                else:
                    messagebox.showerror("Ошибка", data.get('error', 'Ошибка регистрации'))
            except Exception as e:
                messagebox.showerror("Ошибка", str(e))
        
        ttk.Button(register_window, text="Зарегистрироваться", 
                  command=register).pack(pady=20)
    
    def login(self):
        try:
            base_url = self.server_url_entry.get().rstrip('/')
            if not base_url.startswith('https://'):
                base_url = 'https://' + base_url
            if ':5000' not in base_url:
                base_url = base_url + ':5000'
            self.base_url = base_url + '/api'
            
            response = self.requests_session.post(
                f"{self.base_url}/login",
                json={
                    'username': self.username_entry.get(),
                    'password': self.password_entry.get()
                },
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                self.token = data['token']
                self.user_id = data['user_id']
                self.username = data['username']
                self.role = data.get('role', 'user')
                self.requests_session.headers.update({'Authorization': f'Bearer {self.token}'})
                
                self.login_frame.pack_forget()
                self.setup_main_window()
            else:
                error = response.json().get('error', 'Ошибка входа')
                self.status_label.config(text=error)
        except Exception as e:
            self.status_label.config(text=f"Ошибка соединения: {str(e)}")
    
    def setup_main_window(self):
        self.main_frame = ttk.Frame(self.root)
        self.main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Верхняя панель
        top_frame = ttk.Frame(self.main_frame)
        top_frame.pack(fill=tk.X, pady=(0, 10))
        
        ttk.Label(top_frame, text=f"👤 {self.username} ({self.role}) | 🌐 {self.base_url}", 
                 font=('Arial', 11, 'bold')).pack(side=tk.LEFT)
        
        ttk.Button(top_frame, text="📋 Журнал", 
                  command=self.show_logs).pack(side=tk.RIGHT, padx=5)
        ttk.Button(top_frame, text="➕ Создать чат", 
                  command=self.create_chat).pack(side=tk.RIGHT, padx=5)
        ttk.Button(top_frame, text="🚪 Выход", 
                  command=self.logout).pack(side=tk.RIGHT, padx=5)
        
        # Основная область
        main_paned = ttk.PanedWindow(self.main_frame, orient=tk.HORIZONTAL)
        main_paned.pack(fill=tk.BOTH, expand=True)
        
        # Левая панель - список чатов
        left_frame = ttk.Frame(main_paned, width=250)
        main_paned.add(left_frame, weight=1)
        
        ttk.Label(left_frame, text="💬 Чаты", 
                 font=('Arial', 12, 'bold')).pack(pady=10)
        
        self.chat_listbox = tk.Listbox(left_frame, width=30, height=20)
        self.chat_listbox.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        self.chat_listbox.bind('<<ListboxSelect>>', self.select_chat)
        
        ttk.Button(left_frame, text="🔄 Обновить чаты", 
                  command=self.load_chats).pack(pady=5)
        
        # Правая панель
        right_frame = ttk.Frame(main_paned)
        main_paned.add(right_frame, weight=3)
        
        # Сообщения
        messages_frame = ttk.LabelFrame(right_frame, text="💬 Сообщения", padding="5")
        messages_frame.pack(fill=tk.BOTH, expand=True)
        
        self.chat_title = ttk.Label(messages_frame, text="Выберите чат", 
                                   font=('Arial', 14, 'bold'))
        self.chat_title.pack(pady=5)
        
        self.messages_display = scrolledtext.ScrolledText(messages_frame, 
                                                         wrap=tk.WORD, 
                                                         state='disabled',
                                                         font=('Arial', 11))
        self.messages_display.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Автообновление
        self.auto_refresh_var = tk.BooleanVar(value=True)
        self.auto_refresh_check = ttk.Checkbutton(messages_frame, 
                                                  text="🔄 Автообновление сообщений (2 сек)",
                                                  variable=self.auto_refresh_var,
                                                  command=self.toggle_auto_refresh)
        self.auto_refresh_check.pack(pady=5)
        
        # Ввод сообщения
        input_frame = ttk.Frame(messages_frame)
        input_frame.pack(fill=tk.X, pady=5)
        
        self.message_entry = ttk.Entry(input_frame, font=('Arial', 11))
        self.message_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        self.message_entry.bind('<Return>', lambda e: self.send_message())
        
        ttk.Button(input_frame, text="📤 Отправить", 
                  command=self.send_message).pack(side=tk.RIGHT)
        
        # Участники
        members_frame = ttk.LabelFrame(right_frame, text="👥 Участники чата", padding="5")
        members_frame.pack(fill=tk.X, pady=(10, 0))
        
        self.members_listbox = tk.Listbox(members_frame, height=6)
        self.members_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        members_buttons = ttk.Frame(members_frame)
        members_buttons.pack(side=tk.RIGHT, padx=10, pady=5)
        
        ttk.Button(members_buttons, text="➕ Добавить", 
                  command=self.add_member).pack(fill=tk.X, pady=2)
        ttk.Button(members_buttons, text="➖ Удалить", 
                  command=self.remove_member).pack(fill=tk.X, pady=2)
        ttk.Button(members_buttons, text="🔄 Обновить", 
                  command=self.load_members).pack(fill=tk.X, pady=2)
        
        self.integrity_label = ttk.Label(right_frame, text="", 
                                        foreground="green")
        self.integrity_label.pack(pady=5)
        
        self.load_chats()
        self.start_auto_refresh()
    
    def start_auto_refresh(self):
        """Запуск автоматического обновления"""
        self.auto_refresh_enabled = True
        self.schedule_refresh()
    
    def toggle_auto_refresh(self):
        """Включение/выключение автообновления"""
        self.auto_refresh_enabled = self.auto_refresh_var.get()
        if self.auto_refresh_enabled:
            self.schedule_refresh()
    
    def schedule_refresh(self):
        """Планирование следующего обновления"""
        if self.auto_refresh_enabled and self.current_chat:
            self.root.after(self.refresh_interval, self.refresh_messages)
    
    def refresh_messages(self):
        """Обновление сообщений"""
        if self.current_chat and self.auto_refresh_enabled:
            self.load_messages(self.current_chat, silent=True)
        self.schedule_refresh()
    
    def load_chats(self):
        try:
            response = self.requests_session.get(
                f"{self.base_url}/chats",
                timeout=10
            )
            if response.status_code == 200:
                chats = response.json()
                self.chat_listbox.delete(0, tk.END)
                for chat in chats:
                    self.chat_listbox.insert(tk.END, f"{chat['name']} (ID: {chat['id']})")
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось загрузить чаты: {str(e)}")
    
    def select_chat(self, event):
        selection = self.chat_listbox.curselection()
        if selection:
            chat_info = self.chat_listbox.get(selection[0])
            chat_id = int(chat_info.split('(ID: ')[1].rstrip(')'))
            self.current_chat = chat_id
            self.chat_title.config(text=f"💬 Чат #{chat_id}")
            self.last_message_count = 0
            self.load_messages(chat_id)
            self.load_members()
    
    def load_messages(self, chat_id, silent=False):
        try:
            response = self.requests_session.get(
                f"{self.base_url}/chats/{chat_id}/messages",
                timeout=10
            )
            if response.status_code == 200:
                messages = response.json()
                
                # Проверяем, есть ли новые сообщения
                if len(messages) != self.last_message_count:
                    self.messages_display.config(state='normal')
                    self.messages_display.delete(1.0, tk.END)
                    
                    for msg in messages:
                        timestamp = datetime.fromisoformat(msg['timestamp'])
                        self.messages_display.insert(tk.END, 
                            f"[{timestamp.strftime('%H:%M:%S')}] {msg['sender']}: {msg['content']}\n")
                    
                    self.messages_display.config(state='disabled')
                    self.messages_display.see(tk.END)  # Прокрутка вниз
                    self.last_message_count = len(messages)
                    
                    if not silent:
                        self.integrity_label.config(text="✅ Сообщения загружены")
        except Exception as e:
            if not silent:
                messagebox.showerror("Ошибка", f"Не удалось загрузить сообщения: {str(e)}")
    
    def load_members(self):
        if not self.current_chat:
            return
        
        try:
            response = self.requests_session.get(
                f"{self.base_url}/chats/{self.current_chat}/members",
                timeout=10
            )
            if response.status_code == 200:
                members = response.json()
                self.members_listbox.delete(0, tk.END)
                for member in members:
                    marker = "👑" if member['role'] == 'admin' else "👤"
                    self.members_listbox.insert(tk.END, 
                        f"{marker} {member['username']} (ID: {member['id']})")
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось загрузить участников: {str(e)}")
    
    def send_message(self):
        if not self.current_chat:
            messagebox.showwarning("Предупреждение", "Выберите чат")
            return
        
        content = self.message_entry.get().strip()
        if not content:
            return
        
        try:
            response = self.requests_session.post(
                f"{self.base_url}/chats/{self.current_chat}/messages",
                json={'content': content},
                timeout=10
            )
            if response.status_code == 201:
                self.message_entry.delete(0, tk.END)
                self.last_message_count = 0  # Сброс для обновления
                self.load_messages(self.current_chat)
            else:
                error = response.json().get('error', 'Ошибка отправки')
                messagebox.showerror("Ошибка", error)
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось отправить: {str(e)}")
    
    def add_member(self):
        if not self.current_chat:
            messagebox.showwarning("Предупреждение", "Выберите чат")
            return
        
        try:
            response = self.requests_session.get(
                f"{self.base_url}/users",
                timeout=10
            )
            if response.status_code != 200:
                messagebox.showerror("Ошибка", "Не удалось получить список пользователей")
                return
            
            all_users = response.json()
            
            response = self.requests_session.get(
                f"{self.base_url}/chats/{self.current_chat}/members",
                timeout=10
            )
            current_members = response.json() if response.status_code == 200 else []
            current_ids = [m['id'] for m in current_members]
            
            available_users = [u for u in all_users if u['id'] not in current_ids]
            
            if not available_users:
                messagebox.showinfo("Информация", "Все пользователи уже в чате")
                return
            
            dialog = tk.Toplevel(self.root)
            dialog.title("Добавить участника")
            dialog.geometry("400x300")
            
            ttk.Label(dialog, text="Выберите пользователя:").pack(pady=10)
            
            user_listbox = tk.Listbox(dialog, width=50, height=10)
            user_listbox.pack(padx=20, pady=5)
            
            for user in available_users:
                user_listbox.insert(tk.END, f"{user['username']} (ID: {user['id']})")
            
            def add():
                selection = user_listbox.curselection()
                if selection:
                    selected_user = available_users[selection[0]]
                    try:
                        resp = self.requests_session.post(
                            f"{self.base_url}/chats/{self.current_chat}/members",
                            json={'user_id': selected_user['id']},
                            timeout=10
                        )
                        if resp.status_code == 200:
                            messagebox.showinfo("Успех", f"Пользователь {selected_user['username']} добавлен!")
                            dialog.destroy()
                            self.load_members()
                        else:
                            error = resp.json().get('error', 'Ошибка')
                            messagebox.showerror("Ошибка", error)
                    except Exception as e:
                        messagebox.showerror("Ошибка", str(e))
                else:
                    messagebox.showwarning("Предупреждение", "Выберите пользователя")
            
            ttk.Button(dialog, text="Добавить", command=add).pack(pady=20)
            
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
    
    def remove_member(self):
        if not self.current_chat:
            messagebox.showwarning("Предупреждение", "Выберите чат")
            return
        
        selection = self.members_listbox.curselection()
        if not selection:
            messagebox.showwarning("Предупреждение", "Выберите участника для удаления")
            return
        
        member_info = self.members_listbox.get(selection[0])
        member_id = int(member_info.split('(ID: ')[1].rstrip(')'))
        
        if messagebox.askyesno("Подтверждение", 
                              f"Удалить пользователя из чата?"):
            try:
                response = self.requests_session.delete(
                    f"{self.base_url}/chats/{self.current_chat}/members/{member_id}",
                    timeout=10
                )
                if response.status_code == 200:
                    messagebox.showinfo("Успех", "Пользователь удалён из чата")
                    self.load_members()
                else:
                    error = response.json().get('error', 'Ошибка')
                    messagebox.showerror("Ошибка", error)
            except Exception as e:
                messagebox.showerror("Ошибка", str(e))
    
    def create_chat(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Создать чат")
        dialog.geometry("500x400")
        
        ttk.Label(dialog, text="Название чата:").pack(pady=10)
        chat_name = ttk.Entry(dialog, width=50)
        chat_name.pack(pady=5)
        
        ttk.Label(dialog, text="Добавить участников (необязательно):").pack(pady=10)
        
        try:
            response = self.requests_session.get(
                f"{self.base_url}/users",
                timeout=10
            )
            all_users = response.json() if response.status_code == 200 else []
            
            users_frame = ttk.Frame(dialog)
            users_frame.pack(pady=5)
            
            user_listbox = tk.Listbox(users_frame, width=50, height=10, selectmode=tk.MULTIPLE)
            user_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
            
            scrollbar = ttk.Scrollbar(users_frame, orient=tk.VERTICAL, command=user_listbox.yview)
            scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
            user_listbox.config(yscrollcommand=scrollbar.set)
            
            for user in all_users:
                if user['id'] != self.user_id:
                    user_listbox.insert(tk.END, f"{user['username']} (ID: {user['id']})")
            
            def create():
                name = chat_name.get().strip()
                if not name:
                    messagebox.showwarning("Предупреждение", "Введите название чата")
                    return
                
                selections = user_listbox.curselection()
                member_ids = []
                for idx in selections:
                    user_info = user_listbox.get(idx)
                    user_id = int(user_info.split('(ID: ')[1].rstrip(')'))
                    member_ids.append(user_id)
                
                try:
                    response = self.requests_session.post(
                        f"{self.base_url}/chats",
                        json={'name': name, 'members': member_ids},
                        timeout=10
                    )
                    if response.status_code == 201:
                        messagebox.showinfo("Успех", "Чат создан!")
                        dialog.destroy()
                        self.load_chats()
                    else:
                        error = response.json().get('error', 'Ошибка')
                        messagebox.showerror("Ошибка", error)
                except Exception as e:
                    messagebox.showerror("Ошибка", str(e))
            
            ttk.Button(dialog, text="Создать", command=create).pack(pady=20)
            
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
    
    def show_logs(self):
        try:
            response = self.requests_session.get(
                f"{self.base_url}/logs",
                timeout=10
            )
            if response.status_code == 200:
                logs = response.json()
                log_window = tk.Toplevel(self.root)
                log_window.title("📋 Журнал безопасности")
                log_window.geometry("800x600")
                
                text = scrolledtext.ScrolledText(log_window, font=('Courier', 10))
                text.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
                
                for log in logs:
                    status = "✅" if log['success'] else "❌"
                    text.insert(tk.END, 
                        f"{status} [{log['timestamp']}] {log['event_type']}: {log['description']}\n")
                
                text.config(state='disabled')
            else:
                messagebox.showerror("Ошибка", "Нет доступа к журналам")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
    
    def logout(self):
        self.auto_refresh_enabled = False
        self.token = None
        self.user_id = None
        self.main_frame.pack_forget()
        self.setup_login_window()

if __name__ == "__main__":
    root = tk.Tk()
    app = SecureMessengerClient(root)
    root.mainloop()