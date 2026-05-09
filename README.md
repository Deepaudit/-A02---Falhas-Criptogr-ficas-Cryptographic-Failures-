# 🔐 A02 - Falhas Criptográficas (Cryptographic Failures)

## 📖 Teoria (20%)

Ocorre quando dados sensíveis (senhas, cartões, dados pessoais) são transmitidos ou armazenados **sem criptografia adequada** ou com algoritmos obsoletos.

**Impacto:** Vazamento de senhas, dados bancários, informações pessoais, ataques man-in-the-middle.

---

## 💻 Prática (80%)

### 🔴 Código VULNERÁVEL

#### Exemplo 1 — Senhas em MD5 / sem salt
```python
import hashlib

# ❌ MD5 — completamente quebrado para senhas
def hash_password_bad(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()

# ❌ SHA1 — também inseguro para senhas
def hash_password_also_bad(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest()

# Resultado:
# hash_password_bad("123456") → "e10adc3949ba59abbe56e057f20f883e"
# Quebrável em segundos via rainbow tables!
```

**Como explorar:**
```bash
# Crackear hash MD5 com hashcat
hashcat -m 0 hashes.txt rockyou.txt

# Online — CrackStation, Hashes.com
# e10adc3949ba59abbe56e057f20f883e → 123456 (instantâneo!)

# John the Ripper
john --format=raw-md5 hashes.txt --wordlist=/usr/share/wordlists/rockyou.txt
```

---

#### Exemplo 2 — Dados sensíveis em texto plano no banco
```sql
-- ❌ Tabela com dados sem criptografia
CREATE TABLE users (
    id INT PRIMARY KEY,
    email VARCHAR(255),
    password VARCHAR(255),         -- senha MD5 ou plaintext
    credit_card VARCHAR(16),       -- número completo do cartão!
    cpf VARCHAR(11),               -- CPF em texto plano
    created_at TIMESTAMP
);

-- Se o banco vazar → todos os dados expostos!
```

---

#### Exemplo 3 — Chave hardcoded no código
```python
# ❌ NUNCA faça isso
SECRET_KEY = "minha_chave_super_secreta_123"
API_KEY = "sk-1234567890abcdef"

def encrypt_data(data):
    from cryptography.fernet import Fernet
    # ❌ Chave fixa e exposta no código-fonte
    key = b"hardcoded_key_32_bytes_exactly!!"
    f = Fernet(key)
    return f.encrypt(data.encode())
```

---

### 🟢 Código SEGURO

#### Correção 1 — Hashing seguro com bcrypt
```python
import bcrypt

# ✅ bcrypt — lento por design, resistente a brute force
def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)  # Custo computacional alto
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(
        password.encode('utf-8'),
        hashed.encode('utf-8')
    )

# Uso:
hashed = hash_password("minha_senha")
# "$2b$12$..." — inclui salt automaticamente!
print(verify_password("minha_senha", hashed))  # True
print(verify_password("senha_errada", hashed)) # False
```

#### Alternativa com Argon2 (estado da arte)
```python
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ph = PasswordHasher(
    time_cost=2,      # Iterações
    memory_cost=65536, # 64MB de memória
    parallelism=2,     # Threads
)

hashed = ph.hash("minha_senha")
# "$argon2id$v=19$m=65536,t=2,p=2$..."

try:
    ph.verify(hashed, "minha_senha")
    print("Senha correta!")
except VerifyMismatchError:
    print("Senha incorreta!")
```

---

#### Correção 2 — Criptografia de dados sensíveis
```python
from cryptography.fernet import Fernet
import os
import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

class SecureDataStore:
    def __init__(self):
        # ✅ Chave vem de variável de ambiente
        self.key = self._load_key()
        self.cipher = Fernet(self.key)

    def _load_key(self) -> bytes:
        key = os.environ.get("ENCRYPTION_KEY")
        if not key:
            raise ValueError("ENCRYPTION_KEY não configurada!")
        return key.encode()

    def encrypt(self, data: str) -> str:
        # ✅ Criptografia simétrica forte (AES-128-CBC)
        return self.cipher.encrypt(data.encode()).decode()

    def decrypt(self, encrypted: str) -> str:
        return self.cipher.decrypt(encrypted.encode()).decode()

    # Para cartão de crédito, armazene apenas últimos 4 dígitos
    @staticmethod
    def mask_card(card_number: str) -> str:
        return f"**** **** **** {card_number[-4:]}"

# Gerando chave segura (faça UMA vez e salve no .env)
# key = Fernet.generate_key()
# print(key.decode())  # Cole no .env como ENCRYPTION_KEY
```

---

#### Correção 3 — Configuração HTTPS/TLS
```nginx
# nginx.conf — ✅ Configuração TLS segura
server {
    listen 443 ssl http2;
    
    # ✅ TLS 1.2 e 1.3 apenas (nunca SSL 3.0, TLS 1.0/1.1)
    ssl_protocols TLSv1.2 TLSv1.3;
    
    # ✅ Cifras seguras
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    
    # ✅ HSTS — força HTTPS por 1 ano
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    
    # Redirecionar HTTP → HTTPS
    return 301 https://$server_name$request_uri;
}
```

---

### 🧪 Lab Prático

```bash
# Teste SSL/TLS do seu servidor
testssl.sh https://seusite.com

# Verificar algoritmos fracos
nmap --script ssl-enum-ciphers -p 443 seusite.com

# SSLyze
sslyze --regular seusite.com

# Verificar se site usa HTTP (inseguro)
curl -I http://seusite.com  # Deve redirecionar para HTTPS
```

---

### 🛠️ Ferramentas

```bash
# Hashcat — crack de hashes
hashcat -m 0 hash.txt rockyou.txt      # MD5
hashcat -m 100 hash.txt rockyou.txt    # SHA1
hashcat -m 3200 hash.txt rockyou.txt   # bcrypt (muito lento!)

# John the Ripper
john --list=formats  # Listar formatos suportados
john hash.txt --wordlist=rockyou.txt

# Verificar headers de segurança
curl -I https://seusite.com | grep -i "strict\|hsts\|secure"
```

---

### ✅ Checklist de Prevenção

- [ ] Usar bcrypt, Argon2 ou scrypt para senhas (NUNCA MD5/SHA1)
- [ ] TLS 1.2+ em todas as comunicações
- [ ] Nunca armazenar dados sensíveis desnecessariamente
- [ ] Chaves e segredos em variáveis de ambiente / vault
- [ ] Mascarar dados sensíveis em logs
- [ ] Rotação periódica de chaves de criptografia
- [ ] HSTS habilitado no servidor web
