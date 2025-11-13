import hashlib
import hmac
import os
import secrets
from typing import Tuple, Optional

class SRPServer:
    """Implementação do lado do servidor do protocolo SRP"""
    
    def __init__(self, N: int, g: int, k: int):
        self.N = N  # Número primo grande (módulo)
        self.g = g  # Gerador
        self.k = k  # Parâmetro de multiplicação
        self.users = {}  # Banco de dados de usuários
        
    def register_user(self, username: str, password: str, salt: bytes = None) -> Tuple[bytes, bytes]:
        """Registra um novo usuário no sistema"""
        if salt is None:
            salt = os.urandom(16)
        
        # Calcula x = H(salt || password)
        x = self._hash(salt + password.encode('utf-8'))
        x_int = int.from_bytes(x, 'big')
        
        # Calcula v = g^x % N
        v = pow(self.g, x_int, self.N)
        
        # Armazena as credenciais
        self.users[username] = {
            'salt': salt,
            'verifier': v,
            'x': x_int
        }
        
        return salt, v.to_bytes((v.bit_length() + 7) // 8, 'big')
    
    def start_authentication(self, username: str) -> Tuple[Optional[bytes], int, Optional[bytes]]:
        """Inicia o processo de autenticação"""
        if username not in self.users:
            return None, 0, None
        
        # Gera b aleatório e calcula B
        b = secrets.randbelow(self.N - 1) + 1
        self.b = b
        
        user_data = self.users[username]
        v = user_data['verifier']
        
        # B = k*v + g^b % N
        B = (self.k * v + pow(self.g, b, self.N)) % self.N
        
        self.current_user = username
        self.B = B
        
        return user_data['salt'], B, b.to_bytes((b.bit_length() + 7) // 8, 'big')
    
    def verify_client_proof(self, A: int, client_proof: bytes) -> Optional[bytes]:
        """Verifica a prova do cliente e retorna a prova do servidor"""
        if not hasattr(self, 'current_user'):
            return None
        
        user_data = self.users[self.current_user]
        
        # Calcula u = H(A || B)
        u_bytes = self._hash(A.to_bytes((A.bit_length() + 7) // 8, 'big') + 
                            self.B.to_bytes((self.B.bit_length() + 7) // 8, 'big'))
        u = int.from_bytes(u_bytes, 'big')
        
        # Calcula S = (A * v^u)^b % N
        S = pow(A * pow(user_data['verifier'], u, self.N), self.b, self.N)
        
        # Calcula K = H(S)
        K = self._hash(S.to_bytes((S.bit_length() + 7) // 8, 'big'))
        
        # Calcula a prova esperada do cliente M1 = H(A || B || K)
        expected_proof = self._hash(
            A.to_bytes((A.bit_length() + 7) // 8, 'big') +
            self.B.to_bytes((self.B.bit_length() + 7) // 8, 'big') +
            K
        )
        
        # Verifica se as provas coincidem
        if hmac.compare_digest(client_proof, expected_proof):
            # Calcula a prova do servidor M2 = H(A || M1 || K)
            server_proof = self._hash(
                A.to_bytes((A.bit_length() + 7) // 8, 'big') +
                client_proof +
                K
            )
            return server_proof
        
        return None
    
    def _hash(self, data: bytes) -> bytes:
        """Função hash SHA-256"""
        return hashlib.sha256(data).digest()

class SRPClient:
    """Implementação do lado do cliente do protocolo SRP"""
    
    def __init__(self, N: int, g: int, k: int):
        self.N = N
        self.g = g
        self.k = k
    
    def start_authentication(self, username: str, password: str) -> Tuple[int, bytes]:
        """Inicia a autenticação do lado do cliente"""
        self.username = username
        self.password = password
        
        # Gera a aleatório e calcula A
        a = secrets.randbelow(self.N - 1) + 1
        self.a = a
        A = pow(self.g, a, self.N)
        self.A = A
        
        return A, a.to_bytes((a.bit_length() + 7) // 8, 'big')
    
    def process_challenge(self, salt: bytes, B: int) -> bytes:
        """Processa o desafio do servidor e retorna a prova do cliente"""
        # Calcula x = H(salt || password)
        x = self._hash(salt + self.password.encode('utf-8'))
        x_int = int.from_bytes(x, 'big')
        
        # Calcula u = H(A || B)
        u_bytes = self._hash(
            self.A.to_bytes((self.A.bit_length() + 7) // 8, 'big') +
            B.to_bytes((B.bit_length() + 7) // 8, 'big')
        )
        u = int.from_bytes(u_bytes, 'big')
        
        # Calcula S = (B - k * g^x)^(a + u*x) % N
        base = (B - self.k * pow(self.g, x_int, self.N)) % self.N
        exponent = (self.a + u * x_int) % self.N
        S = pow(base, exponent, self.N)
        
        # Calcula K = H(S)
        K = self._hash(S.to_bytes((S.bit_length() + 7) // 8, 'big'))
        self.K = K
        
        # Calcula a prova do cliente M1 = H(A || B || K)
        client_proof = self._hash(
            self.A.to_bytes((self.A.bit_length() + 7) // 8, 'big') +
            B.to_bytes((B.bit_length() + 7) // 8, 'big') +
            K
        )
        
        self.B = B
        self.client_proof = client_proof
        
        return client_proof
    
    def verify_server_proof(self, server_proof: bytes) -> bool:
        """Verifica a prova do servidor"""
        # Calcula a prova esperada do servidor M2 = H(A || M1 || K)
        expected_server_proof = self._hash(
            self.A.to_bytes((self.A.bit_length() + 7) // 8, 'big') +
            self.client_proof +
            self.K
        )
        
        return hmac.compare_digest(server_proof, expected_server_proof)
    
    def _hash(self, data: bytes) -> bytes:
        """Função hash SHA-256"""
        return hashlib.sha256(data).digest()

def demo_srp_protocol():
    """Demonstração completa do protocolo SRP"""
    print("=== DEMONSTRAÇÃO DO PROTOCOLO SRP ===\n")
    
    # Parâmetros do protocolo (usando valores comuns do SRP-6)
    N = 0xffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff
    g = 2
    k = 3
    
    print(f"Parâmetros do protocolo:")
    print(f"N (primo): {hex(N)[:20]}...")
    print(f"g (gerador): {g}")
    print(f"k: {k}\n")
    
    # Inicializa servidor e cliente
    server = SRPServer(N, g, k)
    client = SRPClient(N, g, k)
    
    # Registro de usuário
    username = "alice"
    password = "senha_secreta123"
    
    print("1. REGISTRO DO USUÁRIO")
    salt, verifier = server.register_user(username, password)
    print(f"Usuário: {username}")
    print(f"Salt: {salt.hex()}")
    print(f"Verifier: {verifier.hex()}\n")
    
    # Autenticação
    print("2. PROCESSO DE AUTENTICAÇÃO")
    
    # Cliente inicia autenticação
    A, a_private = client.start_authentication(username, password)
    print(f"Cliente → Servidor:")
    print(f"  Username: {username}")
    print(f"  A: {A}\n")
    
    # Servidor responde com desafio
    salt, B, b_private = server.start_authentication(username)
    print(f"Servidor → Cliente:")
    print(f"  Salt: {salt.hex()}")
    print(f"  B: {B}\n")
    
    # Cliente processa desafio e envia prova
    client_proof = client.process_challenge(salt, B)
    print(f"Cliente → Servidor:")
    print(f"  Client Proof: {client_proof.hex()}\n")
    
    # Servidor verifica prova do cliente e envia prova do servidor
    server_proof = server.verify_client_proof(A, client_proof)
    
    if server_proof:
        print(f"Servidor → Cliente:")
        print(f"  Server Proof: {server_proof.hex()}\n")
        
        # Cliente verifica prova do servidor
        is_valid = client.verify_server_proof(server_proof)
        
        print("3. RESULTADO FINAL")
        if is_valid:
            print("✅ AUTENTICAÇÃO BEM-SUCEDIDA!")
            print("Ambas as partes provaram seu conhecimento da senha compartilhada.")
        else:
            print("❌ FALHA NA AUTENTICAÇÃO!")
            print("A prova do servidor não é válida.")
    else:
        print("❌ FALHA NA AUTENTICAÇÃO!")
        print("A prova do cliente não é válida.")

def test_srp_security():
    """Testa aspectos de segurança do protocolo SRP"""
    print("\n=== TESTES DE SEGURANÇA ===\n")
    
    N = 0xffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff
    g = 2
    k = 3
    
    server = SRPServer(N, g, k)
    client = SRPClient(N, g, k)
    
    # Teste 1: Senha incorreta
    print("Teste 1: Senha incorreta")
    username = "bob"
    correct_password = "senha_correta"
    wrong_password = "senha_errada"
    
    server.register_user(username, correct_password)
    A, _ = client.start_authentication(username, wrong_password)
    salt, B, _ = server.start_authentication(username)
    client_proof = client.process_challenge(salt, B)
    server_proof = server.verify_client_proof(A, client_proof)
    
    if server_proof is None:
        print("✅ Senha incorreta rejeitada corretamente")
    else:
        print("❌ Falha: Senha incorreta aceita")
    
    # Teste 2: Usuário inexistente
    print("\nTeste 2: Usuário inexistente")
    salt, B, _ = server.start_authentication("usuario_inexistente")
    if salt is None:
        print("✅ Usuário inexistente rejeitado corretamente")
    else:
        print("❌ Falha: Usuário inexistente aceito")

if __name__ == "__main__":
    # Executa a demonstração completa
    demo_srp_protocol()
    
    # Executa testes de segurança
    test_srp_security()
    
    print("Protocolo SRP implementado com sucesso em Python!")
