import math
import random


def gcd(a, b):              # Função que utilizamos para calcular o MDC, usamos para calcular os co-primos
    while b != 0:
        a, b = b, a % b
    return a


class RSAKeyGenerator:      # Classe para gerar as chaves
    def __init__(self, p, q):
        if not self._is_prime(p) or not self._is_prime(q):
            raise ValueError("Ambos os números devem ser primos.")
        if p == q:
            raise ValueError("Os primos p e q devem ser distintos.")

        self.p = p
        self.q = q

        # Cálculo do módulo (n)
        self.n = self.p * self.q

        # Cálculo do Totiente de Euler
        self.phi = (self.p - 1) * (self.q - 1)

        # Essa parte serve apenas para escolher o expoente da criptografia (e)
        self.e = self._choose_e()

        # Cálculo do expoente da descriptografia (d)
        self.d = self._calculate_d()

    # Essa é a função que utilizamos na classe das chaves, serve apenas para verificar
    def _is_prime(self, num):
        if num < 2:                 # se é um número primo
            return False
        for i in range(2, int(math.sqrt(num)) + 1):
            if num % i == 0:
                return False
        return True

    # Essa é a função que escolhe o expoente da criptografia, ele gera
    def _choose_e(self):
        # um número aleatório entre 2 e n até que o MDC entre eles seja 1
        e = random.randrange(2, self.phi)
        while gcd(e, self.phi) != 1:
            e = random.randrange(2, self.phi)
        return e

    # Nessa função, além de calcular o gcd, ela também fornece o inverso
    def _extended_gcd(self, a, b):
        if a == 0:                          # multiplicativo que usamos para calcular o expoente da descriptografia
            return b, 0, 1
        d, x1, y1 = self._extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return d, x, y

    # calcula o expoente da descriptografia onde d * e = 1 e o valor de n é positivo
    def _calculate_d(self):
        d, x, y = self._extended_gcd(self.e, self.phi)
        d = x % self.phi
        if d < 0:
            d += self.phi
        return d

    # Aqui nós só retornamos as chaves
    def get_public_key(self):
        return (self.e, self.n)

    def get_private_key(self):
        return (self.d, self.n)


class RSA:                                          # Aqui só vamos validar as informações e verificar se os expoentes
    def __init__(self, public_key, private_key):    # 'd' e 'e' tem o mesmo módulo 'n'
        self.e, self.n_pub = public_key
        self.d, self.n_priv = private_key

        if self.n_pub != self.n_priv:
            raise ValueError(
                "As chaves pública e privada não pertencem ao mesmo par (módulos n diferentes).")
        self.n = self.n_pub

    # Função que criptografa a mensagem usando a chave pública (e, n), pode ser
    def encrypt(self, message):
        if message >= self.n:           # usada para texto também, mas nesse caso fizemos com número para simplificar
            raise ValueError(
                "A mensagem numérica deve ser menor que n (módulo).")

        ciphertext = pow(message, self.e, self.n)
        return ciphertext

    def decrypt(self, ciphertext):      # Função que descriptografa usando a chave privada (d, n)
        plaintext = pow(ciphertext, self.d, self.n)
        return plaintext


# Aqui nós só estamos exemplificando como ficaria
print("Demonstração do Algoritmo RSA (Primos Pequenos)")
print("-------------------------------------------------------")

# 1. Escolha de Primos Pequenos
P = 17
Q = 11

print(f"1. Primos escolhidos (p, q): ({P}, {Q})")

# 2. Geração das Chaves
key_gen = RSAKeyGenerator(P, Q)

public_key = key_gen.get_public_key()
private_key = key_gen.get_private_key()

n = key_gen.n
phi = key_gen.phi
e = key_gen.e
d = key_gen.d

print(f"2. Módulo (n = p * q): {n} ({P} * {Q})")
print(f"   Totiente de Euler (phi): {phi} ({(P-1)} * {(Q-1)})")
print(f"   Expoente Público/Criptografia (e): {e}")
print(f"   Expoente Privado/Descriptografia (d): {d}")
print(f"\n   CHAVE PÚBLICA (e, n): {public_key}")
print(f"   CHAVE PRIVADA (d, n): {private_key}")
print("-------------------------------------------------------")

# 3. Preparação para Criptografia
# Só lembrando que a mensagem deve ser menor do que o módulo, aqui nesse caso vamos fazer com o número 88
M = 88
if M >= n:
    print(
        f"Erro: A mensagem numérica {M} é muito grande para este n={n}. Usando um número menor...")
    M = 42  # só para caso um número maior que o módulo seja escolhido

print(f"3. Mensagem Numérica (M) a ser criptografada: {M}")

# 4. Criptografia da mensagem
rsa_processor = RSA(public_key, private_key)

ciphertext = rsa_processor.encrypt(M)
print(f"4. Criptografia (C = M^e mod n): {ciphertext}")

# 5. Descriptografia da mensagem
plaintext_decrypted = rsa_processor.decrypt(ciphertext)
print(f"5. Descriptografia (M = C^d mod n): {plaintext_decrypted}")
print("-------------------------------------------------------")

# 6. Verificamos para ver se deu certo
if M == plaintext_decrypted:
    print("✅ Sucesso! A mensagem descriptografada corresponde à mensagem original.")
else:
    print("❌ Falha na descriptografia.")
