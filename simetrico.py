#!/usr/bin/env python3
"""
Programa para cifrar y descifrar mensajes usando DES, 3DES y AES-256 (modo CBC)
con entrada de key, IV y texto desde la terminal.

Requiere: pip install pycryptodome
"""

from Crypto.Cipher import AES, DES, DES3
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import base64

# --- Función para ajustar la clave según el algoritmo ---
def ajustar_clave(clave_usuario, longitud_requerida):
    """
    Ajusta la clave:
    - Si es más corta, se completa con bytes aleatorios.
    - Si es más larga, se trunca.
    """
    clave_bytes = clave_usuario.encode('utf-8')
    if len(clave_bytes) < longitud_requerida:
        faltan = longitud_requerida - len(clave_bytes)
        clave_bytes += get_random_bytes(faltan)
    elif len(clave_bytes) > longitud_requerida:
        clave_bytes = clave_bytes[:longitud_requerida]
    return clave_bytes

# --- Funciones para cada algoritmo ---
def cifrar_DES(texto, key, iv):
    cipher = DES.new(key, DES.MODE_CBC, iv)
    texto_cifrado = cipher.encrypt(pad(texto.encode(), DES.block_size))
    return texto_cifrado

def descifrar_DES(texto_cifrado, key, iv):
    cipher = DES.new(key, DES.MODE_CBC, iv)
    texto = unpad(cipher.decrypt(texto_cifrado), DES.block_size)
    return texto.decode()

def cifrar_3DES(texto, key, iv):
    # Ajuste de paridad de clave 3DES
    key = DES3.adjust_key_parity(key)
    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    texto_cifrado = cipher.encrypt(pad(texto.encode(), DES3.block_size))
    return texto_cifrado

def descifrar_3DES(texto_cifrado, key, iv):
    key = DES3.adjust_key_parity(key)
    cipher = DES3.new(key, DES3.MODE_CBC, iv)
    texto = unpad(cipher.decrypt(texto_cifrado), DES3.block_size)
    return texto.decode()

def cifrar_AES(texto, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    texto_cifrado = cipher.encrypt(pad(texto.encode(), AES.block_size))
    return texto_cifrado

def descifrar_AES(texto_cifrado, key, iv):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    texto = unpad(cipher.decrypt(texto_cifrado), AES.block_size)
    return texto.decode()

# --- Programa principal ---
def main():
    print("=== CIFRADO Y DESCIFRADO CON DES, 3DES Y AES-256 ===")

    texto = input("Ingrese el texto a cifrar: ")

    # === DES ===
    print("\n--- DES ---")
    key_des = input("Ingrese la clave para DES: ")
    iv_des = input("Ingrese el IV para DES (8 bytes de longitud): ").encode()
    key_des_ajustada = ajustar_clave(key_des, 8)
    print("Clave final utilizada (hex):", key_des_ajustada.hex())

    cifrado_des = cifrar_DES(texto, key_des_ajustada, iv_des)
    print("Texto cifrado (Base64):", base64.b64encode(cifrado_des).decode())
    print("Texto descifrado:", descifrar_DES(cifrado_des, key_des_ajustada, iv_des))

    # === 3DES ===
    print("\n--- 3DES ---")
    key_3des = input("Ingrese la clave para 3DES: ")
    iv_3des = input("Ingrese el IV para 3DES (8 bytes de longitud): ").encode()
    key_3des_ajustada = ajustar_clave(key_3des, 24)
    print("Clave final utilizada (hex):", key_3des_ajustada.hex())

    cifrado_3des = cifrar_3DES(texto, key_3des_ajustada, iv_3des)
    print("Texto cifrado (Base64):", base64.b64encode(cifrado_3des).decode())
    print("Texto descifrado:", descifrar_3DES(cifrado_3des, key_3des_ajustada, iv_3des))

    # === AES-256 ===
    print("\n--- AES-256 ---")
    key_aes = input("Ingrese la clave para AES-256: ")
    iv_aes = input("Ingrese el IV para AES-256 (16 bytes de longitud): ").encode()
    key_aes_ajustada = ajustar_clave(key_aes, 32)
    print("Clave final utilizada (hex):", key_aes_ajustada.hex())

    cifrado_aes = cifrar_AES(texto, key_aes_ajustada, iv_aes)
    print("Texto cifrado (Base64):", base64.b64encode(cifrado_aes).decode())
    print("Texto descifrado:", descifrar_AES(cifrado_aes, key_aes_ajustada, iv_aes))

if __name__ == "__main__":
    main()