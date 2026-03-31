# The hex string we extracted from Ghidra
encoded = bytes.fromhex("1d0811130f1749150d0003195a1d1315080e5a0017081314")
# The XOR key mentioned in the guide
xor_key = b"pizzapizzapizzapizzapizza"

# Decode by XORing each byte
secret = bytes(a ^ b for a, b in zip(encoded, xor_key))
print("🔑 Clé secrète trouvée :", secret.decode())