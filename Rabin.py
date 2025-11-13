import random
import sys
from Crypto.Util.number import *
import Crypto


class Rabin:
    def __init__(self, bits=512):
        self.bits = bits
        self.p = self._generate_prime()
        self.q = self._generate_prime()
        self.n = self.p * self.q

    def _generate_prime(self):
        while True:
            p = Crypto.Util.number.getPrime(self.bits, randfunc=Crypto.Random.get_random_bytes)
            if p % 4 == 3:
                return p

    def padding(self, plaintext: int) -> int:
        binary_str = bin(plaintext)
        output = binary_str + binary_str[-16:]
        return int(output, base=2)

    def encryption_int(self, plaintext: int) -> int:
        m_padded = self.padding(plaintext)
        return m_padded * m_padded % self.n

    def sqrt_p_3_mod_4(self, a: int, p: int) -> int:
        return pow(a, (p + 1) // 4, p)

    def sqrt_p_5_mod_8(self, a: int, p: int) -> int:
        d = pow(a, (p - 1) // 4, p)
        if d == 1:
            r = pow(a, (p + 3) // 8, p)
        elif d == p - 1:
            r = 2 * a * pow(4 * a, (p - 5) // 8, p) % p
        else:
            r = 0
        return r

    def egcd(self, a: int, b: int):
        if a == 0:
            return b, 0, 1
        else:
            gcd, y, x = self.egcd(b % a, a)
            return gcd, x - (b // a) * y, y

    def choose(self, lst):
        for i in lst:
            binary = bin(i)
            append = binary[-16:]
            binary = binary[:-16]
            if append == binary[-16:]:
                return i
        return None

    def decryption_int(self, a: int) -> int:
        p, q, n = self.p, self.q, self.n


        if p % 4 == 3:
            r = self.sqrt_p_3_mod_4(a, p)
        elif p % 8 == 5:
            r = self.sqrt_p_5_mod_8(a, p)
        else:
            raise ValueError("p nu este 3 sau 5 mod 8 (cazul ăsta nu e tratat aici)")


        if q % 4 == 3:
            s = self.sqrt_p_3_mod_4(a, q)
        elif q % 8 == 5:
            s = self.sqrt_p_5_mod_8(a, q)
        else:
            raise ValueError("q nu este 3 sau 5 mod 8 (cazul ăsta nu e tratat aici)")

        gcd, c, d = self.egcd(p, q)
        x = (r * d * q + s * c * p) % n
        y = (r * d * q - s * c * p) % n
        cand = [x, n - x, y, n - y]
        print("Rădăcini posibile:", cand)

        plaintext_padded = self.choose(cand)
        if plaintext_padded is None:
            raise ValueError("Nu s-a găsit o rădăcină cu padding valid")


        string = bin(plaintext_padded)
        string = string[:-16]
        plaintext = int(string, 2)
        return plaintext



    def encrypt_message(self, msg: str) -> int:
        pt_int = bytes_to_long(msg.encode('utf-8'))
        ct_int = self.encryption_int(pt_int)
        return ct_int

    def decrypt_to_string(self, ct_int: int) -> str:
        pt_int = self.decryption_int(ct_int)
        st = format(pt_int, 'x')
        return bytes.fromhex(st).decode('utf-8')


def main():
    bits = 512
    with open("text.txt",'r')as f:
        msg=f.read()

    if len(sys.argv) > 1:
        msg = str(sys.argv[1])
    if len(sys.argv) > 2:
        bits = int(sys.argv[2])

    rabin = Rabin(bits)

    print("=== Message ===")
    print(f"Message={msg}")

    print(f"\n=== Private key ({bits} bit prime numbers) ===")
    print(f"p={rabin.p}, q={rabin.q}")

    print("\n=== Public key ===")
    print(f"n={rabin.n}")

    ciphertext = rabin.encrypt_message(msg)
    print("\nCipher:", ciphertext)

    decrypted = rabin.decrypt_to_string(ciphertext)
    print("Decrypted:", decrypted)


if __name__ == "__main__":
    main()
