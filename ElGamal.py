import random


class ElGamal:
    def __init__(self, q=None, g=None, key=None):
        if q is None:
            q = random.randint(int(pow(10, 20)), int(pow(10, 50)))
        if g is None:
            g = random.randint(2, q - 1)
        if key is None:
            key = self.gen_key(q)

        self.q = q
        self.g = g
        self.key = key
        self.h = self.power(g, key, q)

    @staticmethod
    def gcd(a, b):
        if a < b:
            return ElGamal.gcd(b, a)
        elif a % b == 0:
            return b
        else:
            return ElGamal.gcd(b, a % b)

    def gen_key(self, q):
        key = random.randint(pow(10, 20), q)
        while self.gcd(q, key) != 1:
            key = random.randint(pow(10, 20), q)
        return key

    @staticmethod
    def power(a, b, c):
        x = 1
        y = a % c
        while b > 0:
            if b % 2 != 0:
                x = (x * y) % c
            y = (y * y) % c
            b //= 2
        return x % c

    def encrypt(self, msg: str):
        en_msg = []

        k = self.gen_key(self.q)
        s = self.power(self.h, k, self.q)
        p = self.power(self.g, k, self.q)

        print("g^k used :", p)
        print("g^ak used :", s)

        for ch in msg:
            en_msg.append(s * ord(ch))

        return en_msg, p

    def decrypt(self, en_msg, p):
        dr_msg = []
        h = self.power(p, self.key, self.q)
        for c in en_msg:
            dr_msg.append(chr(int(c / h)))
        return ''.join(dr_msg)


def main():

    with open("text.txt",'r')as f:
        msg=f.read()
    print("Original Message :", msg)

    elg = ElGamal()

    print("g used :", elg.g)
    print("g^a used :", elg.h)

    en_msg, p = elg.encrypt(msg)
    dec_msg = elg.decrypt(en_msg, p)

    print("Encrypted message :", en_msg)
    print("Decrypted Message :", dec_msg)


if __name__ == "__main__":
    main()
