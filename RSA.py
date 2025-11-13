from math import gcd
from secrets import randbits, SystemRandom

_sysrand = SystemRandom()


def _miller_rabin(n: int, rounds: int = 64) -> bool:
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29,31,37]
    if n in small_primes:
        return True
    if any(n % p == 0 for p in small_primes):
        return False


    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = _sysrand.randrange(2, n - 2)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for __ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def _random_odd(bits: int) -> int:

    r = randbits(bits)
    r |= (1 << (bits - 1))
    r |= 1
    return r

def generate_prime(bits: int, e: int = 65537) -> int:

    while True:
        candidate = _random_odd(bits)
        if not _miller_rabin(candidate):
            continue

        if gcd(candidate - 1, e) != 1:
            continue
        return candidate


def _egcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = _egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1

def modinv(a: int, m: int) -> int:
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError("Nu există invers modular")
    return x % m


def generate_keys(bitlen: int = 2048, e: int = 65537):

    half = bitlen // 2

    p = generate_prime(half, e)
    q = generate_prime(half, e)

    while q == p:
        q = generate_prime(half, e)

    n = p * q
    phi = (p - 1) * (q - 1)

    if gcd(e, phi) != 1:

        for cand in (3, 5, 17, 257, 65537):
            if gcd(cand, phi) == 1:
                e = cand
                break
        else:
            raise RuntimeError("Nu am găsit exponent public potrivit.")

    d = modinv(e, phi)


    dp = d % (p - 1)
    dq = d % (q - 1)
    qinv = modinv(q, p)

    public_key = (e, n)
    private_key = (d, n)
    crt_params = (p, q, dp, dq, qinv)
    return public_key, private_key, crt_params


def encrypt(m: int, e: int, n: int) -> int:
    return pow(m, e, n)

def decrypt(c: int, d: int, n: int) -> int:
    return pow(c, d, n)

def decrypt_crt(c: int, p: int, q: int, dp: int, dq: int, qinv: int) -> int:
    m1 = pow(c, dp, p)
    m2 = pow(c, dq, q)
    h = (qinv * (m1 - m2)) % p
    return (m2 + h * q)


if __name__ == "__main__":
    (e, n), (d, _), (p, q, dp, dq, qinv) = generate_keys(bitlen=1024, e=65537)
    # M = [1681532,268118634,1681628469418,26846]
    # for m in M:
    #     C = encrypt(m, e, n)
    #     M1 = decrypt(C, d, n)
    #     M2 = decrypt_crt(C, p, q, dp, dq, qinv)
    #
    #     print("Public:", (e, n))
    #     print("Private:", (d,n))
    #     print("M:", m, "C:", C, "Dec:", M1, "DecCRT:", M2)
    #     print(10*'\n')
    mesaj_dec=""
    with open("text.txt","r") as f:
        mesj = f.read()

        for m in mesj:
            int_m=ord(m)
            C = encrypt(int_m, e, n)
            M1 = decrypt(C, d, n)
            M2 = decrypt_crt(C, p, q, dp, dq, qinv)
            print("Public:", (e, n))
            print("Private:", (d,n))
            print("M:", m, "C:", C, "Dec:", chr(M1), "DecCRT:", chr(M2))

            mesaj_dec+=chr(M1)
            print(10*'\n')

    with open("decriptat.txt","w") as f:
        f.write(mesaj_dec)






