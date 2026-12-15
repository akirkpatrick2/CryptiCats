# ============================================================
# test.py
# CryptiCats - CSC 412 Final Project - Ashleigh Kirkpatrick
#
# Runs examples for every function in functions.py and prints
# the results. Most functions have two or three examples.
#
# How to run it:
#   PyCharm:  right-click inside this file and pick "Run 'test'"
#   Terminal: python test.py   (or python3 test.py)
# ============================================================

import random

from functions import *

# The seed makes the random parts (random primes, random keys,
# random bases in the primality tests) give the same output on
# every run. Change the number or delete the line to see other results.
random.seed(412)


# ============================================================
# CLASSICAL CRYPTOSYSTEMS
# ============================================================


print()
print("====================================")
print("CLASSICAL CRYPTOSYSTEMS")
print("====================================")


# ------------------------------------------------------------
# Affine Cipher
# ------------------------------------------------------------

print()
print("AFFINE CIPHER")
print("------------------------------------")

message = "HELLO"
a = 5
b = 8

encrypted = affine_encode(message, a, b)
decrypted = affine_decode(encrypted, a, b)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 2: spaces, punctuation and small letters are removed
print()

message = "Meet me at noon!"
a = 7
b = 3

encrypted = affine_encode(message, a, b)
decrypted = affine_decode(encrypted, a, b)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 3: a must be coprime to 26, so a = 13 does not work
print()

print("Key a = 13:", affine_encode("HELLO", 13, 4))


# ------------------------------------------------------------
# Vigenere Cipher
# ------------------------------------------------------------

print()
print("VIGENERE CIPHER")
print("------------------------------------")

message = "HELLOWORLD"
key = "KEY"

encrypted = vigenere_encode(message, key)
decrypted = vigenere_decode(encrypted, key)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 2: a longer key and a message with spaces
print()

message = "Cats sleep all day"
key = "Purr"

encrypted = vigenere_encode(message, key)
decrypted = vigenere_decode(encrypted, key)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)


# ------------------------------------------------------------
# Frequency Calculation
# ------------------------------------------------------------

print()
print("FREQUENCY CALCULATION")
print("------------------------------------")

message = "HELLOHELLO"

print("Text:", message)
print("Counts:", frequency(message))

# Example 2
print()

message = "The quick brown fox jumps over the lazy dog"

print("Text:", message)
print("Counts:", frequency(message))

# ------------------------------------------------------------
# Affine Cipher Attack
# ------------------------------------------------------------

print()
print("AFFINE CIPHER ATTACK")
print("------------------------------------")

message = "THISISALONGERTESTMESSAGEFORAFFINECIPHER"

ciphertext = affine_encode(
    message,
    5,
    8
)

print("Ciphertext:", ciphertext)

print(
    "Attack:",
    affine_attack(ciphertext)
)

# Example 2: other key, normal English text
print()

message = (
    "Frequency analysis works because the letters of English "
    "are not used equally often, so a simple substitution "
    "leaves a fingerprint in the ciphertext"
)

ciphertext = affine_encode(
    message,
    11,
    19
)

print("Ciphertext:", ciphertext)

print(
    "Attack:",
    affine_attack(ciphertext)
)


# ------------------------------------------------------------
# Vigenere Cipher Attack
# ------------------------------------------------------------

print()
print("VIGENERE CIPHER ATTACK")
print("------------------------------------")

# The attack compares the letter frequencies with English, so it
# needs a text with a few hundred letters of normal English. With
# only 80 or so letters there are too few letters per key position.
message = (
    "Cryptography is the practice of secure communication in the "
    "presence of third parties. It was used long before computers "
    "existed, and the old ciphers are still a nice way to learn "
    "the ideas. A good attack always starts by looking for patterns "
    "that the cipher failed to hide, such as the way some letters "
    "are used much more often than others in ordinary English."
)

key = "KEY"

ciphertext = vigenere_encode(
    message,
    key
)

print("Ciphertext:", ciphertext)

key_length = find_vigenere_key_length(
    ciphertext,
    10
)

print("Key Length:", key_length)

possible_key = find_vigenere_key(
    ciphertext,
    key_length
)

print("Key Guess:", possible_key)

print(
    "Attack:",
    vigenere_attack(
        ciphertext,
        10
    )
)

# Example 2: a longer key
print()

message = (
    "Cats sleep for most of the day, and when they are awake they "
    "like to climb on shelves, chase small things that move and "
    "knock cups off the table just to see what happens. A cat "
    "will also sit in any box that is too small for it, and no "
    "one knows exactly why this is such a good idea."
)

key = "KITTEN"

ciphertext = vigenere_encode(
    message,
    key
)

print("Ciphertext:", ciphertext)

print(
    "Attack:",
    vigenere_attack(
        ciphertext,
        10
    )
)


# ------------------------------------------------------------
# ADFGX Cipher
# ------------------------------------------------------------

print()
print("ADFGX CIPHER")
print("------------------------------------")

message = "HELLO"

square_key = "CIPHER"
transposition_key = "KEY"

encrypted = adfgx_encode(
    message,
    square_key,
    transposition_key
)

decrypted = adfgx_decode(
    encrypted,
    square_key,
    transposition_key
)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 2: longer message and longer keys (J is replaced by I)
print()

message = "ATTACK AT DAWN"

square_key = "KITTEN"
transposition_key = "CATS"

encrypted = adfgx_encode(
    message,
    square_key,
    transposition_key
)

decrypted = adfgx_decode(
    encrypted,
    square_key,
    transposition_key
)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)


# ------------------------------------------------------------
# One-Time Pad / LFSR
# ------------------------------------------------------------

print()
print("ONE-TIME PAD / LFSR")
print("------------------------------------")

message = "HELLO"

seed = [
    1, 0, 1, 1,
    0, 0, 1, 0
]

encrypted = otp_encode(
    message,
    seed
)

decrypted = otp_decode(
    encrypted,
    seed
)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 2: other seed, small letters and a space work too
print()

message = "meow meow"

seed = [
    0, 1, 1, 0,
    1, 0, 0, 1
]

encrypted = otp_encode(
    message,
    seed
)

decrypted = otp_decode(
    encrypted,
    seed
)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)


# ============================================================
# BASIC NUMBER THEORY
# ============================================================


print()
print("====================================")
print("BASIC NUMBER THEORY")
print("====================================")


# ------------------------------------------------------------
# Greatest Common Divisor
# ------------------------------------------------------------

print()
print("GREATEST COMMON DIVISOR")
print("------------------------------------")

print("gcd(48, 18):")
print(gcd(48, 18))

print("gcd(1071, 462):")
print(gcd(1071, 462))

print("gcd(17, 5):")
print(gcd(17, 5))


# ------------------------------------------------------------
# Extended Euclidean Algorithm
# ------------------------------------------------------------

print()
print("EXTENDED GCD")
print("------------------------------------")

print("extendedgcd(48, 18):")
print(extendedgcd(48, 18))

# the answer is (gcd, x, y) with a * x + b * y = gcd
print("extendedgcd(240, 46):")
g, x, y = extendedgcd(240, 46)
print((g, x, y))
print("Check: 240 *", x, "+ 46 *", y, "=", 240 * x + 46 * y)


# ------------------------------------------------------------
# Modular Inverse
# ------------------------------------------------------------

print()
print("MODULAR INVERSE")
print("------------------------------------")

print("findModInverse(3, 26):")
print(findModInverse(3, 26))

print("findModInverse(7, 40):")
print(findModInverse(7, 40))

# no inverse when gcd(a, n) is not 1
print("findModInverse(4, 26):")
print(findModInverse(4, 26))


# ------------------------------------------------------------
# Primitive Root
# ------------------------------------------------------------

print()
print("PRIMITIVE ROOT")
print("------------------------------------")

print("is_primitive_root(3, 7):")
print(is_primitive_root(3, 7))

print("is_primitive_root(2, 7):")
print(is_primitive_root(2, 7))

# n does not have to be a prime: 2 has order phi(9) = 6 mod 9
print("is_primitive_root(2, 9):")
print(is_primitive_root(2, 9))

# mod 8 there are no primitive roots at all
print("is_primitive_root(3, 8):")
print(is_primitive_root(3, 8))


# ------------------------------------------------------------
# Fast Modular Exponentiation
# ------------------------------------------------------------

print()
print("FAST POWER")
print("------------------------------------")

print("fast_power(3, 200, 13):")
print(fast_power(3, 200, 13))

# a number with 200 digits would be way too big to calculate
# without reducing mod n all the time
print("fast_power(7, 10 ** 30, 10 ** 9 + 7):")
print(fast_power(7, 10 ** 30, 10 ** 9 + 7))

print("Same as Python's pow:")
print(pow(7, 10 ** 30, 10 ** 9 + 7))


# ------------------------------------------------------------
# Euler's Phi Function, Euler's and Fermat's Theorem
# ------------------------------------------------------------

print()
print("EULER PHI")
print("------------------------------------")

print("euler_phi(36):")
print(euler_phi(36))

print("euler_phi(97):")
print(euler_phi(97))

# Euler's theorem: a^phi(n) = 1 (mod n) when gcd(a, n) = 1
print("Euler: fast_power(5, euler_phi(36), 36):")
print(fast_power(5, euler_phi(36), 36))

# Fermat's theorem: a^(p - 1) = 1 (mod p) for a prime p
print("Fermat: fast_power(2, 96, 97):")
print(fast_power(2, 96, 97))


# ------------------------------------------------------------
# Chinese Remainder Theorem
# ------------------------------------------------------------

print()
print("CHINESE REMAINDER THEOREM")
print("------------------------------------")

# x = 2 (mod 3), x = 3 (mod 5), x = 2 (mod 7)
print("chinese_remainder([2, 3, 2], [3, 5, 7]):")
print(chinese_remainder([2, 3, 2], [3, 5, 7]))

# x = 1 (mod 11), x = 4 (mod 13), x = 6 (mod 17)
x = chinese_remainder([1, 4, 6], [11, 13, 17])
print("chinese_remainder([1, 4, 6], [11, 13, 17]):")
print(x, "  Check:", x % 11, x % 13, x % 17)

# 4 and 6 are not coprime, so there is no unique answer
print("chinese_remainder([1, 2], [4, 6]):")
print(chinese_remainder([1, 2], [4, 6]))


# ------------------------------------------------------------
# Integer Square Root
# ------------------------------------------------------------

print()
print("INTEGER SQUARE ROOT")
print("------------------------------------")

print("integer_sqrt(99):")
print(integer_sqrt(99))

print("integer_sqrt(10 ** 40 + 12345):")
print(integer_sqrt(10 ** 40 + 12345))


# ============================================================
# RSA: PRIMES, FACTORING AND RSA
# ============================================================


print()
print("====================================")
print("PRIMALITY TESTS")
print("====================================")


# ------------------------------------------------------------
# is_prime
# ------------------------------------------------------------

print()
print("IS_PRIME (three tests)")
print("------------------------------------")

# 100264053529 = 2557 * 5113 * 7669 is a Carmichael number. It is
# composite, but it passes the Fermat test for every base a that has
# gcd(a, n) = 1, so Fermat is fooled (it says True) almost every time.
# Trial division and Miller-Rabin are not fooled.

numbers = [97, 1000003, 100264053529]

for n in numbers:
    print(
        n,
        "  Trial division:", is_prime(n, "trial"),
        "  Fermat:", is_prime(n, "fermat"),
        "  Miller-Rabin:", is_prime(n, "miller")
    )

# 2^61 - 1 is a big prime. Trial division would need about a billion
# divisions here, so only the two fast tests are used.
n = 2 ** 61 - 1

print(
    n,
    "  Fermat:", is_prime(n, "fermat"),
    "  Miller-Rabin:", is_prime(n, "miller")
)

# Example 2: 561 = 3 * 11 * 17 is also a Carmichael number, but its
# factors are small. A random base often shares a factor with 561,
# and then the Fermat test sees that 561 is composite.
print("fermat_test(561, 20):", fermat_test(561, 20))
print("miller_rabin_test(561, 20):", miller_rabin_test(561, 20))
print("trial_division_test(561):", trial_division_test(561))


# ------------------------------------------------------------
# random_prime
# ------------------------------------------------------------

print()
print("RANDOM_PRIME")
print("------------------------------------")

# the prime has to be between 2^b - 1 and 2^(b+1) - 1
for b in [8, 16, 32, 64]:
    p = random_prime(b)

    in_range = 2 ** b - 1 <= p and p <= 2 ** (b + 1) - 1

    print(
        "random_prime(" + str(b) + "):", p,
        "  in the range:", in_range,
        "  is_prime:", is_prime(p)
    )


print()
print("====================================")
print("FACTORING")
print("====================================")


# ------------------------------------------------------------
# factor(n, m)
# ------------------------------------------------------------

print()
print("FERMAT'S METHOD")
print("------------------------------------")

# works well when p and q are close to each other
print("factor(8051, 'fermat'):")
print(factor(8051, "fermat"))

print("factor(1000036000099, 'fermat'):")
print(factor(1000036000099, "fermat"))

# p and q far apart: needs too many steps, so it gives up
print("factor(3000000021, 'fermat'):   (3 * 1000000007)")
print(factor(3000000021, "fermat"))


print()
print("POLLARD RHO")
print("------------------------------------")

print("factor(8051, 'rho'):")
print(factor(8051, "rho"))

print("factor(999985999949, 'rho'):")
print(factor(999985999949, "rho"))

# this is where Fermat gave up
print("factor(3000000021, 'rho'):")
print(factor(3000000021, "rho"))


print()
print("POLLARD P - 1")
print("------------------------------------")

# 1002241 - 1 = 2^8 * 3^3 * 5 * 29 only has small prime factors, so
# p - 1 finds it. The other factor is 1000003, and 1000003 - 1 =
# 2 * 3 * 166667 has a big prime factor, so it does not get found.
print("factor(1002244006723, 'p-1'):   (1002241 * 1000003)")
print(factor(1002244006723, "p-1"))

print("factor(1002460007371, 'p-1'):   (1002457 * 1000003)")
print(factor(1002460007371, "p-1"))


print()
print("LENSTRA ELLIPTIC CURVE METHOD")
print("------------------------------------")

print("factor(8051, 'lenstra'):")
print(factor(8051, "lenstra"))

print("factor(999985999949, 'lenstra'):")
print(factor(999985999949, "lenstra"))

print("factor(1000036000099, 'lenstra'):")
print(factor(1000036000099, "lenstra"))


print()
print("FACTOR COMPLETELY")
print("------------------------------------")

# splits into primes, using one of the methods over and over
print("factor_completely(360, 'rho'):")
print(factor_completely(360, "rho"))

print("factor_completely(100998585994849, 'lenstra'):")
print(factor_completely(100998585994849, "lenstra"))


print()
print("====================================")
print("RSA")
print("====================================")


# ------------------------------------------------------------
# RSA
# ------------------------------------------------------------

print()
print("RSA")
print("------------------------------------")

# random_prime(32) gives primes with 33 bits, so n has about 66 bits
n, e, d, p, q = rsa_generate_keys(32)

print("p:", p)
print("q:", q)
print("n:", n)
print("e:", e)
print("d:", d)

message = "CryptiCats rule!"

encrypted = rsa_encode(message, n, e)
decrypted = rsa_decode(encrypted, n, d)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 2: bigger primes, so n has about 258 bits (78 digits)
print()

n, e, d, p, q = rsa_generate_keys(128)

print("n:", n)
print("e:", e)

message = "Cats have nine lives, but a bad key only has one."

encrypted = rsa_encode(message, n, e)
decrypted = rsa_decode(encrypted, n, d)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)


# ------------------------------------------------------------
# RSA Attack by Factoring
# ------------------------------------------------------------

print()
print("RSA ATTACK BY FACTORING")
print("------------------------------------")

# the attacker only knows n, e and the encrypted message
n, e, d, p, q = rsa_generate_keys(20)

message = "meow"

encrypted = rsa_encode(message, n, e)

print("Public key n:", n)
print("Public key e:", e)
print("Encrypted:", encrypted)

result = rsa_factor_attack(n, e)

print("Attack found p, q, d:", result)

print("Real p, q, d:         ", (p, q, d))

print("Decrypted by attacker:", rsa_decode(encrypted, n, result[2]))


# ============================================================
# DATA ENCRYPTION STANDARD / BLOCK CIPHERS
# ============================================================


print()
print("====================================")
print("DATA ENCRYPTION STANDARD")
print("====================================")


# ------------------------------------------------------------
# Simplified DES
# ------------------------------------------------------------

print()
print("SIMPLIFIED DES (four rounds)")
print("------------------------------------")

message = "101101110101"
key = "111010110"

print("Round keys:", sdes_round_keys(key, 4))

encrypted = sdes_encode(message, key, 4)
decrypted = sdes_decode(encrypted, key, 4)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 2
print()

message = "000111000111"
key = "010011001"

print("Round keys:", sdes_round_keys(key, 4))

encrypted = sdes_encode(message, key, 4)
decrypted = sdes_decode(encrypted, key, 4)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 3: wrong input (the plaintext has 11 bits, not 12)
print()

print("Bad input:", sdes_encode("10110111010", key, 4))


# ------------------------------------------------------------
# Differential Cryptanalysis of Simplified DES (three rounds)
# ------------------------------------------------------------

print()
print("DIFFERENTIAL CRYPTANALYSIS (three rounds)")
print("------------------------------------")

# The secret key. The attacker does NOT use it in the attack,
# it is only used here to make the ciphertexts.
secret_key = "110010101"

# chosen plaintext pairs: in every pair both plaintexts have the
# same right half (the last 6 bits) but different left halves
plain_pairs = [
    ["101010110101", "010011110101"],
    ["000001001110", "111100001110"],
    ["110110010011", "100001010011"],
    ["011011111000", "001110111000"],
    ["100100000110", "101111000110"],
    ["111000101101", "000110101101"]
]

pairs = []

for plain_pair in plain_pairs:
    cipher1 = sdes_encode(plain_pair[0], secret_key, 3)
    cipher2 = sdes_encode(plain_pair[1], secret_key, 3)

    pairs.append([plain_pair[0], cipher1, plain_pair[1], cipher2])

print("Pairs (plain1, cipher1, plain2, cipher2):")

for pair in pairs:
    print(pair)

# every pair removes some of the possible values for the last
# round key K3 (it starts with 256 possibilities)
print()

for number_of_pairs in range(1, len(pairs) + 1):
    candidates = sdes_k3_candidates(pairs[:number_of_pairs])

    print("Pairs used:", number_of_pairs, "  Possible K3:", len(candidates))

print("Possible K3 values:", sdes_k3_candidates(pairs))
print("Real K3:", sdes_round_keys(secret_key, 3)[2])

# k2 is not in K3, so we try both values and check the whole key
print()
print("Keys that fit all pairs:", sdes_differential_attack(pairs))
print("Real key:", secret_key)

# Example 2: another key and other pairs
print()

secret_key = "001110100"

plain_pairs = [
    ["000000000000", "111111000000"],
    ["101010101010", "100000101010"],
    ["111000111000", "011001111000"],
    ["010101010101", "110011010101"]
]

pairs = []

for plain_pair in plain_pairs:
    cipher1 = sdes_encode(plain_pair[0], secret_key, 3)
    cipher2 = sdes_encode(plain_pair[1], secret_key, 3)

    pairs.append([plain_pair[0], cipher1, plain_pair[1], cipher2])

print("Keys that fit all pairs:", sdes_differential_attack(pairs))
print("Real key:", secret_key)


# ------------------------------------------------------------
# Finite Field GF(2^8)
# ------------------------------------------------------------

print()
print("GF(2^8)")
print("------------------------------------")

# {57} * {83} = {C1} is the example in the AES standard (FIPS 197)
print("gf_multiply(0x57, 0x83):", hex(gf_multiply(0x57, 0x83)), "  Expected: 0xc1")
print("gf_multiply(0x57, 0x13):", hex(gf_multiply(0x57, 0x13)), "  Expected: 0xfe")

print("gf_inverse(0x53):", hex(gf_inverse(0x53)), "  Expected: 0xca")
print("Check: 0x53 * 0xCA =", gf_multiply(0x53, 0xCA))

print("gf_inverse(0):", gf_inverse(0))


# ------------------------------------------------------------
# AES-128
# ------------------------------------------------------------

print()
print("AES-128")
print("------------------------------------")

print("S-box of 0x00:", hex(AES_SBOX[0x00]), "  Expected: 0x63")
print("S-box of 0x53:", hex(AES_SBOX[0x53]), "  Expected: 0xed")

# Example 1: the example from Appendix C of the AES standard
message = "00112233445566778899AABBCCDDEEFF"
key = "000102030405060708090A0B0C0D0E0F"

encrypted = aes_encode(message, key)
decrypted = aes_decode(encrypted, key)

print()
print("Original:", message)
print("Key:", key)
print("Encrypted:", encrypted)
print("Expected: ", "69C4E0D86A7B0430D8CDB78070B4C55A")
print("Decrypted:", decrypted)

# Example 2: the example from Appendix B of the AES standard
message = "3243F6A8885A308D313198A2E0370734"
key = "2B7E151628AED2A6ABF7158809CF4F3C"

encrypted = aes_encode(message, key)
decrypted = aes_decode(encrypted, key)

print()
print("Original:", message)
print("Key:", key)
print("Encrypted:", encrypted)
print("Expected: ", "3925841D02DC09FBDC118597196A0B32")
print("Decrypted:", decrypted)

# Example 3: two blocks at once (32 hex characters = one block)
message = "00000000000000000000000000000000" + "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
key = "00000000000000000000000000000000"

encrypted = aes_encode(message, key)
decrypted = aes_decode(encrypted, key)

print()
print("Original:", message)
print("Key:", key)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 4: wrong input (the key has only 30 hex characters)
print()
print("Bad key:", aes_encode(message, "0" * 30))


# ============================================================
# DISCRETE LOGARITHMS: DIFFIE-HELLMAN AND ELGAMAL
# ============================================================


print()
print("====================================")
print("DIFFIE-HELLMAN")
print("====================================")


# ------------------------------------------------------------
# Primitive Root of a Prime
# ------------------------------------------------------------

print()
print("FIND PRIMITIVE ROOT")
print("------------------------------------")

for prime in [7, 23, 101, 1000003]:
    print("find_primitive_root(" + str(prime) + "):", find_primitive_root(prime))


# ------------------------------------------------------------
# Diffie-Hellman Key Exchange
# ------------------------------------------------------------

print()
print("DIFFIE-HELLMAN KEY EXCHANGE")
print("------------------------------------")

# Example 1: small numbers that can be checked by hand
p = 23
g = 5

alice_secret = 6
bob_secret = 15

alice_public = dh_public_key(g, alice_secret, p)
bob_public = dh_public_key(g, bob_secret, p)

print("p:", p, "  g:", g)
print("Alice sends:", alice_public)
print("Bob sends:", bob_public)
print("Alice's shared secret:", dh_shared_secret(bob_public, alice_secret, p))
print("Bob's shared secret:  ", dh_shared_secret(alice_public, bob_secret, p))

# Example 2: a bigger prime with random secrets
print()

p = random_prime(30)
g = find_primitive_root(p)

alice_secret = random.randint(2, p - 2)
bob_secret = random.randint(2, p - 2)

alice_public = dh_public_key(g, alice_secret, p)
bob_public = dh_public_key(g, bob_secret, p)

print("p:", p, "  g:", g)
print("Alice's secret:", alice_secret, "  sends:", alice_public)
print("Bob's secret:  ", bob_secret, "  sends:", bob_public)
print("Alice's shared secret:", dh_shared_secret(bob_public, alice_secret, p))
print("Bob's shared secret:  ", dh_shared_secret(alice_public, bob_secret, p))


# ------------------------------------------------------------
# Baby-step Giant-step
# ------------------------------------------------------------

print()
print("BABY-STEP GIANT-STEP (attack)")
print("------------------------------------")

# Eve sees p, g, alice_public and bob_public from above. She finds
# Alice's secret number by solving g^x = alice_public (mod p), and
# then she can make the shared secret herself.
found_secret = discrete_log(g, alice_public, p)

print("Alice's real secret:", alice_secret)
print("Eve found:          ", found_secret)
print("Eve's shared secret:", dh_shared_secret(bob_public, found_secret, p))

# Example 2: a small one to check by hand: 5^x = 8 (mod 23)
print()
print("discrete_log(5, 8, 23):", discrete_log(5, 8, 23))

# Example 3: no solution, the powers of 2 mod 7 are only 1, 2 and 4
print("discrete_log(2, 3, 7):", discrete_log(2, 3, 7))


print()
print("====================================")
print("ELGAMAL")
print("====================================")


# ------------------------------------------------------------
# ElGamal
# ------------------------------------------------------------

print()
print("ELGAMAL")
print("------------------------------------")

p = random_prime(32)
g = find_primitive_root(p)

a, beta = elgamal_generate_keys(p, g)

print("Public key (p, g, beta):", p, g, beta)
print("Private key a:", a)

message = "Meow! This is ElGamal."

encrypted = elgamal_encode(message, p, g, beta)
decrypted = elgamal_decode(encrypted, p, a)

print("Original:", message)
print("Encrypted:", encrypted)
print("Decrypted:", decrypted)

# Example 2: the same message again gives other numbers, because
# a new random k is used for every block
print()

encrypted_again = elgamal_encode(message, p, g, beta)

print("Encrypted again:", encrypted_again)
print("Decrypted:", elgamal_decode(encrypted_again, p, a))

# Example 3: breaking ElGamal with a small prime. The attacker
# solves g^x = beta (mod p) to get the private key.
print()

p = random_prime(28)
g = find_primitive_root(p)

a, beta = elgamal_generate_keys(p, g)

encrypted = elgamal_encode("secret cats", p, g, beta)

stolen_key = discrete_log(g, beta, p)

print("Private key:", a)
print("Stolen key: ", stolen_key)
print("Decrypted by attacker:", elgamal_decode(encrypted, p, stolen_key))


#100% message
print()
print("====================================")
print("ALL CURRENT TESTS FINISHED")
print("====================================")
