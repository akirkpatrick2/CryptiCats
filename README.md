# CryptiCats
# 🐾 CryptiCats

**CSC 412 Final Project – Ashleigh Kirkpatrick**

🌐 **Live website:** https://akirkpatrick2.github.io/CryptiCats/

CryptiCats is my cryptology portfolio. It has:

- **`functions.py`**: all of my cryptology code
- **`test.py`**: examples for every function
- **a cat-themed website** that explains every topic and lets you run my code right in the browser

---

## Quick start

### 1. Look at the website

Open the live link above, nothing has to be installed. Every topic page has a **Try It Yourself!** box where you can type in your own inputs and run my code. The first click on a page can take a few seconds while Python loads.

### 2. Run the examples on your computer

You need Python 3 ([python.org](https://www.python.org/downloads/)). My code only uses things that come with Python, so nothing else has to be installed.

I recommend using PyCharm (:

1. Open this folder in PyCharm.
2. Open `test.py`.
3. Right-click inside it and pick **Run 'test'**.
4. The results show up in the Run window at the bottom.

Or in a terminal, inside this folder:

```
python test.py
```

(On some computers it is `python3 test.py`.)

### 3. Use one function yourself

Start Python in this folder and type:

```python
from functions import *

print(affine_encode("HELLO", 5, 8))     # prints RCLLA
```

### 4. Run the website on your computer

1. Install Flask once. In the PyCharm terminal type: `pip install flask`
2. Right-click inside `website.py` and pick **Run 'website'**.
3. Open http://127.0.0.1:5000 in your browser.
4. Press the red Stop button in PyCharm when you are done.

Double-clicking `index.html` does not fully work, because browsers do not let a page read `functions.py` from a file.

---

## What is in this folder

| File | What it is |
| --- | --- |
| `functions.py` | All of my cryptology functions |
| `test.py` | Examples for every function |
| `website.py` | Shows the website on your own computer |
| `index.html` | Home page of the website |
| `classical.html`, `number-theory.html`, `des.html`, `rsa.html`, `discrete-log.html` | One page for every part of the course |
| `affine.html`, `vigenere.html`, ... `elgamal.html` | One page for every topic |
| `static/` | The style sheet, the pictures, and `runner.js` (runs my Python in the browser) |

In `functions.py`, every section starts with a list of its **main functions** (the ones you call) and its **helper functions** (smaller pieces that the main functions use). Every helper is also marked with `HELPER FUNCTION` in the comment above it. The website shows the same labels in its **My Python Code** boxes.

---

## What I completed

**Classical Cryptosystems**
- Affine cipher, encode and decode
- Vigenère cipher, encode and decode
- Frequency calculation
- Attack on the affine cipher
- Attack on the Vigenère cipher (finds the key length and the key)
- My two electives: ADFGX cipher, and a one-time pad with an LFSR

**Basic Number Theory** (my cryptomath library)
- `gcd`, `extendedgcd`, `findModInverse`
- My optional module: checking if a is a primitive root (mod n)
- Also: fast modular powers, Euler's phi function and the Chinese remainder theorem

**Data Encryption Standard**
- Simplified DES with four rounds and two S-boxes
- Differential cryptanalysis for three rounds
- My elective: AES-128 (with the finite field GF(2⁸))

**RSA**
- `is_prime` with three tests: trial division, Fermat and Miller–Rabin
- `random_prime(b)`
- `factor(n, m)` with Fermat's method, Pollard rho and Pollard p − 1, plus Lenstra's elliptic curve method
- RSA with numbers of any size
- An attack on RSA by factoring

**My two topics**
- Diffie–Hellman key exchange (plus the baby-step giant-step attack)
- ElGamal encryption

---

## How to use the functions

These are the main functions with their inputs and limits. `test.py` has examples for all of them.

### Classical ciphers

All text functions remove everything that is not a letter and give back capital letters.

| Function | Inputs | Notes |
| --- | --- | --- |
| `affine_encode(text, a, b)`<br>`affine_decode(text, a, b)` | text, two numbers | `a` has to be 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23 or 25, otherwise you get `None` |
| `vigenere_encode(text, key)`<br>`vigenere_decode(text, key)` | text, key word | `None` if the key has no letters |
| `frequency(text)` | text | gives a dictionary like `{"H": 2, "E": 2, "L": 4}` |
| `affine_attack(ciphertext)` | ciphertext | gives `(a, b, plaintext)` |
| `vigenere_attack(ciphertext, max_length)` | ciphertext, longest key length to try | gives `(key length, key, plaintext)`. Needs a few hundred letters of normal English |
| `adfgx_encode(text, square_key, transposition_key)`<br>`adfgx_decode(ciphertext, square_key, transposition_key)` | text, two key words | J is used as I, so do not put a J in the square key |
| `otp_encode(text, seed)`<br>`otp_decode(bits, seed)` | text, seed = list of 8 bits like `[1, 0, 1, 1, 0, 0, 1, 0]` | the seed can not be all zeros, and characters need a code below 256 |

### Number theory

| Function | Inputs | Notes |
| --- | --- | --- |
| `gcd(a, b)` | two whole numbers | |
| `extendedgcd(a, b)` | two whole numbers | gives `(gcd, x, y)` with a·x + b·y = gcd |
| `findModInverse(a, n)` | two whole numbers | `None` if gcd(a, n) is not 1 |
| `is_primitive_root(a, n)` | two whole numbers | `True` or `False`, fast for n up to about 10⁶ |
| `fast_power(base, exponent, n)` | three whole numbers | exponent has to be 0 or more |
| `euler_phi(n)` | whole number | n up to about 10¹² |
| `chinese_remainder(remainders, moduli)` | two lists | `None` if two moduli share a factor |

### Primes, factoring and RSA

| Function | Inputs | Notes |
| --- | --- | --- |
| `is_prime(n, method)` | number, `"trial"`, `"fermat"` or `"miller"` | `"miller"` is the default. Fermat and Miller–Rabin are random tests, so `True` means "probably prime". Trial division is always right but only fast up to about 10¹² |
| `random_prime(b)` | b of 1 or more | a prime between 2ᵇ − 1 and 2ᵇ⁺¹ − 1 |
| `factor(n, m)` | composite n, `"fermat"`, `"rho"`, `"p-1"` or `"lenstra"` | gives `(d, n // d)`, or `None` if the method gave up. Works best below about 10¹⁸ |
| `factor_completely(n, m)` | same as `factor` | gives the list of all prime factors |
| `rsa_generate_keys(bits)` | bits of 8 or more | gives `n, e, d, p, q`. p and q have bits + 1 bits |
| `rsa_encode(message, n, e)`<br>`rsa_decode(numbers, n, d)` | text and the key | encode gives a list of numbers. Characters need a code below 256 |
| `rsa_factor_attack(n, e)` | public key | gives `(p, q, d)`, or `None` |

Each factoring method has its own weak spot: Fermat needs two factors that are close together, rho finds prime factors up to about 10⁹, p − 1 needs a prime p where p − 1 only has small factors, and Lenstra finds prime factors up to about 10⁸.

### DES and AES

| Function | Inputs | Notes |
| --- | --- | --- |
| `sdes_encode(plaintext, key, rounds)`<br>`sdes_decode(ciphertext, key, rounds)` | 12 bit string like `"101101110101"`, 9 bit string, number of rounds | use 4 rounds for the real thing. `None` for wrong input |
| `sdes_differential_attack(pairs)` | list of `[plain1, cipher1, plain2, cipher2]` | both plaintexts in a pair need the same last 6 bits, and the ciphertexts come from 3 rounds. Gives a list of the keys that fit, two pairs are usually enough |
| `gf_multiply(a, b)`, `gf_inverse(a)` | bytes from 0 to 255 | math in GF(2⁸) |
| `aes_encode(plaintext_hex, key_hex)`<br>`aes_decode(ciphertext_hex, key_hex)` | hex strings like `"00112233..."` | the key has 32 hex characters, the text a multiple of 32. Every block is done on its own (ECB). `None` for wrong input |

### Diffie–Hellman and ElGamal

| Function | Inputs | Notes |
| --- | --- | --- |
| `find_primitive_root(p)` | prime p | p up to about 10¹² |
| `dh_public_key(g, secret, p)`<br>`dh_shared_secret(other_public, secret, p)` | numbers | the secret is between 2 and p − 2 |
| `discrete_log(g, h, p)` | numbers | solves g^x = h (mod p) with baby-step giant-step. p up to about 10¹². `None` if there is no answer |
| `elgamal_generate_keys(p, g)` | prime p, primitive root g | gives `(a, beta)`, a is the private key |
| `elgamal_encode(message, p, g, beta)`<br>`elgamal_decode(pairs, p, a)` | text and the key | p has to be bigger than 255. Encode gives a list of pairs `[c1, c2]` |

---

## Notes

- The **Try It Yourself!** boxes use [Pyodide](https://pyodide.org) to run Python in the browser, so they need an internet connection. Big inputs can make the page wait, which is why the boxes have limits on the input sizes.
- `test.py` uses `random.seed(412)`, so the random parts give the same output every time.
- Course book: Wade Trappe and Lawrence C. Washington, *Introduction to Cryptography with Coding Theory*, 3rd edition.
