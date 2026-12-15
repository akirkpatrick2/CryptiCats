# ============================================================
# functions.py
# CryptiCats - CSC 412 Final Project - Ashleigh Kirkpatrick
#
# All of my cryptology functions are in this one file.
# test.py runs examples for every function, and the website
# runs these same functions in the browser.
#
# To use a function yourself:
#     from functions import *
#     print(affine_encode("HELLO", 5, 8))
#
# Every section starts with a list of its MAIN functions (the
# ones you call) and its HELPER functions (smaller pieces that
# the main functions use). Every helper function is also marked
# with "HELPER FUNCTION" in the comment above it.
# ============================================================

import random


# ============================================================
# CLASSICAL CRYPTOSYSTEMS
# ============================================================

# ------------------------------------------------------------
# Affine Cipher
# ------------------------------------------------------------

# Main functions: affine_encode, affine_decode
# Helper:         clean_text

# HELPER FUNCTION (used by almost all the text ciphers)
# Makes the text capital letters only, so "Hi there!" becomes
# "HITHERE". Spaces, numbers and punctuation are thrown away.

def clean_text(text):
    result = ""

    for character in text.upper():
        # only keep letters
        if character.isalpha():
            result += character

    return result


# Encrypts with E(x) = (a * x + b) mod 26.
# Every letter is turned into a number first: A = 0, B = 1, ... Z = 25.
# a has to be coprime to 26, otherwise we can not decrypt, so then
# the function returns None.

def affine_encode(text, a, b):
    if gcd(a, 26) != 1:
        return None

    text = clean_text(text)
    result = ""

    for character in text:
        # letter -> number (A = 0, B = 1, ...)
        x = ord(character) - ord("A")

        # the affine formula
        y = (a * x + b) % 26

        # number -> letter
        result += chr(y + ord("A"))

    return result


# Decrypts with D(y) = a^-1 * (y - b) mod 26, where a^-1 is the
# inverse of a mod 26 (from findModInverse further down).

def affine_decode(text, a, b):
    inverse = findModInverse(a, 26)

    # no inverse means this key can not be used
    if inverse is None:
        return None

    text = clean_text(text)
    result = ""

    for character in text:
        y = ord(character) - ord("A")

        # undo the formula: subtract b, then multiply by the inverse
        x = (inverse * (y - b)) % 26

        result += chr(x + ord("A"))

    return result


# ------------------------------------------------------------
# Vigenere Cipher
# ------------------------------------------------------------

# Main functions: vigenere_encode, vigenere_decode

# Every letter is shifted by the key letter below it. The key is
# repeated over and over: with the key KEY, letter 1 uses K, letter
# 2 uses E, letter 3 uses Y, letter 4 uses K again, and so on.
# Returns None if the key has no letters.

def vigenere_encode(text, key):
    text = clean_text(text)
    key = clean_text(key)

    if key == "":
        return None

    result = ""

    for i in range(len(text)):
        text_number = ord(text[i]) - ord("A")

        # i % len(key) makes the key start over when it runs out
        key_number = ord(key[i % len(key)]) - ord("A")

        # shift forward by the key letter
        new_number = (text_number + key_number) % 26

        result += chr(new_number + ord("A"))

    return result


# Same as vigenere_encode, but it shifts backwards.

def vigenere_decode(text, key):
    text = clean_text(text)
    key = clean_text(key)

    if key == "":
        return None

    result = ""

    for i in range(len(text)):
        text_number = ord(text[i]) - ord("A")
        key_number = ord(key[i % len(key)]) - ord("A")

        # shift backward by the key letter
        new_number = (text_number - key_number) % 26

        result += chr(new_number + ord("A"))

    return result


# ------------------------------------------------------------
# Frequency Calculation
# ------------------------------------------------------------

# Main function: frequency

# Counts how often every letter shows up in the text.
# Returns a dictionary: frequency("HELLOHELLO") gives
# {"H": 2, "E": 2, "L": 4, "O": 2}.
# Small and capital letters count as the same letter, and anything
# that is not a letter is skipped.

def frequency(text):
    counts = {}

    for character in text.upper():
        if character.isalpha():
            # first time we see this letter: start its count at 0
            if character not in counts:
                counts[character] = 0

            counts[character] += 1

    return counts


# ------------------------------------------------------------
# Affine Cipher Attack
# ------------------------------------------------------------

# Main function: affine_attack
# Helper:        affine_score_text

# HELPER FUNCTION (used by affine_attack)
# Gives a text a score that says how much it looks like English.
# For the 11 most common English letters we compare how often they
# show up in the text (in percent) with how often they show up in
# normal English. The differences are squared and added up.
# A SMALL score means the text looks like English.

def affine_score_text(text):
    # percent of normal English text that is this letter
    english = {
        "E": 12.7,
        "T": 9.1,
        "A": 8.2,
        "O": 7.5,
        "I": 7.0,
        "N": 6.7,
        "S": 6.3,
        "H": 6.1,
        "R": 6.0,
        "D": 4.3,
        "L": 4.0
    }

    # count the letters of the text
    counts = {}

    for letter in text:
        if letter not in counts:
            counts[letter] = 0

        counts[letter] += 1

    score = 0

    for letter in english:
        actual = 0

        if letter in counts:
            actual = (counts[letter] / len(text)) * 100

        difference = actual - english[letter]

        # squaring makes every difference positive
        score += difference * difference

    return score


# There are only 12 good values for a and 26 values for b, so we just
# try all 312 keys and keep the one whose plaintext looks the most
# like English (the smallest score).
# Returns (a, b, plaintext).

def affine_attack(ciphertext):
    best_text = ""
    best_a = 0
    best_b = 0
    best_score = 999999

    for a in range(26):
        # skip the values of a that can not be a key
        if gcd(a, 26) != 1:
            continue

        for b in range(26):
            plaintext = affine_decode(ciphertext, a, b)

            score = affine_score_text(plaintext)

            # remember the best key so far
            if score < best_score:
                best_score = score
                best_text = plaintext
                best_a = a
                best_b = b

    return best_a, best_b, best_text


# ------------------------------------------------------------
# Vigenere Cipher Attack
# ------------------------------------------------------------

# Main function: vigenere_attack
# Helpers:       index_of_coincidence, find_vigenere_key_length,
#                find_vigenere_key

# HELPER FUNCTION (used by find_vigenere_key_length)
# The index of coincidence (IC) is the chance that two letters picked
# at random from the text are the same letter:
#     IC = sum of count * (count - 1)  /  (N * (N - 1))
# Normal English is about 0.066, random letters are about 0.038.
# The text must be capital letters only.

def index_of_coincidence(text):
    if len(text) < 2:
        return 0

    # counts[0] is how many A's, counts[1] is how many B's, ...
    counts = [0] * 26

    for letter in text:
        number = ord(letter) - ord("A")
        counts[number] += 1

    top = 0

    for count in counts:
        top += count * (count - 1)

    bottom = len(text) * (len(text) - 1)

    return top / bottom


# HELPER FUNCTION (used by vigenere_attack)
# Step 1 of the attack: guess the key length.
# For every length we split the ciphertext into groups (every
# length-th letter). If the length is right, every group was shifted
# by the same key letter, so it looks like English and has a high IC.

def find_vigenere_key_length(ciphertext, max_length):
    ciphertext = clean_text(ciphertext)

    best_length = 1
    best_ic = 0

    # keep every length with its average IC (see the note below)
    lengths = []
    average_ics = []

    for length in range(1, max_length + 1):
        total_ic = 0
        groups = 0

        # make the groups: letters start, start + length, start + 2 * length, ...
        for start in range(length):
            group = ""

            for i in range(start, len(ciphertext), length):
                group += ciphertext[i]

            if len(group) >= 2:
                total_ic += index_of_coincidence(group)
                groups += 1

        if groups > 0:
            average_ic = total_ic / groups

            lengths.append(length)
            average_ics.append(average_ic)

            if average_ic > best_ic:
                best_ic = average_ic
                best_length = length

    # A multiple of the real key length (for example 6 when the key
    # length is 3) also gives a high IC, and with small groups it can
    # win by luck. So we take the SMALLEST length that is almost as
    # good as the best one (at least 90% of the best IC).
    for i in range(len(lengths)):
        if average_ics[i] >= 0.9 * best_ic:
            return lengths[i]

    return best_length


# HELPER FUNCTION (used by vigenere_attack)
# Step 2 of the attack: find every key letter.
# Each group is just a Caesar cipher, so we try all 26 shifts and
# compare the letter counts with English using the chi-squared
# score: sum of (observed - expected)^2 / expected.
# The shift with the smallest score is the key letter.

def find_vigenere_key(ciphertext, key_length):
    # how often each letter A to Z shows up in English (0.082 = 8.2%)
    english_frequencies = [
        0.082, 0.015, 0.028, 0.043, 0.127, 0.022,
        0.020, 0.061, 0.070, 0.0015, 0.0077, 0.040,
        0.024, 0.067, 0.075, 0.019, 0.00095, 0.060,
        0.063, 0.091, 0.028, 0.0098, 0.024, 0.0015,
        0.020, 0.00074
    ]

    ciphertext = clean_text(ciphertext)
    key = ""

    for position in range(key_length):
        # all the letters that were shifted by key letter number "position"
        group = ""

        for i in range(position, len(ciphertext), key_length):
            group += ciphertext[i]

        best_shift = 0
        best_score = 999999

        for shift in range(26):
            # count the letters after undoing this shift
            counts = [0] * 26

            for letter in group:
                number = ord(letter) - ord("A")
                number = (number - shift) % 26
                counts[number] += 1

            # chi-squared score
            score = 0

            for i in range(26):
                expected = english_frequencies[i] * len(group)

                if expected > 0:
                    difference = counts[i] - expected
                    score += (difference * difference) / expected

            if score < best_score:
                best_score = score
                best_shift = shift

        # shift 0 is the key letter A, shift 1 is B, ...
        key += chr(best_shift + ord("A"))

    return key


# The whole attack: find the key length, then the key, then decrypt.
# max_length is the longest key length we try.
# Returns (key length, key, plaintext).

def vigenere_attack(ciphertext, max_length):
    key_length = find_vigenere_key_length(ciphertext, max_length)

    key = find_vigenere_key(ciphertext, key_length)

    plaintext = vigenere_decode(ciphertext, key)

    return key_length, key, plaintext


# ------------------------------------------------------------
# ADFGX Cipher
# ------------------------------------------------------------

# Main functions: adfgx_encode, adfgx_decode
# Helpers:        make_adfgx_square, find_adfgx_position,
#                 adfgx_fractionate, make_adfgx_column_order,
#                 adfgx_transpose, adfgx_undo_transpose,
#                 adfgx_defractionate
#
# ADFGX has two steps:
#   1. every letter becomes two letters (its row and column in a
#      5 x 5 square, the rows and columns are named A, D, F, G, X)
#   2. the letters are mixed up with a columnar transposition

# names of the rows and columns of the square
ADFGX = "ADFGX"


# HELPER FUNCTION (used by adfgx_fractionate and adfgx_defractionate)
# Builds the 5 x 5 square as one string of 25 letters: first the
# letters of the key (without repeats), then the rest of the alphabet.
# There is no J (J is written as I) because only 25 letters fit.

def make_adfgx_square(key):
    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"

    combined = ""

    key = clean_text(key)

    for character in key + alphabet:
        # skip letters that are already in the square
        if character not in combined:
            combined += character

    return combined


# HELPER FUNCTION (used by adfgx_fractionate)
# Finds the row and column (0 to 4) of a letter in the square.

def find_adfgx_position(square, letter):
    position = square.index(letter)

    # the square is stored as one long string, 5 letters per row
    row = position // 5
    column = position % 5

    return row, column


# HELPER FUNCTION (used by adfgx_encode)
# Step 1: replaces every letter with its row name and column name.
# HELLO becomes 10 letters that only use A, D, F, G and X.

def adfgx_fractionate(text, square_key):
    square = make_adfgx_square(square_key)

    result = ""

    text = clean_text(text)

    for letter in text:
        # J is not in the square
        if letter == "J":
            letter = "I"

        row, column = find_adfgx_position(square, letter)

        result += ADFGX[row]
        result += ADFGX[column]

    return result


# HELPER FUNCTION (used by adfgx_transpose and adfgx_undo_transpose)
# Works out in which order the columns are read: in the alphabetical
# order of the key letters. Example: key "CAT" gives [1, 0, 2],
# because A (column 1) comes first, then C (column 0), then T (column 2).

def make_adfgx_column_order(key):
    key = clean_text(key)

    positions = []

    # pairs of (letter, column number)
    for i in range(len(key)):
        positions.append((key[i], i))

    # sorting the pairs sorts them by letter
    positions.sort()

    order = []

    for letter, position in positions:
        order.append(position)

    return order


# HELPER FUNCTION (used by adfgx_encode)
# Step 2: writes the text in rows under the key, then reads the
# columns out one after the other in alphabetical key order.

def adfgx_transpose(text, key):
    key = clean_text(key)

    # one string for every column
    columns = [""] * len(key)

    # letter i goes into column i % (number of columns)
    for i in range(len(text)):
        column = i % len(key)
        columns[column] += text[i]

    order = make_adfgx_column_order(key)

    result = ""

    for column in order:
        result += columns[column]

    return result


# Encrypts: square first, then the transposition.

def adfgx_encode(text, square_key, transposition_key):
    fractionated = adfgx_fractionate(text, square_key)

    return adfgx_transpose(fractionated, transposition_key)


# HELPER FUNCTION (used by adfgx_decode)
# Undoes the transposition. The hard part is knowing how long every
# column was: if the last row was not full, the first few columns
# have one letter more than the others.

def adfgx_undo_transpose(ciphertext, key):
    key = clean_text(key)

    number_of_columns = len(key)

    # how many full rows, and how many letters are in the last row
    rows = len(ciphertext) // number_of_columns
    extra = len(ciphertext) % number_of_columns

    column_lengths = [rows] * number_of_columns

    # the first "extra" columns get one more letter
    for i in range(extra):
        column_lengths[i] += 1

    order = make_adfgx_column_order(key)

    # cut the ciphertext back into its columns
    columns = [""] * number_of_columns

    index = 0

    for column in order:
        size = column_lengths[column]

        columns[column] = ciphertext[index:index + size]

        index += size

    # read the rows again, from left to right
    result = ""

    for row in range(rows + 1):
        for column in range(number_of_columns):
            if row < len(columns[column]):
                result += columns[column][row]

    return result


# HELPER FUNCTION (used by adfgx_decode)
# Undoes step 1: every pair of letters (row name, column name) is
# turned back into the letter at that spot in the square.

def adfgx_defractionate(text, square_key):
    square = make_adfgx_square(square_key)

    result = ""

    # go through the text two letters at a time
    for i in range(0, len(text), 2):
        row = ADFGX.index(text[i])
        column = ADFGX.index(text[i + 1])

        position = row * 5 + column

        result += square[position]

    return result


# Decrypts: undo the transposition first, then the square.

def adfgx_decode(ciphertext, square_key, transposition_key):
    ciphertext = clean_text(ciphertext)

    fractionated = adfgx_undo_transpose(
        ciphertext,
        transposition_key
    )

    return adfgx_defractionate(
        fractionated,
        square_key
    )


# ------------------------------------------------------------
# One-Time Pad / LFSR
# ------------------------------------------------------------

# Main functions: otp_encode, otp_decode
# Helpers:        lfsr_bits, text_to_bits, bits_to_text, xor_bits
#
# The message bits are XORed with key bits from an LFSR (linear
# feedback shift register). XOR with the same key twice gives the
# message back, so encode and decode do almost the same thing.

# HELPER FUNCTION (used by otp_encode and otp_decode)
# Makes number_of_bits key bits from an 8 bit seed (a list like
# [1, 0, 1, 1, 0, 0, 1, 0]). In every step:
#   - the last cell is the next key bit
#   - the new bit is cell 1 XOR cell 3 XOR cell 4 XOR cell 8
#   - everything moves one cell to the right, the new bit goes in front

def lfsr_bits(seed, number_of_bits):
    # [:] makes a copy, so we do not change the seed list
    state = seed[:]

    result = []

    for i in range(number_of_bits):
        output = state[-1]

        result.append(output)

        # ^ is XOR (1 if the two bits are different)
        new_bit = (
            state[0]
            ^ state[2]
            ^ state[3]
            ^ state[7]
        )

        # shift right: new bit in front, drop the last cell
        state = [new_bit] + state[:-1]

    return result


# HELPER FUNCTION (used by otp_encode)
# Turns text into a list of bits, 8 bits per character.
# Example: "A" is 65, which is 01000001.

def text_to_bits(text):
    bits = []

    for character in text:
        number = ord(character)

        # go from the biggest bit (128) down to the smallest (1)
        for i in range(7, -1, -1):
            # >> i moves bit number i to the end, & 1 keeps only that bit
            bit = (number >> i) & 1

            bits.append(bit)

    return bits


# HELPER FUNCTION (used by otp_decode)
# The opposite of text_to_bits: every 8 bits become one character.

def bits_to_text(bits):
    text = ""

    for i in range(0, len(bits), 8):
        number = 0

        # read the 8 bits as a binary number
        for j in range(8):
            number = number * 2 + bits[i + j]

        text += chr(number)

    return text


# HELPER FUNCTION (used by otp_encode and otp_decode)
# XORs two lists of bits, bit by bit.

def xor_bits(bits1, bits2):
    result = []

    for i in range(len(bits1)):
        result.append(bits1[i] ^ bits2[i])

    return result


# Encrypts: message bits XOR key bits. Returns a list of bits.

def otp_encode(text, seed):
    message_bits = text_to_bits(text)

    key_bits = lfsr_bits(
        seed,
        len(message_bits)
    )

    return xor_bits(
        message_bits,
        key_bits
    )


# Decrypts: XOR with the same key bits again, then back to text.

def otp_decode(cipher_bits, seed):
    key_bits = lfsr_bits(
        seed,
        len(cipher_bits)
    )

    message_bits = xor_bits(
        cipher_bits,
        key_bits
    )

    return bits_to_text(message_bits)


# ============================================================
# BASIC NUMBER THEORY (my cryptomath library)
# ============================================================

# Main functions: gcd, extendedgcd, findModInverse, is_primitive_root,
#                 fast_power, euler_phi, chinese_remainder
# Helpers:        distinct_prime_factors, integer_sqrt

# ------------------------------------------------------------
# Greatest Common Divisor
# ------------------------------------------------------------

# Euclid's algorithm: gcd(a, b) = gcd(b, a mod b), and when b
# reaches 0 the answer is a.
# Example: gcd(48, 18) -> gcd(18, 12) -> gcd(12, 6) -> gcd(6, 0) = 6

def gcd(a, b):
    while b != 0:
        remainder = a % b

        a = b
        b = remainder

    return a


# ------------------------------------------------------------
# Extended Euclidean Algorithm
# ------------------------------------------------------------

# Same as gcd, but it also finds x and y with a * x + b * y = gcd.
# Returns (gcd, x, y).
# Every remainder r can be written as a * x + b * y, so we keep track
# of x and y for the last two remainders while Euclid runs.

def extendedgcd(a, b):
    # the two newest remainders, and their x and y
    old_r = a
    r = b

    old_x = 1
    x = 0

    old_y = 0
    y = 1

    while r != 0:
        quotient = old_r // r

        # next remainder (same as old_r % r)
        new_r = old_r - quotient * r
        old_r = r
        r = new_r

        # update x and y the same way
        new_x = old_x - quotient * x
        old_x = x
        x = new_x

        new_y = old_y - quotient * y
        old_y = y
        y = new_y

    return old_r, old_x, old_y


# ------------------------------------------------------------
# Modular Inverse
# ------------------------------------------------------------

# Finds x with a * x = 1 (mod n), or None if there is no inverse.
# From extendedgcd: a * x + n * y = 1. Mod n the n * y part is 0,
# so a * x = 1 (mod n). This only works when gcd(a, n) = 1.

def findModInverse(a, n):
    gcd_value, x, y = extendedgcd(a, n)

    if gcd_value != 1:
        return None

    # x can be negative, % n makes it between 0 and n - 1
    return x % n


# ------------------------------------------------------------
# Primitive Root
# ------------------------------------------------------------

# a is a primitive root mod n if the powers of a go through all
# phi(n) numbers that are coprime to n, so the order of a must
# be exactly phi(n). (For a prime n this is the same as n - 1.)
# euler_phi() is defined further down in this file.

def is_primitive_root(a, n):
    if gcd(a, n) != 1:
        return False

    phi = euler_phi(n)

    value = 1

    for i in range(1, phi + 1):
        value = (value * a) % n

        # the first time we get back to 1 is the order of a
        if value == 1:
            return i == phi

    return False


# ------------------------------------------------------------
# Fast Modular Exponentiation
# ------------------------------------------------------------

# Computes base^exponent mod n with "square and multiply".
# We look at the exponent in binary, from right to left. In every
# step the base is squared, and when the binary digit is 1 we also
# multiply it into the result.
# Example: 13 = 1101 in binary, so a^13 = a^8 * a^4 * a^1.
# Reducing mod n after every multiplication keeps the numbers small,
# which is why this still works for RSA sized numbers.
# Assumes: exponent >= 0 and n >= 1.

def fast_power(base, exponent, n):
    result = 1

    base = base % n

    while exponent > 0:
        # the last binary digit of the exponent is 1: multiply it in
        if exponent % 2 == 1:
            result = (result * base) % n

        # square the base for the next binary digit
        base = (base * base) % n

        # drop the last binary digit
        exponent = exponent // 2

    # % n here only matters when n is 1 (then the answer is 0)
    return result % n


# ------------------------------------------------------------
# Prime Factors (trial division) and Euler's Phi Function
# ------------------------------------------------------------

# HELPER FUNCTION (used by euler_phi and find_primitive_root)
# Returns the list of DIFFERENT primes that divide n.
# Example: 360 = 2^3 * 3^2 * 5 gives [2, 3, 5].
# Trial division is slow for big n, so only use this for
# numbers up to roughly 10^12.

def distinct_prime_factors(n):
    factors = []

    p = 2

    # we only have to try p up to sqrt(n)
    while p * p <= n:
        if n % p == 0:
            factors.append(p)

            # divide out p completely so we do not find it again
            while n % p == 0:
                n = n // p

        p = p + 1

    # whatever is left over is one last prime
    if n > 1:
        factors.append(n)

    return factors


# Euler's phi function: how many numbers from 1 to n are coprime to n.
# phi(n) = n * (1 - 1/p) for every prime p that divides n.
# Example: phi(36) = 36 * (1 - 1/2) * (1 - 1/3) = 12
# Euler's theorem: a^phi(n) = 1 (mod n) when gcd(a, n) = 1.

def euler_phi(n):
    result = n

    for p in distinct_prime_factors(n):
        # same as result * (1 - 1/p), but with whole numbers only
        result = result // p * (p - 1)

    return result


# ------------------------------------------------------------
# Chinese Remainder Theorem
# ------------------------------------------------------------

# Solves x = remainders[0] (mod moduli[0]),
#        x = remainders[1] (mod moduli[1]), ... all at once.
# The moduli must be pairwise coprime, otherwise we return None.
# The answer is the smallest x >= 0, and it is unique mod the
# product of all the moduli.
# Example: x = 2 (mod 3), x = 3 (mod 5), x = 2 (mod 7) gives x = 23.

def chinese_remainder(remainders, moduli):
    # N = product of all the moduli
    total_modulus = 1

    for m in moduli:
        total_modulus = total_modulus * m

    x = 0

    for i in range(len(moduli)):
        # "other" is 0 mod every other modulus
        other = total_modulus // moduli[i]

        # other * inverse is 1 mod this modulus
        inverse = findModInverse(other, moduli[i])

        if inverse is None:
            return None

        # so this part gives the right remainder for modulus i
        # and adds 0 for all the other moduli
        x = x + remainders[i] * other * inverse

    return x % total_modulus


# ------------------------------------------------------------
# Integer Square Root
# ------------------------------------------------------------

# HELPER FUNCTION (used by fermat_factor and discrete_log)
# Largest whole number r with r * r <= n.
# Normal square roots use decimals (floats), which lose digits for
# big numbers, so this uses Newton's method with whole numbers:
# keep replacing the guess x by the average of x and n / x.

def integer_sqrt(n):
    if n < 2:
        return n

    x = n
    y = (x + 1) // 2

    # stop when the guess does not get smaller anymore
    while y < x:
        x = y
        y = (x + n // x) // 2

    return x


# ============================================================
# PRIMES (part of the RSA section)
# ============================================================

# Main functions: is_prime, random_prime
# Helpers:        trial_division_test, fermat_test, miller_rabin_test

# ------------------------------------------------------------
# Primality Tests
# ------------------------------------------------------------

# Three tests are used:
#
#   1. Trial division:  try to divide n by every number up to
#                       sqrt(n). Always right, but way too slow
#                       for big numbers (only up to about 10^12).
#   2. Fermat test:     a^(n-1) = 1 (mod n) for a prime n
#   3. Miller-Rabin:    looks at the square roots of 1
#
# Fermat and Miller-Rabin are probabilistic: "composite" is always
# right, but "prime" only means "probably prime". They are tried
# with "tries" random bases a.

# the small primes that is_prime checks first
SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]


# HELPER FUNCTION (used by is_prime)
# Test 1: trial division.

def trial_division_test(n):
    if n < 2:
        return False

    d = 2

    # if n has a factor, it has one that is at most sqrt(n)
    while d * d <= n:
        if n % d == 0:
            return False

        d = d + 1

    return True


# HELPER FUNCTION (used by is_prime)
# Test 2: Fermat's little theorem says a^(n-1) = 1 (mod n) when n is
# prime. If it fails for one a, n is definitely NOT prime.
# Carmichael numbers (like 561) can fool this test.

def fermat_test(n, tries):
    # 2 and 3 are prime, 0 and 1 are not
    if n < 4:
        return n == 2 or n == 3

    for i in range(tries):
        a = random.randint(2, n - 2)

        if fast_power(a, n - 1, n) != 1:
            return False

    return True


# HELPER FUNCTION (used by is_prime)
# Test 3: Miller-Rabin. Write n - 1 = 2^s * d with d odd and look at
# a^d, a^(2d), a^(4d), ... , a^(n-1). Every number is the square of
# the one before. If n is prime, the only square roots of 1 mod n are
# 1 and -1 (which is n - 1), so the list must start with 1 or have
# n - 1 in it before it reaches 1. If not, n is not prime.

def miller_rabin_test(n, tries):
    if n < 4:
        return n == 2 or n == 3

    if n % 2 == 0:
        return False

    # write n - 1 = 2^s * d with d odd
    s = 0
    d = n - 1

    while d % 2 == 0:
        d = d // 2
        s = s + 1

    for i in range(tries):
        a = random.randint(2, n - 2)

        x = fast_power(a, d, n)

        # this base passes the test, go to the next base
        if x == 1 or x == n - 1:
            continue

        # square x up to s - 1 times, we hope to hit n - 1
        found = False

        for j in range(s - 1):
            x = (x * x) % n

            if x == n - 1:
                found = True
                break

        if not found:
            return False

    return True


# Tests if n is prime.
# method can be "trial", "fermat" or "miller" (the default).
# The small primes are checked first because it is quick,
# and it also keeps the tests away from tiny numbers.

def is_prime(n, method="miller"):
    if n < 2:
        return False

    for p in SMALL_PRIMES:
        if n == p:
            return True

        if n % p == 0:
            return False

    if method == "trial":
        return trial_division_test(n)

    if method == "fermat":
        return fermat_test(n, 20)

    return miller_rabin_test(n, 20)


# ------------------------------------------------------------
# Random Prime
# ------------------------------------------------------------

# Returns a random prime between 2^b - 1 and 2^(b+1) - 1
# (so the prime has b + 1 bits). Needs b >= 1.
# We keep picking random numbers until one of them is prime.

def random_prime(b):
    if b < 1:
        return None

    lowest = 2 ** b - 1
    highest = 2 ** (b + 1) - 1

    while True:
        candidate = random.randint(lowest, highest)

        # only odd numbers can be prime (highest is odd, so this
        # never goes past the end of the range)
        if candidate % 2 == 0:
            candidate = candidate + 1

        if is_prime(candidate):
            return candidate


# ============================================================
# FACTORING AND RSA
# ============================================================

# Main functions: factor, factor_completely, rsa_generate_keys,
#                 rsa_encode, rsa_decode, rsa_factor_attack
# Helpers:        fermat_factor, pollard_rho, pollard_p_minus_1,
#                 lenstra_ecm, ec_add, ec_multiply,
#                 text_to_numbers, numbers_to_text

# ------------------------------------------------------------
# Fermat's Factoring Method
# ------------------------------------------------------------

# HELPER FUNCTION (used by factor with m = "fermat")
# Idea: if n = a^2 - b^2 then n = (a - b)(a + b).
# Start with a = sqrt(n) (rounded up) and count up until a^2 - n is a
# perfect square b^2. Fast when the two factors are close together.
# Returns one factor of n, or None if max_steps is not enough.

def fermat_factor(n, max_steps):
    if n % 2 == 0:
        return 2

    a = integer_sqrt(n)

    # round up if n is not a perfect square
    if a * a < n:
        a = a + 1

    for step in range(max_steps):
        b_squared = a * a - n

        b = integer_sqrt(b_squared)

        # is a^2 - n a perfect square?
        if b * b == b_squared:
            d = a - b

            if d > 1 and d < n:
                return d

            return None

        a = a + 1

    return None


# ------------------------------------------------------------
# Pollard rho
# ------------------------------------------------------------

# HELPER FUNCTION (used by factor with m = "rho")
# Idea: follow the sequence x -> x^2 + c (mod n). Mod a hidden
# prime factor p the sequence repeats after about sqrt(p) steps,
# and then gcd(x - y, n) shows us p. Floyd's cycle trick: y runs
# twice as fast as x, so one day they land on the same value.

def pollard_rho(n, max_steps):
    if n % 2 == 0:
        return 2

    # if one c does not work, we try the next one
    for c in range(1, 10):
        x = 2
        y = 2
        d = 1

        steps = 0

        while d == 1 and steps < max_steps:
            # x takes one step
            x = (x * x + c) % n

            # y takes two steps
            y = (y * y + c) % n
            y = (y * y + c) % n

            d = gcd(abs(x - y), n)

            steps = steps + 1

        # d == n means the cycle closed for all primes at once,
        # so we try again with another c
        if d > 1 and d < n:
            return d

    return None


# ------------------------------------------------------------
# Pollard p - 1
# ------------------------------------------------------------

# HELPER FUNCTION (used by factor with m = "p-1")
# Idea: if p divides n and p - 1 only has small prime factors,
# then (p - 1) divides j! for a small j. By Fermat's little
# theorem 2^(j!) = 1 (mod p), so gcd(2^(j!) - 1, n) contains p.
# We build 2^(j!) step by step: a = a^j for j = 2, 3, 4, ...
# bound is the largest j that we try.

def pollard_p_minus_1(n, bound):
    if n % 2 == 0:
        return 2

    # if base 2 does not work, try 3 and 5
    for start in [2, 3, 5]:
        a = start

        for j in range(2, bound + 1):
            # now a = start^(j!) mod n
            a = fast_power(a, j, n)

            d = gcd(a - 1, n)

            if d > 1 and d < n:
                return d

            # d == n: every prime was found at once, try another start
            if d == n:
                break

    return None


# ------------------------------------------------------------
# Lenstra Elliptic Curve Factorization (ECM)
# ------------------------------------------------------------

# Same idea as Pollard p - 1, but we use the group of an elliptic
# curve y^2 = x^3 + a*x + b (mod n) instead of the numbers mod p.
# If we pick a new random curve, the group order changes every
# time, so we get lots of new chances for a "smooth" order.
#
# We take a point P and compute 2P, 3!P, ... step by step. To add
# points we have to divide by a number mod n. If that number is not
# invertible mod n, then gcd(number, n) is a factor of n, and that
# is exactly what we are looking for.
#
# A point is a list [x, y]. The point at infinity is None.

# HELPER FUNCTION (used by ec_multiply and lenstra_ecm)
# Adds the points P and Q on the curve. Returns (point, divisor).
# The divisor is 1 if everything went fine. If an inverse mod n
# does not exist, the point is None and the divisor is the gcd.

def ec_add(P, Q, a, n):
    # the point at infinity works like 0: P + 0 = P
    if P is None:
        return Q, 1

    if Q is None:
        return P, 1

    x1 = P[0]
    y1 = P[1]
    x2 = Q[0]
    y2 = Q[1]

    # P + (-P) is the point at infinity
    if x1 == x2 and (y1 + y2) % n == 0:
        return None, 1

    if x1 == x2 and y1 == y2:
        # doubling: slope = (3x^2 + a) / (2y)
        top = (3 * x1 * x1 + a) % n
        bottom = (2 * y1) % n
    else:
        # adding: slope = (y2 - y1) / (x2 - x1)
        top = (y2 - y1) % n
        bottom = (x2 - x1) % n

    # dividing by "bottom" only works if gcd(bottom, n) = 1
    d = gcd(bottom, n)

    if d != 1:
        return None, d

    slope = (top * findModInverse(bottom, n)) % n

    # the formulas for the new point
    x3 = (slope * slope - x1 - x2) % n
    y3 = (slope * (x1 - x3) - y1) % n

    return [x3, y3], 1


# HELPER FUNCTION (used by lenstra_ecm)
# Computes k * P (P + P + ... + P, k times) with "double and add",
# which works just like fast_power. Returns (point, divisor).

def ec_multiply(k, P, a, n):
    result = None
    addend = P

    while k > 0:
        # binary digit of k is 1: add the current point
        if k % 2 == 1:
            result, d = ec_add(result, addend, a, n)

            if d != 1:
                return None, d

        # double the point for the next binary digit
        addend, d = ec_add(addend, addend, a, n)

        if d != 1:
            return None, d

        k = k // 2

    return result, 1


# HELPER FUNCTION (used by factor with m = "lenstra")
# bound = we compute 2P, 3(2P), 4(3!P), ... up to bound
# curves = how many random curves we try before we give up

def lenstra_ecm(n, bound, curves):
    if n % 2 == 0:
        return 2

    if n % 3 == 0:
        return 3

    for attempt in range(curves):
        # pick a random point and a random a, then choose b so
        # that the point really lies on the curve
        x = random.randint(1, n - 1)
        y = random.randint(1, n - 1)
        a = random.randint(1, n - 1)

        b = (y * y - x * x * x - a * x) % n

        # if 4a^3 + 27b^2 shares a factor with n we are done already
        d = gcd((4 * a * a * a + 27 * b * b) % n, n)

        if d > 1 and d < n:
            return d

        # this curve is no good, try another one
        if d == n:
            continue

        P = [x, y]

        for k in range(2, bound + 1):
            P, d = ec_multiply(k, P, a, n)

            # a division failed: d might be a factor
            if d != 1:
                break

            # P became the point at infinity: no luck with this curve
            if P is None:
                break

        if d > 1 and d < n:
            return d

    return None


# ------------------------------------------------------------
# factor(n, m)
# ------------------------------------------------------------

# n must be a composite number. m chooses the method:
#   "fermat", "rho", "p-1" or "lenstra"
# Returns (d, n // d) where d is a factor, or None if the method
# did not find one. The step limits keep the program from running
# for ever, so very big n will often just give None.
#
# Every method has its own weak spot (the limits below are what I
# measured with the step limits used here):
#   "fermat"  needs two factors that are close to each other
#   "rho"     finds prime factors up to about 10^9 in under a second
#   "p-1"     needs a prime p where p - 1 only has factors below 10000
#   "lenstra" finds prime factors up to about 10^8 reliably, bigger
#             ones only sometimes (it does not care if p - 1 is smooth)

def factor(n, m):
    d = None

    if m == "fermat":
        d = fermat_factor(n, 100000)

    if m == "rho":
        d = pollard_rho(n, 100000)

    if m == "p-1":
        d = pollard_p_minus_1(n, 10000)

    if m == "lenstra":
        d = lenstra_ecm(n, 200, 50)

    if d is None:
        return None

    return d, n // d


# Splits n completely into primes (sorted). Uses factor() with
# the method m over and over, until only primes are left.
# Example: factor_completely(360, "rho") gives [2, 2, 2, 3, 3, 5].

def factor_completely(n, m):
    if is_prime(n):
        return [n]

    parts = factor(n, m)

    if parts is None:
        return None

    # split both parts again (this function calls itself)
    left = factor_completely(parts[0], m)
    right = factor_completely(parts[1], m)

    if left is None or right is None:
        return None

    primes = left + right

    primes.sort()

    return primes


# ------------------------------------------------------------
# Text <-> Numbers
# ------------------------------------------------------------

# RSA and ElGamal work on numbers smaller than the modulus n.
# We cut the text into blocks of characters and read every block
# as one big number in base 256 (one character = one digit).
# A block is short enough that it is always smaller than n.
# Assumes: every character has a code below 256 (normal ASCII).

# HELPER FUNCTION (used by rsa_encode and elgamal_encode)
# Returns a list of numbers, or None if n is too small (below 256).

def text_to_numbers(text, n):
    # how many characters fit in one block: the biggest k with 256^k <= n
    block_size = 0

    while 256 ** (block_size + 1) <= n:
        block_size = block_size + 1

    if block_size < 1:
        return None

    numbers = []

    for start in range(0, len(text), block_size):
        block = text[start:start + block_size]

        # read the block as a number in base 256
        number = 0

        for character in block:
            number = number * 256 + ord(character)

        numbers.append(number)

    return numbers


# HELPER FUNCTION (used by rsa_decode and elgamal_decode)
# The opposite of text_to_numbers.

def numbers_to_text(numbers):
    text = ""

    for number in numbers:
        block = ""

        # take the base 256 digits off from the right
        while number > 0:
            block = chr(number % 256) + block

            number = number // 256

        text += block

    return text


# ------------------------------------------------------------
# RSA
# ------------------------------------------------------------

# Key generation: pick two random primes p and q (each with
# bits + 1 bits), n = p * q, phi = (p - 1)(q - 1), pick e with
# gcd(e, phi) = 1 and let d be the inverse of e mod phi.
# Public key is (n, e), private key is d.
# Python integers have no size limit, so no extra library is needed.
# Returns n, e, d, p, q.

def rsa_generate_keys(bits):
    p = random_prime(bits)
    q = random_prime(bits)

    # p and q have to be different primes
    while q == p:
        q = random_prime(bits)

    n = p * q
    phi = (p - 1) * (q - 1)

    # 65537 is the usual choice, but it is too big for tiny primes
    e = 65537

    if e >= phi:
        e = 3

    # e must not share a factor with phi, so try the next odd number
    while gcd(e, phi) != 1:
        e = e + 2

    d = findModInverse(e, phi)

    return n, e, d, p, q


# Encrypts a text with c = m^e mod n for every block m.
# Returns a list of numbers (one per block), or None if n is too small.

def rsa_encode(message, n, e):
    numbers = text_to_numbers(message, n)

    if numbers is None:
        return None

    encrypted = []

    for number in numbers:
        encrypted.append(fast_power(number, e, n))

    return encrypted


# Decrypts with m = c^d mod n for every block, then turns the
# numbers back into text.

def rsa_decode(encrypted, n, d):
    numbers = []

    for number in encrypted:
        numbers.append(fast_power(number, d, n))

    return numbers_to_text(numbers)


# ------------------------------------------------------------
# RSA Attack by Factoring
# ------------------------------------------------------------

# Anyone who can factor n = p * q can compute phi and then d.
# We try the factoring methods one after the other.
# Returns (p, q, d), or None if no method worked.

def rsa_factor_attack(n, e):
    for method in ["fermat", "rho", "p-1", "lenstra"]:
        parts = factor(n, method)

        if parts is not None:
            p = parts[0]
            q = parts[1]

            # now we can do the same steps as rsa_generate_keys
            phi = (p - 1) * (q - 1)

            d = findModInverse(e, phi)

            return p, q, d

    return None


# ============================================================
# DATA ENCRYPTION STANDARD / BLOCK CIPHERS
# ============================================================

# ------------------------------------------------------------
# Helpers for Bit Strings
# ------------------------------------------------------------

# The small ciphers below work on strings of "0" and "1",
# for example "101101110101". This makes every step easy to read.

# HELPER FUNCTION (used by sdes_encode and sdes_decode)
# Checks that text has exactly "length" characters and that every
# character is a "0" or a "1".

def is_bit_string(text, length):
    if len(text) != length:
        return False

    for character in text:
        if character != "0" and character != "1":
            return False

    return True


# HELPER FUNCTION (used all over the S-DES code)
# XOR of two bit strings: "1" where the bits are different,
# "0" where they are the same. Example: "1100" xor "1010" = "0110".

def xor_strings(a, b):
    result = ""

    for i in range(len(a)):
        if a[i] == b[i]:
            result += "0"
        else:
            result += "1"

    return result


# HELPER FUNCTION (used by sdes_sbox)
# Reads a bit string as a binary number. Example: "101" gives 5.

def bits_to_number(bits):
    number = 0

    for bit in bits:
        number = number * 2 + int(bit)

    return number


# HELPER FUNCTION (used by sdes_sbox and sdes_k3_candidates)
# Writes a number as a bit string with exactly "length" bits.
# Example: number_to_bits(5, 4) gives "0101".

def number_to_bits(number, length):
    bits = ""

    for i in range(length):
        # the last binary digit goes in front of what we have so far
        bits = str(number % 2) + bits

        number = number // 2

    return bits


# ------------------------------------------------------------
# Simplified DES (four rounds, two S-boxes)
# ------------------------------------------------------------

# Main functions: sdes_encode, sdes_decode
# Helpers:        sdes_expand, sdes_sbox, sdes_round_keys, sdes_f,
#                 SDES_S1 and SDES_S2 (the S-box tables)
#
# Block = 12 bits, key = 9 bits, written L0 R0 (6 bits each).
# Round i turns (L, R) into a new (L, R) like this:
#
#     L_i = R_(i-1)
#     R_i = L_(i-1) xor f(R_(i-1), K_i)
#
# The ciphertext is L_n R_n (no extra swap at the end).
#
# f(R, K):  1. expand the 6 bits of R to 8 bits with
#              E(x1 x2 x3 x4 x5 x6) = x1 x2 x4 x3 x4 x3 x5 x6
#           2. xor the 8 bits with the round key K_i
#           3. the first 4 bits go through S1 and the last 4 bits
#              go through S2. Each S-box turns 4 bits into 3 bits.
#              The first input bit picks the row (0 or 1) and the
#              other three bits pick the column (0 to 7).
#           4. glue the two 3 bit outputs together: 6 bits.
#
# Round key K_i = 8 bits of the 9 bit key in a row, starting at
# bit i and wrapping around at the end.
# Example: key 010011001 gives K1 = 01001100, K2 = 10011001,
#          K3 = 00110010 and K4 = 01100101.
#
# Decryption goes backwards through the rounds:
#     R_(i-1) = L_i
#     L_(i-1) = R_i xor f(L_i, K_i)

# The two S-boxes from the book, written as numbers 0 to 7
# (5 means 101, 2 means 010, ...). Row 0 is the first row.
SDES_S1 = [
    [5, 2, 1, 6, 3, 4, 7, 0],
    [1, 4, 6, 2, 0, 7, 5, 3]
]

SDES_S2 = [
    [4, 0, 6, 5, 7, 1, 3, 2],
    [5, 3, 0, 7, 6, 2, 1, 4]
]


# HELPER FUNCTION (used by sdes_f)
# The expansion E: 6 bits become 8 bits. Bits 3 and 4 are used twice.
# (Python counts from 0, so right[2] is bit 3 and right[3] is bit 4.)

def sdes_expand(right):
    return (
        right[0] + right[1] + right[3] + right[2]
        + right[3] + right[2] + right[4] + right[5]
    )


# HELPER FUNCTION (used by sdes_f and the differential attack)
# Looks up a 4 bit string in an S-box and returns 3 bits.
# The first bit is the row, the other three bits are the column.

def sdes_sbox(table, bits):
    row = int(bits[0])
    column = bits_to_number(bits[1:])

    value = table[row][column]

    return number_to_bits(value, 3)


# HELPER FUNCTION (used by sdes_encode and sdes_decode)
# Makes the round keys: key i is 8 bits of the key in a row,
# starting at bit i. "% 9" wraps around to the start of the key.

def sdes_round_keys(key, rounds):
    keys = []

    for i in range(rounds):
        round_key = ""

        for j in range(8):
            round_key += key[(i + j) % 9]

        keys.append(round_key)

    return keys


# HELPER FUNCTION (used by sdes_encode and sdes_decode)
# The round function f: expand, xor with the round key, S-boxes.

def sdes_f(right, round_key):
    expanded = sdes_expand(right)

    mixed = xor_strings(expanded, round_key)

    # first 4 bits into S1, last 4 bits into S2
    return sdes_sbox(SDES_S1, mixed[:4]) + sdes_sbox(SDES_S2, mixed[4:])


# Encrypts.
# plaintext = 12 bits, key = 9 bits, rounds = how many rounds
# (4 for the real thing, the attack below uses 3).
# Returns None if the input is not a bit string of the right size.

def sdes_encode(plaintext, key, rounds):
    if not is_bit_string(plaintext, 12) or not is_bit_string(key, 9):
        return None

    keys = sdes_round_keys(key, rounds)

    left = plaintext[:6]
    right = plaintext[6:]

    for i in range(rounds):
        # L_i = R_(i-1)  and  R_i = L_(i-1) xor f(R_(i-1), K_i)
        new_left = right
        new_right = xor_strings(left, sdes_f(right, keys[i]))

        left = new_left
        right = new_right

    return left + right


# Decrypts: the same rounds, but backwards.

def sdes_decode(ciphertext, key, rounds):
    if not is_bit_string(ciphertext, 12) or not is_bit_string(key, 9):
        return None

    keys = sdes_round_keys(key, rounds)

    left = ciphertext[:6]
    right = ciphertext[6:]

    # same rounds, but backwards and with the keys in reverse order
    for i in range(rounds - 1, -1, -1):
        # R_(i-1) = L_i  and  L_(i-1) = R_i xor f(L_i, K_i)
        old_right = left
        old_left = xor_strings(right, sdes_f(left, keys[i]))

        left = old_left
        right = old_right

    return left + right


# ------------------------------------------------------------
# Differential Cryptanalysis of Simplified DES (three rounds)
# ------------------------------------------------------------

# Main function: sdes_differential_attack
# Helper:        sdes_k3_candidates
#
# This is a chosen plaintext attack on the three round version.
# The attacker picks pairs of plaintexts that have the SAME right
# half, and gets both ciphertexts. Write a pair as (p1, c1, p2, c2).
#
# Why this works:
#   R3 = L2 xor f(R2, K3)   and   L2 = R1 = L0 xor f(R0, K1)
# When R0 is the same for both plaintexts, the f(R0, K1) parts are
# equal and cancel when we xor the two ciphertexts, so round 1 and
# its key K1 disappear:
#
#   f(R2, K3) xor f(R2*, K3)  =  R3 xor R3* xor L0 xor L0*
#
# The right side is known (plaintexts and ciphertexts). Also
# R2 = L3 is the left half of the ciphertext, so we know both
# inputs of f. Only the key K3 is missing. The S-box input is
# E(R2) xor K3, so for each S-box we try all 16 possible key
# parts and keep the ones where the S-box output difference
# matches. A wrong key part sometimes matches by luck, but not for
# every pair, so we keep only the key parts that fit every pair.
#
# K3 is 8 bits of the 9 bit key: K3 = k3 k4 ... k9 k1. The bit k2
# is not in K3, so at the end we try both values for k2 and check
# the whole key against the known plaintext/ciphertext pairs.


# HELPER FUNCTION (used by sdes_differential_attack)
# Returns a list of the 8 bit strings that are possible for K3.
# Returns None if a pair does not have equal right halves.

def sdes_k3_candidates(pairs):
    # all 16 possible 4 bit key parts: "0000", "0001", ... "1111"
    all_parts = []

    for i in range(16):
        all_parts.append(number_to_bits(i, 4))

    # at the start every key part is still possible
    left_candidates = all_parts[:]
    right_candidates = all_parts[:]

    for pair in pairs:
        p1 = pair[0]
        c1 = pair[1]
        p2 = pair[2]
        c2 = pair[3]

        if p1[6:] != p2[6:]:
            return None

        # R2 is the left half of the ciphertext
        expanded1 = sdes_expand(c1[:6])
        expanded2 = sdes_expand(c2[:6])

        # the difference that came out of f in round 3
        output_difference = xor_strings(
            xor_strings(c1[6:], c2[6:]),
            xor_strings(p1[:6], p2[:6])
        )

        # first S-box: key part for the first 4 bits of K3
        still_left = []

        for guess in left_candidates:
            input1 = xor_strings(expanded1[:4], guess)
            input2 = xor_strings(expanded2[:4], guess)

            difference = xor_strings(
                sdes_sbox(SDES_S1, input1),
                sdes_sbox(SDES_S1, input2)
            )

            # keep the guess only if it explains this pair
            if difference == output_difference[:3]:
                still_left.append(guess)

        left_candidates = still_left

        # second S-box: key part for the last 4 bits of K3
        still_right = []

        for guess in right_candidates:
            input1 = xor_strings(expanded1[4:], guess)
            input2 = xor_strings(expanded2[4:], guess)

            difference = xor_strings(
                sdes_sbox(SDES_S2, input1),
                sdes_sbox(SDES_S2, input2)
            )

            if difference == output_difference[3:]:
                still_right.append(guess)

        right_candidates = still_right

    # every left part can go with every right part
    candidates = []

    for left_part in left_candidates:
        for right_part in right_candidates:
            candidates.append(left_part + right_part)

    return candidates


# Returns the list of all 9 bit keys that fit every pair
# (normally exactly one key, the right one).

def sdes_differential_attack(pairs):
    candidates = sdes_k3_candidates(pairs)

    if candidates is None:
        return None

    keys = []

    for k3 in candidates:
        # the missing bit k2 can be 0 or 1
        for missing_bit in ["0", "1"]:
            # K3 = k3 ... k9 k1, so k1 is the last bit of K3
            key = k3[7] + missing_bit + k3[:7]

            # check the key with every pair we know
            fits = True

            for pair in pairs:
                if sdes_encode(pair[0], key, 3) != pair[1]:
                    fits = False
                    break

                if sdes_encode(pair[2], key, 3) != pair[3]:
                    fits = False
                    break

            if fits:
                keys.append(key)

    return keys


# ------------------------------------------------------------
# Finite Field GF(2^8)
# ------------------------------------------------------------

# Main functions: gf_multiply, gf_inverse
# Helper:         gf_power
#
# AES works in GF(2^8). A byte is a polynomial with 8 binary
# coefficients, for example 0x57 = x^6 + x^4 + x^2 + x + 1.
# Adding two bytes is just xor. Multiplying is polynomial
# multiplication, and the result is reduced with the irreducible
# polynomial x^8 + x^4 + x^3 + x + 1 (0x11B in hex).
# Because that polynomial is irreducible, every byte except 0 has
# an inverse, which makes this a field.
#
# Bit operations used here:
#   a ^ b    xor (this is the "addition" in GF(2^8))
#   a & 1    the last bit of a
#   a << 1   shift left by one bit (multiply by x)
#   b >> 1   shift right by one bit (drop the last bit)

# Multiplies two bytes in GF(2^8). Example: 0x57 * 0x83 = 0xC1.

def gf_multiply(a, b):
    result = 0

    for i in range(8):
        # if the lowest bit of b is 1, add the current a
        if b & 1 == 1:
            result = result ^ a

        # multiply a by x, and reduce if it got too big
        carry = a & 0x80

        a = (a << 1) & 0xFF

        # a bit fell off the top: subtract (xor) the polynomial
        if carry != 0:
            a = a ^ 0x1B

        b = b >> 1

    return result


# HELPER FUNCTION (used by gf_inverse)
# a^exponent in GF(2^8), with square and multiply like fast_power.

def gf_power(a, exponent):
    result = 1

    while exponent > 0:
        if exponent % 2 == 1:
            result = gf_multiply(result, a)

        a = gf_multiply(a, a)

        exponent = exponent // 2

    return result


# The inverse of a byte in GF(2^8).
# The field has 255 non-zero elements, so a^255 = 1 and therefore
# a^254 is the inverse of a. AES says that 0 is mapped to 0.

def gf_inverse(a):
    if a == 0:
        return 0

    return gf_power(a, 254)


# ------------------------------------------------------------
# AES-128
# ------------------------------------------------------------

# Main functions: aes_encode, aes_decode
# Helpers:        rotate_left_byte, make_aes_sbox, make_aes_inverse_sbox,
#                 aes_sub_bytes, aes_shift_rows, aes_inverse_shift_rows,
#                 aes_mix_columns, aes_add_round_key, aes_key_expansion,
#                 aes_encode_block, aes_decode_block, is_hex_string,
#                 hex_to_bytes, bytes_to_hex,
#                 and the tables AES_SBOX, AES_INVERSE_SBOX, AES_MIX,
#                 AES_INVERSE_MIX, HEX_DIGITS
#
# Block = 16 bytes, key = 16 bytes, 10 rounds. The state is a list
# of 16 bytes. The bytes are read column by column, so the byte in
# row r and column c is state[r + 4 * c].
#
# Round 0:        AddRoundKey
# Rounds 1 to 9:  SubBytes, ShiftRows, MixColumns, AddRoundKey
# Round 10:       SubBytes, ShiftRows, AddRoundKey
#
# Decryption undoes the steps in the opposite order.

# HELPER FUNCTION (used by make_aes_sbox)
# Rotates the 8 bits of a byte to the left. The bits that fall off
# on the left come back on the right.

def rotate_left_byte(value, amount):
    return ((value << amount) | (value >> (8 - amount))) & 0xFF


# HELPER FUNCTION (used to build the AES_SBOX table)
# S-box: take the inverse in GF(2^8), then mix the bits with
# b xor (b rotated 1) xor (b rotated 2) xor (b rotated 3)
# xor (b rotated 4) xor 0x63.
# We calculate the table instead of typing in 256 numbers.

def make_aes_sbox():
    sbox = []

    for x in range(256):
        b = gf_inverse(x)

        s = b

        for amount in range(1, 5):
            s = s ^ rotate_left_byte(b, amount)

        s = s ^ 0x63

        sbox.append(s)

    return sbox


# HELPER FUNCTION (used to build the AES_INVERSE_SBOX table)
# If the S-box turns x into y, the inverse S-box turns y back into x.

def make_aes_inverse_sbox(sbox):
    inverse = [0] * 256

    for x in range(256):
        inverse[sbox[x]] = x

    return inverse


# The S-box table is made once, when this file is loaded.
AES_SBOX = make_aes_sbox()

# the inverse S-box table (for decryption)
AES_INVERSE_SBOX = make_aes_inverse_sbox(AES_SBOX)

# the matrix for MixColumns, and its inverse for decryption
AES_MIX = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2]
]

AES_INVERSE_MIX = [
    [14, 11, 13, 9],
    [9, 14, 11, 13],
    [13, 9, 14, 11],
    [11, 13, 9, 14]
]


# HELPER FUNCTION (used by aes_encode_block and aes_decode_block)
# SubBytes: replaces every byte with its S-box value.
# box is AES_SBOX to encrypt or AES_INVERSE_SBOX to decrypt.

def aes_sub_bytes(state, box):
    result = []

    for byte in state:
        result.append(box[byte])

    return result


# HELPER FUNCTION (used by aes_encode_block)
# ShiftRows: row r is moved r places to the left
# (row 0 stays, row 1 moves 1, row 2 moves 2, row 3 moves 3).

def aes_shift_rows(state):
    result = [0] * 16

    for row in range(4):
        for column in range(4):
            result[row + 4 * column] = state[row + 4 * ((column + row) % 4)]

    return result


# HELPER FUNCTION (used by aes_decode_block)
# Undoes ShiftRows: row r is moved r places back to the right.

def aes_inverse_shift_rows(state):
    result = [0] * 16

    for row in range(4):
        for column in range(4):
            result[row + 4 * ((column + row) % 4)] = state[row + 4 * column]

    return result


# HELPER FUNCTION (used by aes_encode_block and aes_decode_block)
# MixColumns: every column is multiplied by a 4 x 4 matrix, using
# GF(2^8) math (gf_multiply for times, xor for plus).
# matrix is AES_MIX to encrypt or AES_INVERSE_MIX to decrypt.

def aes_mix_columns(state, matrix):
    result = [0] * 16

    for column in range(4):
        for row in range(4):
            value = 0

            # one row of the matrix times the column
            for k in range(4):
                value = value ^ gf_multiply(matrix[row][k], state[k + 4 * column])

            result[row + 4 * column] = value

    return result


# HELPER FUNCTION (used by aes_encode_block and aes_decode_block)
# AddRoundKey: xor every byte of the state with the round key.

def aes_add_round_key(state, round_key):
    result = []

    for i in range(16):
        result.append(state[i] ^ round_key[i])

    return result


# HELPER FUNCTION (used by aes_encode_block and aes_decode_block)
# Turns the 16 byte key into 11 round keys of 16 bytes each.
# The key is 4 words of 4 bytes. Every new word is the word 4
# places back xor the word just before it. Every 4th word first
# goes through RotWord (rotate the bytes), the S-box and xor with a
# round constant (1, 2, 4, 8, ... in GF(2^8)).

def aes_key_expansion(key):
    # the first 4 words are just the key
    words = []

    for i in range(4):
        words.append([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]])

    round_constant = 1

    for i in range(4, 44):
        # [:] makes a copy of the word before
        temp = words[i - 1][:]

        if i % 4 == 0:
            # RotWord
            temp = [temp[1], temp[2], temp[3], temp[0]]

            # SubWord
            for j in range(4):
                temp[j] = AES_SBOX[temp[j]]

            temp[0] = temp[0] ^ round_constant

            # next round constant = this one times x
            round_constant = gf_multiply(round_constant, 2)

        new_word = []

        for j in range(4):
            new_word.append(words[i - 4][j] ^ temp[j])

        words.append(new_word)

    # put every 4 words together into one round key
    round_keys = []

    for r in range(11):
        round_key = []

        for w in range(4):
            round_key = round_key + words[4 * r + w]

        round_keys.append(round_key)

    return round_keys


# HELPER FUNCTION (used by aes_encode)
# Encrypts one block. block and key are lists of 16 numbers (0 to 255).

def aes_encode_block(block, key):
    round_keys = aes_key_expansion(key)

    # round 0
    state = aes_add_round_key(block, round_keys[0])

    # rounds 1 to 9
    for r in range(1, 10):
        state = aes_sub_bytes(state, AES_SBOX)
        state = aes_shift_rows(state)
        state = aes_mix_columns(state, AES_MIX)
        state = aes_add_round_key(state, round_keys[r])

    # round 10 has no MixColumns
    state = aes_sub_bytes(state, AES_SBOX)
    state = aes_shift_rows(state)
    state = aes_add_round_key(state, round_keys[10])

    return state


# HELPER FUNCTION (used by aes_decode)
# Decrypts one block: every step of aes_encode_block is undone,
# starting with the last one.

def aes_decode_block(block, key):
    round_keys = aes_key_expansion(key)

    state = aes_add_round_key(block, round_keys[10])

    for r in range(9, 0, -1):
        state = aes_inverse_shift_rows(state)
        state = aes_sub_bytes(state, AES_INVERSE_SBOX)
        state = aes_add_round_key(state, round_keys[r])
        state = aes_mix_columns(state, AES_INVERSE_MIX)

    state = aes_inverse_shift_rows(state)
    state = aes_sub_bytes(state, AES_INVERSE_SBOX)
    state = aes_add_round_key(state, round_keys[0])

    return state


# Hex string interface. A hex string uses the characters 0-9 and
# A-F, two characters per byte. The key must have 32 hex characters
# (16 bytes). The text can be longer, but its length must be a
# multiple of 32. Longer texts are cut in blocks of 32 characters
# and every block is done on its own (this is called ECB mode, it
# is simple but not safe for real use).

# the 16 hex digits, the position of a digit is its value
HEX_DIGITS = "0123456789ABCDEF"


# HELPER FUNCTION (used by aes_encode and aes_decode)
# Checks that the text only has hex digits (small letters are ok).

def is_hex_string(text):
    if len(text) == 0:
        return False

    for character in text.upper():
        if character not in HEX_DIGITS:
            return False

    return True


# HELPER FUNCTION (used by aes_encode and aes_decode)
# Turns a hex string into a list of bytes. Example: "0A1F" gives [10, 31].

def hex_to_bytes(text):
    text = text.upper()

    numbers = []

    # two hex digits make one byte: first digit * 16 + second digit
    for i in range(0, len(text), 2):
        high = HEX_DIGITS.index(text[i])
        low = HEX_DIGITS.index(text[i + 1])

        numbers.append(high * 16 + low)

    return numbers


# HELPER FUNCTION (used by aes_encode and aes_decode)
# The opposite of hex_to_bytes. Example: [10, 31] gives "0A1F".

def bytes_to_hex(numbers):
    text = ""

    for number in numbers:
        text += HEX_DIGITS[number // 16] + HEX_DIGITS[number % 16]

    return text


# Encrypts a hex string with a hex key.
# Returns the ciphertext as a hex string, or None if the input has
# the wrong form.

def aes_encode(plaintext_hex, key_hex):
    if not is_hex_string(plaintext_hex) or not is_hex_string(key_hex):
        return None

    if len(key_hex) != 32 or len(plaintext_hex) % 32 != 0:
        return None

    key = hex_to_bytes(key_hex)

    result = ""

    # one block (32 hex characters) at a time
    for start in range(0, len(plaintext_hex), 32):
        block = hex_to_bytes(plaintext_hex[start:start + 32])

        result += bytes_to_hex(aes_encode_block(block, key))

    return result


# Decrypts a hex string with a hex key (same rules as aes_encode).

def aes_decode(ciphertext_hex, key_hex):
    if not is_hex_string(ciphertext_hex) or not is_hex_string(key_hex):
        return None

    if len(key_hex) != 32 or len(ciphertext_hex) % 32 != 0:
        return None

    key = hex_to_bytes(key_hex)

    result = ""

    for start in range(0, len(ciphertext_hex), 32):
        block = hex_to_bytes(ciphertext_hex[start:start + 32])

        result += bytes_to_hex(aes_decode_block(block, key))

    return result


# ============================================================
# DISCRETE LOGARITHMS: DIFFIE-HELLMAN AND ELGAMAL
# ============================================================

# Main functions: find_primitive_root, dh_public_key,
#                 dh_shared_secret, discrete_log,
#                 elgamal_generate_keys, elgamal_encode, elgamal_decode

# ------------------------------------------------------------
# Finding a Primitive Root of a Prime
# ------------------------------------------------------------

# g is a primitive root mod the prime p if the order of g is p - 1.
# The order divides p - 1, so it is enough to check that
# g^((p - 1) / q) is NOT 1 for every prime q that divides p - 1.
# (If the order were smaller than p - 1, it would divide one of
# these (p - 1) / q, and that power would be 1.)
# Returns the smallest primitive root, or None if there is none.

def find_primitive_root(p):
    factors = distinct_prime_factors(p - 1)

    # try g = 2, 3, 4, ... until one works
    for g in range(2, p):
        is_root = True

        for q in factors:
            if fast_power(g, (p - 1) // q, p) == 1:
                is_root = False
                break

        if is_root:
            return g

    return None


# ------------------------------------------------------------
# Diffie-Hellman Key Exchange
# ------------------------------------------------------------

# Alice and Bob agree on a prime p and a primitive root g (these
# are public). Alice picks a secret number a and sends A = g^a.
# Bob picks a secret number b and sends B = g^b. Now
#
#     B^a = (g^b)^a = g^(ab) = (g^a)^b = A^b   (mod p)
#
# so both of them can calculate the same shared secret g^(ab),
# but somebody who only sees p, g, A and B would have to solve
# the discrete logarithm problem to get a or b.
# The secret must be a number between 2 and p - 2.

# The number you send to the other person: g^secret mod p.

def dh_public_key(g, secret, p):
    return fast_power(g, secret, p)


# The shared secret: (the other person's public number)^secret mod p.

def dh_shared_secret(other_public, secret, p):
    return fast_power(other_public, secret, p)


# ------------------------------------------------------------
# Baby-step Giant-step (attack on the discrete logarithm)
# ------------------------------------------------------------

# Finds x with g^x = h (mod p), or None if there is no such x.
# Idea: write x = i * m + j with m = about sqrt(p).
#   baby steps:  store g^j for j = 0, 1, ..., m - 1 in a table
#   giant steps: look at h * g^(-m*i) for i = 0, 1, 2, ... and
#                stop when the value is in the table. Then
#                h * g^(-m*i) = g^j, so x = i * m + j.
# It needs about sqrt(p) steps and sqrt(p) memory, which is much
# better than trying all p numbers, but still much too slow when p
# has hundreds of digits. That is why Diffie-Hellman is safe.

def discrete_log(g, h, p):
    m = integer_sqrt(p - 1) + 1

    # baby steps: table[g^j] = j
    table = {}

    value = 1

    for j in range(m):
        if value not in table:
            table[value] = j

        value = (value * g) % p

    # g^(-m): the inverse of g^m
    factor_per_step = findModInverse(fast_power(g, m, p), p)

    if factor_per_step is None:
        return None

    # giant steps
    gamma = h % p

    for i in range(m):
        # found a match: h * g^(-m*i) = g^j
        if gamma in table:
            return i * m + table[gamma]

        gamma = (gamma * factor_per_step) % p

    return None


# ------------------------------------------------------------
# ElGamal Public Key Cryptosystem
# ------------------------------------------------------------

# Setup: a prime p and a primitive root g (public).
# Bob picks a secret number a and publishes beta = g^a (mod p).
# Public key = (p, g, beta), private key = a.
#
# To send a message m (a number below p), Alice picks a fresh
# random k and sends the pair
#     c1 = g^k       c2 = m * beta^k       (mod p)
# To decrypt Bob calculates c1^a = g^(ka) = beta^k, which is the
# mask that Alice multiplied with, and divides it away:
#     m = c2 * (c1^a)^(-1)   (mod p)
# Because k is new every time, the same message gives a different
# ciphertext every time. p must be bigger than 255 so that at least
# one character fits in a block. Text is cut in blocks and every
# block becomes one number (see text_to_numbers above).

# Makes a key pair. Returns (a, beta): a is private, beta is public.

def elgamal_generate_keys(p, g):
    a = random.randint(2, p - 2)

    beta = fast_power(g, a, p)

    return a, beta


# Encrypts a text. Returns a list of pairs [c1, c2], one pair for
# each block.

def elgamal_encode(message, p, g, beta):
    numbers = text_to_numbers(message, p)

    if numbers is None:
        return None

    encrypted = []

    for number in numbers:
        # a new random k for every block
        k = random.randint(2, p - 2)

        c1 = fast_power(g, k, p)
        c2 = (number * fast_power(beta, k, p)) % p

        encrypted.append([c1, c2])

    return encrypted


# Decrypts the pairs with the private key a and gives back the text.

def elgamal_decode(encrypted, p, a):
    numbers = []

    for pair in encrypted:
        c1 = pair[0]
        c2 = pair[1]

        # c1^a = beta^k, the mask Alice used
        mask = fast_power(c1, a, p)

        # dividing by the mask = multiplying by its inverse
        number = (c2 * findModInverse(mask, p)) % p

        numbers.append(number)

    return numbers_to_text(numbers)
