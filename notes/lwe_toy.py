# 玩具版 LWE：b = A·s + e (mod q)
# 无噪声 → 消元法直接解出 s；加小噪声 → 消元法失效，只能暴力枚举
# 这里 4 个未知数、q=97；ML-KEM-768 是 768 个未知数、q=3329
import math
import random
from itertools import product

q, n = 97, 4
random.seed(1)
A = [[random.randrange(q) for _ in range(n)] for _ in range(n)]
s = [random.randint(-2, 2) for _ in range(n)]  # 秘密，系数在 -2..2
e = [random.randint(-2, 2) for _ in range(n)]  # 噪声，系数在 -2..2


def center(x):
    """0..q-1 换成 -48..48，方便看大小"""
    return (x + q // 2) % q - q // 2


def mat_vec(A, x):
    return [sum(a * v for a, v in zip(row, x)) % q for row in A]


def solve_mod(A, b):
    """模 q 高斯消元，解 A·x = b"""
    M = [row[:] + [v] for row, v in zip(A, b)]
    for c in range(n):
        p = next(r for r in range(c, n) if M[r][c])
        M[c], M[p] = M[p], M[c]
        inv = pow(M[c][c], -1, q)
        M[c] = [x * inv % q for x in M[c]]
        for r in range(n):
            if r != c and M[r][c]:
                f = M[r][c]
                M[r] = [(x - f * y) % q for x, y in zip(M[r], M[c])]
    return [center(M[i][n]) for i in range(n)]


b_clean = mat_vec(A, s)
b_noisy = [(x + y) % q for x, y in zip(b_clean, e)]

print("真实秘密 s:       ", s)
print("无噪声，消元解出: ", solve_mod(A, b_clean))
print("噪声 e:           ", e)
print("有噪声，消元解出: ", solve_mod(A, b_noisy))

hits = [list(c) for c in product(range(-2, 3), repeat=n)
        if all(abs(center(x - y)) <= 2 for x, y in zip(b_noisy, mat_vec(A, c)))]
print(f"暴力枚举 5^{n} = {5**n} 种，找到:", hits)
print(f"ML-KEM-768 要枚举 5^768 ≈ 2^{round(768 * math.log2(5))} 种")
