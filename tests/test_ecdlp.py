import random
from math import isqrt
from crypto.ecdlp import find_toy_curve, bsgs, pollard_rho, brute_force, count_points


def test_count_points_small():
    # y^2 = x^3 + 2x + 3 sur F_97 : 5 points de plus que la borne de Hasse minimale ; on vérifie Hasse
    N = count_points(97, 2, 3)
    assert abs(N - (97 + 1)) <= 2 * isqrt(97) + 1
    assert N == 100


def test_toy_curve_structure():
    c = find_toy_curve(14, seed=1)
    assert c.is_on_curve(c.G)
    assert (c.n * c.G).is_infinity and not c.G.is_infinity
    from crypto.modarith import is_probable_prime
    assert is_probable_prime(c.n)
    assert c.n * c.h == count_points(c.p, c.a, c.b)


def test_discrete_log_algorithms_agree():
    c = find_toy_curve(14, seed=2)
    rng = random.Random(0)
    for _ in range(5):
        k = rng.randrange(1, c.n)
        Q = k * c.G
        assert brute_force(c, c.G, Q, c.n)[0] == k
        assert bsgs(c, c.G, Q, c.n)[0] == k
        kr, _ = pollard_rho(c, c.G, Q, c.n, seed=rng.randrange(10**6))
        assert kr is not None and kr * c.G == Q


def test_cost_is_about_sqrt_n():
    c = find_toy_curve(18, seed=3)
    k = c.n // 3 + 12345
    Q = k * c.G
    _, steps_bsgs = bsgs(c, c.G, Q, c.n)
    _, steps_rho = pollard_rho(c, c.G, Q, c.n, seed=1)
    assert steps_bsgs <= 3 * isqrt(c.n)          # ~ sqrt(n)
    assert steps_rho <= 60 * isqrt(c.n)          # Floyd compte 3 opérations par itération
