// Cornacchia.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Cornacchia
// 模块: bouncycastle::pqc::crypto::sqisign

class Cornacchia {

    static public func cornacchiaPrime(x: Ibz, y: Ibz, n: Ibz, p: Ibz): Int64 {
    // Special case p == 2
    e p == 2        if (Ibz.cmp(p, Ibz.TWO) == 0)        {
            if (Ibz.isOne(n) == 1)
            {
                Ibz[x] = 1;
                Ibz[y] = 1;
                return 1;
            }
            return 0;
        }
    // Special case p == n
    se p == n        if (Ibz.cmp(p, n) == 0)        {
            Ibz[x] = 0;
            Ibz[y] = 1;
            return 1;
        }
    // p and n must be coprime
    e coprime        Ibz g = new Ibz()
    Ibz.gcd(g, p, n)
    if (Ibz.isOne(g) != 1) {
        return 0
    }
    // r2 = sqrt(-n) mod p
    -n) mod p        Ibz negN = new Ibz();        Ibz.neg(negN, n);        Ibz r2 = new Ibz();        if (Ibz.sqrtModP(r2, negN, p) != 1)        {
            return 0;
        }
    // Euclidean loop: maintain (r2, r1) and stop when r0² < p.
    // C variables: r0 (current quotient stage), r1, r2 (working values),
    // a (scratch quotient), prod (r0² accumulator).
    r0² < p.values),ulator).        Ibz r0 = new Ibz();        Ibz r1 = new Ibz();        Ibz a = new Ibz();        Ibz prod = new Ibz();        Ibz.copy(prod, p);        Ibz.copy(r1, p);        Ibz.copy(r0, p);        while (Ibz.cmp(prod, p) >= 0)        {
            Ibz.div(a, r0, r2, r1);
            Ibz.mul(prod, r0, r0);
            Ibz.copy(r2, r1);
            Ibz.copy(r1, r0);
        }
    // Verify: (p - r0²) divisible by n, and (p - r0²)/n is a perfect square.
    t square.        Ibz diff = new Ibz();        Ibz.sub(diff, p, prod);        Ibz scratch = new Ibz();        Ibz.div(a, scratch, diff, n);  // a = (p - r0²) / n if exact; scratch = remainder        if (Ibz.isZero(scratch) != 1)        {
            return 0;
        }
    if (Ibz.sqrt(y, a) != 1) {
        return 0
    }
    // Final sanity check: x² + n·y² == p
    (if(Ibz.copy(x, r0);n·y² == p        Ibz check = new Ibz();        Ibz.mul(check, y, y);        Ibz.mul(check, check, n);        Ibz.append(check, check, prod);        return Ibz.cmp(check, p) == 0) { 1 } else { 0 })
    }

}