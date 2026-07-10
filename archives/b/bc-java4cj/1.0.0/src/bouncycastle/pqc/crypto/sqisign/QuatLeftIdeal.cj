// QuatLeftIdeal.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.QuatLeftIdeal
// 模块: bouncycastle::pqc::crypto::sqisign

class QuatLeftIdeal {

    static public func copy(dst: QuatLeftIdeal, src: QuatLeftIdeal) {
    dst.parentOrder = src.parentOrder
    Ibz.copy(dst.norm, src.norm)
    Ibz.copy(dst.lattice.denom, src.lattice.denom)
    IbzMat.copy4x4(dst.lattice.basis, src.lattice.basis)
    }

    static public func norm(lideal: QuatLeftIdeal) {
    QuatLattice.index(lideal.norm, lideal.lattice, lideal.parentOrder)
    let tmp: Ibz = Ibz()
    let ok: Int64 = Ibz.sqrt(tmp, lideal.norm)
    if (ok != 1)        {
            throw new IllegalStateException("ideal norm: index is not a perfect square") {
    }
    Ibz.copy(lideal.norm, tmp)
    }

    static public func createPrincipal(lideal: QuatLeftIdeal, x: QuatAlg.Elem, order: QuatLattice, alg: QuatAlg) {
    let normN: Ibz = Ibz()
    let normD: Ibz = Ibz()
    QuatLattice.algElemMul(lideal.lattice, order, x, alg)
    QuatLattice.reduceDenom(lideal.lattice, lideal.lattice)
    QuatAlg.norm(normN, normD, x, alg)
    if (Ibz.isOne(normD) != 1)        {
            throw new IllegalStateException("createPrincipal: non-integral norm") {
    }
    Ibz.copy(lideal.norm, normN)
    lideal.parentOrder = order
    }

    static public func create(lideal: QuatLeftIdeal, x: QuatAlg.Elem, N: Ibz, order: QuatLattice, alg: QuatAlg) {
    if (QuatAlg.isZero(x) == 1)        {
            throw new IllegalArgumentException("create: zero generator") {
    }
    let ON: QuatLattice = QuatLattice()
    createPrincipal(lideal, x, order, alg)
    IbzMat.scalarMul4x4(ON.basis, N, order.basis)
    Ibz.copy(ON.denom, order.denom)
    QuatLattice.append(lideal.lattice, lideal.lattice, ON)
    lideal.parentOrder = order
    norm(lideal)
    }

    static public func mul(product: QuatLeftIdeal, lideal: QuatLeftIdeal, alpha: QuatAlg.Elem, alg: QuatAlg) {
    let normN: Ibz = Ibz()
    let normD: Ibz = Ibz()
    QuatLattice.algElemMul(product.lattice, lideal.lattice, alpha, alg)
    product.parentOrder = lideal.parentOrder
    QuatAlg.norm(normN, normD, alpha, alg)
    let prodNorm: Ibz = Ibz()
    Ibz.mul(prodNorm, lideal.norm, normN)
    if (Ibz.divides(prodNorm, normD) != 1)        {
            throw new IllegalStateException("mul: norm not divisible") {
    }
    let remainder: Ibz = Ibz()
    Ibz.div(product.norm, remainder, prodNorm, normD)
    }

    static public func add(sum: QuatLeftIdeal, i1: QuatLeftIdeal, i2: QuatLeftIdeal) {
    if (i1.parentOrder != i2.parentOrder)        {
            throw new IllegalArgumentException("add: parent orders differ") {
    }
    QuatLattice.append(sum.lattice, i1.lattice, i2.lattice)
    sum.parentOrder = i1.parentOrder
    norm(sum)
    }

    static public func inter(inter: QuatLeftIdeal, i1: QuatLeftIdeal, i2: QuatLeftIdeal) {
    if (i1.parentOrder != i2.parentOrder)        {
            throw new IllegalArgumentException("inter: parent orders differ") {
    }
    QuatLattice.intersect(inter.lattice, i1.lattice, i2.lattice)
    inter.parentOrder = i1.parentOrder
    norm(inter)
    }

    static public func inverseLatticeWithoutHnf(inv: QuatLattice, lideal: QuatLeftIdeal) {
    QuatLattice.conjugateWithoutHnf(inv, lideal.lattice)
    Ibz.mul(inv.denom, inv.denom, lideal.norm)
    }

    static public func rightTransporter(trans: QuatLattice, lideal1: QuatLeftIdeal, lideal2: QuatLeftIdeal, alg: QuatAlg) {
    let inv: QuatLattice = QuatLattice()
    inverseLatticeWithoutHnf(inv, lideal1)
    QuatLattice.mul(trans, inv, lideal2.lattice, alg)
    }

    static public func rightOrder(order: QuatLattice, lideal: QuatLeftIdeal, alg: QuatAlg) {
    rightTransporter(order, lideal, lideal, alg)
    }

    static public func classGram(G: Array<Array<Ibz>>, lideal: QuatLeftIdeal, alg: QuatAlg) {
    QuatLattice.gram(G, lideal.lattice, alg)
    let divisor: Ibz = Ibz()
    let remainder: Ibz = Ibz()
    Ibz.mul(divisor, lideal.lattice.denom, lideal.lattice.denom)
    Ibz.mul(divisor, divisor, lideal.norm)
    for (i in 0..4) {
        for (j in 0..= i) {
            Ibz.div(G[i][j], remainder, G[i][j], divisor)
            if (Ibz.isZero(remainder) != 1)                {
                    throw new IllegalStateException("classGram: division remainder non-zero") {
            }
        }
    }
    for (i in 0..4) {
        for (j in 0..= i - 1) {
            Ibz.copy(G[j][i], G[i][j])
        }
    }
    }

    static public func conjugateWithoutHnf(conj: QuatLeftIdeal, newParentOrder: QuatLattice, lideal: QuatLeftIdeal, alg: QuatAlg) {
    rightOrder(newParentOrder, lideal, alg)
    QuatLattice.conjugateWithoutHnf(conj.lattice, lideal.lattice)
    conj.parentOrder = newParentOrder
    Ibz.copy(conj.norm, lideal.norm)
    }

    static public func generator(gen: QuatAlg.Elem, lideal: QuatLeftIdeal, alg: QuatAlg): Int64 {
    let normInt: Ibz = Ibz()
    let normDenom: Ibz = Ibz()
    let gcd: Ibz = Ibz()
    let r: Ibz = Ibz()
    let q: Ibz = Ibz()
    let vec: Array<Ibz> = IbzVec.init4()
    let intNorm: Int64 = 0
    while (true)        {
            intNorm++;
            for (int a = -intNorm; a <= intNorm; a++)
            {
                for (int b = -intNorm + abs(a); b <= intNorm - abs(a); b++)
                {
                    for (int c = -intNorm + abs(a) + abs(b); c <= intNorm - abs(a) - abs(b); c++)
                    {
                        int d = intNorm - abs(a) - abs(b) - abs(c);
                        IbzVec.set4(vec, a, b, c, d);
                        IbzVec.content4(gcd, vec);
                        if (Ibz.isOne(gcd) != 1)
                        {
                            continue;
                        }
                        IbzMat.eval4x4(gen.coord, lideal.lattice.basis, vec);
                        Ibz.copy(gen.denom, lideal.lattice.denom);
                        QuatAlg.norm(normInt, normDenom, gen, alg);
                        if (Ibz.isOne(normDenom) != 1)
                        {
                            continue;
                        }
                        Ibz.div(q, r, normInt, lideal.norm);
                        if (Ibz.isZero(r) != 1)
                        {
                            continue;
                        }
                        Ibz.gcd(gcd, lideal.norm, q);
                        if (Ibz.cmp(gcd, Ibz.ONE) == 0)
                        {
                            return 1;
                        }
                    }
                }
            }

            // Defensive cap to avoid runaway search in pathological inputs.
            if (intNorm > 40) {
        return 0
        }
    }
    }

}