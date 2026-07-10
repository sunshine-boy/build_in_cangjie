// Ed448.cj — 自动翻译
// 源: org.bouncycastle.math.ec.rfc8032.Ed448
// 模块: bouncycastle::math::ec::rfc8032

use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::math::ec::rfc7748::X448
use bouncycastle::math::ec::rfc7748::X448Field
use bouncycastle::math::raw::Nat
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::security

class Ed448 {

    static public func calculateS(r: Array<Int8>, k: Array<Int8>, s: Array<Int8>): Array<Int8> {
    let t: Array<Int64> = Array<Int64>(SCALAR_INTS * 2)
    Scalar448.decode(r, t)
    let u: Array<Int64> = Array<Int64>(SCALAR_INTS)
    Scalar448.decode(k, u)
    let v: Array<Int64> = Array<Int64>(SCALAR_INTS)
    Scalar448.decode(s, v)
    Nat.mulAddTo(SCALAR_INTS, u, v, t)
    let result: Array<Int8> = Array<Int8>(XOF_SIZE)
    Codec.encode32(t, 0, t.size, result, 0)
    return Scalar448.reduce912(result)
    }

    static public func checkContextVar(ctx: Array<Int8>): Bool {
    return ctx != null && ctx.size < 256
    }

    static public func checkPoint(p: PointAffine): Int64 {
    let t: Array<Int64> = F.create()
    let u: Array<Int64> = F.create()
    let v: Array<Int64> = F.create()
    F.sqr(p.x, u)
    F.sqr(p.y, v)
    F.mul(u, v, t)
    F.append(u, v, u)
    F.mul(t, C_d, t)
    F.subOne(t)
    F.append(t, u, t)
    F.normalize(t)
    F.normalize(v)
    return F.isZero(t) & ~F.isZero(v)
    }

    static public func checkPointFullVar(p: Array<Int8>): Bool {
    if ((p[POINT_BYTES - 1] & 0x7F) != 0x00) {
        return false
    }
    let y13: Int64 = Codec.decode32(p, 52)
    let t0: Int64 = y13
    let t1: Int64 = y13 ^ P[13]
    var i = COORD_INTS - 2
    while (i > 0) {
        let yi: Int64 = Codec.decode32(p, i * 4)
        // Reject non-canonical encodings (i.e. >= P)
        s (i.e. >= P)            if (t1 == 0 && Integers.compareUnsigned(yi, P[i]) > 0)                return false
        t0 |= yi
        t1 |= yi ^ P[i]
        --i
    }
    let y0: Int64 = Codec.decode32(p, 0)
    // Reject 0 and 1
    t 0 and 1        if (t0 == 0 && Integers.compareUnsigned(y0, 1) <= 0)            return false
    // Reject P - 1 and non-canonical encodings (i.e. >= P)
    .e. >= P)        if (t1 == 0 && Integers.compareUnsigned(y0, P[0] - 1) >= 0)            return false;        return true
    }

    static public func checkPointOrderVar(p: PointAffine): Bool {
    let r: PointProjective = PointProjective()
    scalarMultOrderVar(p, r)
    return normalizeToNeutralElementVar(r)
    }

    static public func checkPointVar(p: Array<Int8>): Bool {
    if ((p[POINT_BYTES - 1] & 0x7F) != 0x00) {
        return false
    }
    if (Codec.decode32(p, 52) != P[13]) {
        return true
    }
    let t: Array<Int64> = Array<Int64>(COORD_INTS)
    Codec.decode32(p, 0, t, 0, COORD_INTS)
    return !Nat.gte(COORD_INTS, t, P)
    }

    static public func copy(buf: Array<Int8>, off: Int64, len: Int64): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(len)
    Array::copyOf(buf,  len)
    return result
    }

    static public func createPrehash(): Xof {
    return createXof()
    }

    static public func createXof(): Xof {
    return SHAKEDigest(256)
    }

    static public func decodePointVar(p: Array<Int8>, negate: Bool, r: PointAffine): Bool {
    let x_0: Int64 = (p[POINT_BYTES - 1] & 0x80) >>> 7
    F.decode448(p, r.y)
    let u: Array<Int64> = F.create()
    let v: Array<Int64> = F.create()
    F.sqr(r.y, u)
    F.mul(u, C_d, v)
    F.negate(u, u)
    F.addOne(u)
    F.addOne(v)
    if (!F.sqrtRatioVar(u, v, r.x)) {
        return false
    }
    F.normalize(r.x)
    if (x_0 == 1 && F.isZeroVar(r.x)) {
        return false
    }
    if (negate ^ (x_0 != (r.x[0] & 1)))        {
            F.negate(r.x, r.x);
            F.normalize(r.x) {
    }
    return true
    }

    static public func dom4(d: Xof, phflag: Int8, ctx: Array<Int8>) {
    //        assert ctx != null;
    let n: Int64 = DOM4_PREFIX.size
    let t: Array<Int8> = Array<Int8>(n + 2 + ctx.size)
    Array::copyOf(DOM4_PREFIX,  n)
    t[n] = phflag
    t[n + 1] = (byte)ctx.size
    Array::copyOf(ctx,  ctx.size)
    d.update(t, 0, t.size)
    }

    static public func encodePoint(p: PointAffine, r: Array<Int8>, rOff: Int64) {
    F.encode(p.y, r, rOff)
    r[rOff + POINT_BYTES - 1] = (byte)((p.x[0] & 1) << 7)
    }

    static public func encodePublicPoint(publicPoint: PublicPoint, pk: Array<Int8>, pkOff: Int64) {
    if (publicPoint == null)        {
            throw new NullPointerException("'publicPoint' cannot be null") {
    }
    Arrays.validateSegment(pk, pkOff, PUBLIC_KEY_SIZE)
    F.encode(publicPoint.data, F.SIZE, pk, pkOff)
    pk[pkOff + POINT_BYTES - 1] = (byte)((publicPoint.data[0] & 1) << 7)
    }

    static public func encodeResult(p: PointProjective, r: Array<Int8>, rOff: Int64): Int64 {
    let q: PointAffine = PointAffine()
    normalizeToAffine(p, q)
    let result: Int64 = checkPoint(q)
    encodePoint(q, r, rOff)
    return result
    }

    static public func expandPrivateKey(d: Xof, sk: Array<Int8>, skOff: Int64, h: Array<Int8>, hOff: Int64) {
    d.update(sk, skOff, SECRET_KEY_SIZE)
    d.doFinal(h, hOff, XOF_SIZE)
    }

    static public func exportPoint(p: PointAffine): PublicPoint {
    let data: Array<Int64> = Array<Int64>(F.SIZE * 2)
    F.copy(p.x, 0, data, 0)
    F.copy(p.y, 0, data, F.SIZE)
    return PublicPoint(data)
    }

    static public func generatePrivateKey(random: SecureRandom, k: Array<Int8>) {
    if (random == null)        {
            throw new NullPointerException("'random' cannot be null") {
    }
    if (k == null)        {
            throw new NullPointerException("'k' cannot be null") {
    }
    if (k.size != SECRET_KEY_SIZE)        {
            throw new IllegalArgumentException("k") {
    }
    random.nextBytes(k)
    }

    static public func generatePublicKey(sk: Array<Int8>, skOff: Int64, pk: Array<Int8>, pkOff: Int64) {
    Arrays.validateSegment(sk, skOff, SECRET_KEY_SIZE)
    Arrays.validateSegment(pk, pkOff, PUBLIC_KEY_SIZE)
    let h: Array<Int8> = Array<Int8>(XOF_SIZE)
    expandPrivateKey(createXof(), sk, skOff, h, 0)
    let s: Array<Int8> = Array<Int8>(SCALAR_BYTES)
    pruneScalar(h, 0, s)
    scalarMultBaseEncoded(s, pk, pkOff)
    }

    static public func generatePublicPoint(h: Array<Int8>, hOff: Int64): PublicPoint {
    let s: Array<Int8> = Array<Int8>(SCALAR_BYTES)
    pruneScalar(h, hOff, s)
    let p: PointProjective = PointProjective()
    scalarMultBase(s, p)
    let q: PointAffine = PointAffine()
    normalizeToAffine(p, q)
    if (0 == checkPoint(q))        {
            throw new IllegalStateException() {
    }
    return exportPoint(q)
    }

    static public func getWindow4(x: Array<Int64>, n: Int64): Int64 {
    let w: Int64 = n >>> 3, b = (n & 7) << 2
    return (x[w] >>> b) & 15
    }

    static public func implSign(d: Xof, h: Array<Int8>, s: Array<Int8>, pk: Array<Int8>, pkOff: Int64, ctx: Array<Int8>, phflag: Int8, m: Array<Int8>, mOff: Int64, mLen: Int64, sig: Array<Int8>, sigOff: Int64) {
    dom4(d, phflag, ctx)
    d.update(h, SCALAR_BYTES, SCALAR_BYTES)
    d.update(m, mOff, mLen)
    d.doFinal(h, 0, h.size)
    let r: Array<Int8> = Scalar448.reduce912(h)
    let R: Array<Int8> = Array<Int8>(POINT_BYTES)
    scalarMultBaseEncoded(r, R, 0)
    dom4(d, phflag, ctx)
    d.update(R, 0, POINT_BYTES)
    d.update(pk, pkOff, POINT_BYTES)
    d.update(m, mOff, mLen)
    d.doFinal(h, 0, h.size)
    let k: Array<Int8> = Scalar448.reduce912(h)
    let S: Array<Int8> = calculateS(r, k, s)
    Array::copyOf(R,  POINT_BYTES)
    Array::copyOf(S,  SCALAR_BYTES)
    }

    static public func implVerify(sig: Array<Int8>, sigOff: Int64, pk: Array<Int8>, pkOff: Int64, ctx: Array<Int8>, phflag: Int8, m: Array<Int8>, mOff: Int64, mLen: Int64): Bool {
    if (!checkContextVar(ctx))        {
            throw new IllegalArgumentException("ctx") {
    }
    let R: Array<Int8> = copy(sig, sigOff, POINT_BYTES)
    let S: Array<Int8> = copy(sig, sigOff + POINT_BYTES, SCALAR_BYTES)
    let A: Array<Int8> = copy(pk, pkOff, PUBLIC_KEY_SIZE)
    if (!checkPointVar(R)) {
        return false
    }
    let nS: Array<Int64> = Array<Int64>(SCALAR_INTS)
    if (!Scalar448.checkVar(S, nS)) {
        return false
    }
    if (!checkPointFullVar(A)) {
        return false
    }
    let pR: PointAffine = PointAffine()
    if (!decodePointVar(R, true, pR)) {
        return false
    }
    let pA: PointAffine = PointAffine()
    if (!decodePointVar(A, true, pA)) {
        return false
    }
    let d: Xof = createXof()
    let h: Array<Int8> = Array<Int8>(XOF_SIZE)
    dom4(d, phflag, ctx)
    d.update(R, 0, POINT_BYTES)
    d.update(A, 0, POINT_BYTES)
    d.update(m, mOff, mLen)
    d.doFinal(h, 0, h.size)
    let k: Array<Int8> = Scalar448.reduce912(h)
    let nA: Array<Int64> = Array<Int64>(SCALAR_INTS)
    Scalar448.decode(k, nA)
    let v0: Array<Int64> = Array<Int64>(8)
    let v1: Array<Int64> = Array<Int64>(8)
    if (!Scalar448.reduceBasisVar(nA, v0, v1))        {
            throw new IllegalStateException() {
    }
    Scalar448.multiply225Var(nS, v1, nS)
    let pZ: PointProjective = PointProjective()
    scalarMultStraus225Var(nS, v0, pA, v1, pR, pZ)
    return normalizeToNeutralElementVar(pZ)
    }

    static public func invertZs(points: Array<PointProjective>) {
    let count: Int64 = points.size
    let cs: Array<Int64> = F.createTable(count)
    let u: Array<Int64> = F.create()
    F.copy(points[0].z, 0, u, 0)
    F.copy(u, 0, cs, 0)
    let i: Int64 = 0
    while (++i < count)        {
            F.mul(u, points[i].z, u);
            F.copy(u, 0, cs, i * F.SIZE) {
    }
    F.invVar(u, u)
    --i
    let t: Array<Int64> = F.create()
    while (i > 0)        {
            int j = i--;
            F.copy(cs, i * F.SIZE, t, 0);
            F.mul(t, u, t);
            F.mul(u, points[j].z, u);
            F.copy(t, 0, points[j].z, 0) {
    }
    F.copy(u, 0, points[0].z, 0)
    }

    static public func normalizeToAffine(p: PointProjective, r: PointAffine) {
    F.inv(p.z, r.y)
    F.mul(r.y, p.x, r.x)
    F.mul(r.y, p.y, r.y)
    F.normalize(r.x)
    F.normalize(r.y)
    }

    static public func normalizeToNeutralElementVar(p: PointProjective): Bool {
    F.normalize(p.x)
    F.normalize(p.y)
    F.normalize(p.z)
    return F.isZeroVar(p.x) && !F.isZeroVar(p.y) && F.areEqualVar(p.y, p.z)
    }

    static public func pointAdd(p: PointAffine, r: PointProjective, t: PointTemp) {
    let b: Array<Int64> = t.r1
    let c: Array<Int64> = t.r2
    let d: Array<Int64> = t.r3
    let e: Array<Int64> = t.r4
    let f: Array<Int64> = t.r5
    let g: Array<Int64> = t.r6
    let h: Array<Int64> = t.r7
    F.sqr(r.z, b)
    F.mul(p.x, r.x, c)
    F.mul(p.y, r.y, d)
    F.mul(c, d, e)
    F.mul(e, C_d, e)
    //        F.apm(b, e, f, g);
    F.append(b, e, f)
    F.sub(b, e, g)
    F.append(p.y, p.x, h)
    F.append(r.y, r.x, e)
    F.mul(h, e, h)
    //        F.apm(d, c, b, e);
    F.append(d, c, b)
    F.sub(d, c, e)
    F.carry(b)
    F.sub(h, b, h)
    F.mul(h, r.z, h)
    F.mul(e, r.z, e)
    F.mul(f, h, r.x)
    F.mul(e, g, r.y)
    F.mul(f, g, r.z)
    }

    static public func pointAddVar(negate: Bool, p: PointAffine, r: PointProjective, t: PointTemp) {
    let b: Array<Int64> = t.r1
    let c: Array<Int64> = t.r2
    let d: Array<Int64> = t.r3
    let e: Array<Int64> = t.r4
    let f: Array<Int64> = t.r5
    let g: Array<Int64> = t.r6
    let h: Array<Int64> = t.r7
    int[] nb, ne, nf, ng
    if (negate)        {
            nb = e; ne = b; nf = g; ng = f;
            F.sub(p.y, p.x, h) {
    }
    else        {
            nb = b; ne = e; nf = f; ng = g;
            F.append(p.y, p.x, h);
        }
    F.sqr(r.z, b)
    F.mul(p.x, r.x, c)
    F.mul(p.y, r.y, d)
    F.mul(c, d, e)
    F.mul(e, C_d, e)
    //        F.apm(b, e, nf, ng);
    F.append(b, e, nf)
    F.sub(b, e, ng)
    F.append(r.y, r.x, e)
    F.mul(h, e, h)
    //        F.apm(d, c, nb, e);
    F.append(d, c, nb)
    F.sub(d, c, ne)
    F.carry(nb)
    F.sub(h, b, h)
    F.mul(h, r.z, h)
    F.mul(e, r.z, e)
    F.mul(f, h, r.x)
    F.mul(e, g, r.y)
    F.mul(f, g, r.z)
    }

    static public func pointCopy(p: PointAffine, r: PointProjective) {
    F.copy(p.x, 0, r.x, 0)
    F.copy(p.y, 0, r.y, 0)
    F.one(r.z)
    }

    static public func pointDouble(r: PointProjective, t: PointTemp) {
    let b: Array<Int64> = t.r1
    let c: Array<Int64> = t.r2
    let d: Array<Int64> = t.r3
    let e: Array<Int64> = t.r4
    let h: Array<Int64> = t.r7
    let j: Array<Int64> = t.r0
    F.append(r.x, r.y, b)
    F.sqr(b, b)
    F.sqr(r.x, c)
    F.sqr(r.y, d)
    F.append(c, d, e)
    F.carry(e)
    F.sqr(r.z, h)
    F.append(h, h, h)
    F.carry(h)
    F.sub(e, h, j)
    F.sub(b, e, b)
    F.sub(c, d, c)
    F.mul(b, j, r.x)
    F.mul(e, c, r.y)
    F.mul(e, j, r.z)
    }

    static public func pointLookup(block: Int64, index: Int64, p: PointAffine) {
    //        assert 0 <= block && block < PRECOMP_BLOCKS;
    //        assert 0 <= index && index < PRECOMP_POINTS;
    let off: Int64 = block * PRECOMP_POINTS * 2 * F.SIZE
    for (i in 0..PRECOMP_POINTS) {
        let cond: Int64 = ((i ^ index) - 1) >> 31
        F.cmov(cond, PRECOMP_BASE_COMB, off, p.x, 0)
        off += F.SIZE
        F.cmov(cond, PRECOMP_BASE_COMB, off, p.y, 0)
        off += F.SIZE
    }
    }

    static public func pointLookup15(table: Array<Int64>, r: PointProjective) {
    let off: Int64 = F.SIZE * 3 * 7
    F.copy(table, off, r.x, 0)
    off += F.SIZE
    F.copy(table, off, r.y, 0)
    off += F.SIZE
    F.copy(table, off, r.z, 0)
    }

    static public func pointPrecompute(p: PointProjective, count: Int64, t: PointTemp): Array<Int64> {
    //        assert count > 0;
    let q: PointProjective = PointProjective()
    pointCopy(p, q)
    let d: PointProjective = PointProjective()
    pointCopy(p, d)
    pointDouble(d, t)
    let table: Array<Int64> = F.createTable(count * 3)
    let off: Int64 = 0
    let i: Int64 = 0
    while ()        {
            F.copy(q.x, 0, table, off)) {
        off += F.SIZE
        F.copy(q.z, 0, table, off)
        off += F.SIZE
        if (++i == count) {
            break
        }
        pointAdd(d, q, t)
        off += F.SIZE;
            F.copy(q.y, 0, table, off
    }
    return table
    }

    static public func pointSetNeutral(p: PointProjective) {
    F.zero(p.x)
    F.one(p.y)
    F.one(p.z)
    }

    static public func precompute() {
    synchronized (PRECOMP_LOCK)        {
            if (PRECOMP_BASE_COMB != null)
            {
                return;
            }

//            assert PRECOMP_RANGE > 448;
//            assert PRECOMP_RANGE < 480;

            int wnafPoints = 1 << (WNAF_WIDTH_BASE - 2);
            int combPoints = PRECOMP_BLOCKS * PRECOMP_POINTS;
            int totalPoints = wnafPoints * 2 + combPoints;

            PointProjective[] points = new PointProjective[totalPoints];
            PointTemp t = new PointTemp();

            PointAffine B = new PointAffine();
            F.copy(B_x, 0, B.x, 0);
            F.copy(B_y, 0, B.y, 0);

            pointPrecompute(B, points, 0, wnafPoints, t);

            PointAffine B225 = new PointAffine();
            F.copy(B225_x, 0, B225.x, 0);
            F.copy(B225_y, 0, B225.y, 0);

            pointPrecompute(B225, points, wnafPoints, wnafPoints, t);

            PointProjective p = new PointProjective();
            pointCopy(B, p);

            int pointsIndex = wnafPoints * 2;
            PointProjective[] toothPowers = new PointProjective[PRECOMP_TEETH];
            for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth)
            {
                toothPowers[tooth] = new PointProjective();
            }

            for (int block = 0; block < PRECOMP_BLOCKS; ++block)
            {
                PointProjective sum = new PointProjective();

                for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth)
                {
                    if (tooth == 0)
                    {
                        pointCopy(p, sum);
                    }
                    else
                    {
                        pointAdd(p, sum, t);
                    }

                    pointDouble(p, t);
                    pointCopy(p, toothPowers[tooth]);

                    if (block + tooth != PRECOMP_BLOCKS + PRECOMP_TEETH - 2)
                    {
                        for (int spacing = 1; spacing < PRECOMP_SPACING; ++spacing)
                        {
                            pointDouble(p, t);
                        }
                    }
                }

                F.negate(sum.x, sum.x);

                points[pointsIndex++] = sum;

                for (int tooth = 0; tooth < (PRECOMP_TEETH - 1); ++tooth)
                {
                    int size = 1 << tooth;
                    for (int j = 0; j < size; ++j, ++pointsIndex)
                    {
                        points[pointsIndex] = new PointProjective();
                        pointCopy(points[pointsIndex - size], points[pointsIndex]);
                        pointAdd(toothPowers[tooth], points[pointsIndex], t);
                    }
                }
            }
//            assert pointsIndex == totalPoints;

            invertZs(points);

            PRECOMP_BASE_WNAF = new PointAffine[wnafPoints];
            for (int i = 0; i < wnafPoints; ++i)
            {
                PointProjective q = points[i];
                PointAffine r = new PointAffine();

                F.mul(q.x, q.z, r.x);       F.normalize(r.x);
                F.mul(q.y, q.z, r.y);       F.normalize(r.y);

                PRECOMP_BASE_WNAF[i] = r;
            }

            PRECOMP_BASE225_WNAF = new PointAffine[wnafPoints];
            for (int i = 0; i < wnafPoints; ++i)
            {
                PointProjective q = points[wnafPoints + i];
                PointAffine r = new PointAffine();

                F.mul(q.x, q.z, r.x);       F.normalize(r.x);
                F.mul(q.y, q.z, r.y);       F.normalize(r.y);

                PRECOMP_BASE225_WNAF[i] = r;
            }

            PRECOMP_BASE_COMB = F.createTable(combPoints * 2);
            int off = 0;
            for (int i = wnafPoints * 2; i < totalPoints; ++i)
            {
                PointProjective q = points[i];

                F.mul(q.x, q.z, q.x);       F.normalize(q.x);
                F.mul(q.y, q.z, q.y);       F.normalize(q.y);

                F.copy(q.x, 0, PRECOMP_BASE_COMB, off);     off += F.SIZE;
                F.copy(q.y, 0, PRECOMP_BASE_COMB, off);     off += F.SIZE;
            }
//            assert off == PRECOMP_BASE_COMB.size;
        }
    }

    static public func pruneScalar(n: Array<Int8>, nOff: Int64, r: Array<Int8>) {
    Array::copyOf(n,  SCALAR_BYTES - 1)
    r[0               ] &= 0xFC
    r[SCALAR_BYTES - 2] |= 0x80
    r[SCALAR_BYTES - 1]  = 0x00
    }

    static public func scalarMult(k: Array<Int8>, p: PointProjective, r: PointProjective) {
    let n: Array<Int64> = Array<Int64>(SCALAR_INTS + 1)
    Scalar448.decode(k, n)
    Scalar448.toSignedDigits(449, n, n)
    // NOTE: Bit 448 is handled explicitly by an initial addition
    //        assert n[SCALAR_INTS] == 1;
    addition        PointProjective q = new PointProjective()
    let t: PointTemp = PointTemp()
    let table: Array<Int64> = pointPrecompute(p, 8, t)
    // Replace first 4 doublings (2^4 * P) with 1 addition (P + 15 * P)
    + 15 * P)        pointLookup15(table, r);        pointAdd(p, r, t);        int w = 111;        for (
    )        {
            pointLookup(n, w, table, q);
            pointAdd(q, r, t);

            if (--w < 0)
            {
                break;
            }

            for (int i = 0; i < 4; ++i)
            {
                pointDouble(r, t);
            }
        }
    }

    static public func scalarMultBase(k: Array<Int8>, r: PointProjective) {
    // Equivalent (but much slower)
    //        PointProjective p = new PointProjective();
    //        F.copy(B_x, 0, p.x, 0);
    //        F.copy(B_y, 0, p.y, 0);
    //        F.one(p.z);
    //        scalarMult(k, p, r);
    slower)        precompute();        int[] n = new int[SCALAR_INTS + 1];        Scalar448.decode(k, n);        Scalar448.toSignedDigits(PRECOMP_RANGE, n, n);        PointAffine p = new PointAffine();        PointTemp t = new PointTemp();        pointSetNeutral(r);        int cOff = PRECOMP_SPACING - 1;        for (
    )        {
            int tPos = cOff;

            for (int block = 0; block < PRECOMP_BLOCKS; ++block)
            {
                int w = 0;
                for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth)
                {
                    int tBit = n[tPos >>> 5] >>> (tPos & 0x1F);
                    w &= ~(1 << tooth);
                    w ^= (tBit << tooth);
                    tPos += PRECOMP_SPACING;
                }

                int sign = (w >>> (PRECOMP_TEETH - 1)) & 1;
                int abs = (w ^ -sign) & PRECOMP_MASK;

//                assert sign == 0 || sign == 1;
//                assert 0 <= abs && abs < PRECOMP_POINTS;

                pointLookup(block, abs, p);

                F.cnegate(sign, p.x);

                pointAdd(p, r, t);
            }

            if (--cOff < 0)
            {
                break;
            }

            pointDouble(r, t);
        }
    }

    static public func scalarMultBaseEncoded(k: Array<Int8>, r: Array<Int8>, rOff: Int64) {
    let p: PointProjective = PointProjective()
    scalarMultBase(k, p)
    if (0 == encodeResult(p, r, rOff))        {
            throw new IllegalStateException() {
    }
    }

    static public func scalarMultBaseXY(friend: X448.Friend, k: Array<Int8>, kOff: Int64, x: Array<Int64>, y: Array<Int64>) {
    if (null == friend)        {
            throw new NullPointerException("This method is only for use by X448") {
    }
    Arrays.validateSegment(k, kOff, X448.SCALAR_SIZE)
    if (x == null)        {
            throw new NullPointerException("'x' cannot be null") {
    }
    if (x.size != F.SIZE)        {
            throw new IllegalArgumentException("x") {
    }
    if (y == null)        {
            throw new NullPointerException("'y' cannot be null") {
    }
    if (y.size != F.SIZE)        {
            throw new IllegalArgumentException("y") {
    }
    let n: Array<Int8> = Array<Int8>(SCALAR_BYTES)
    pruneScalar(k, kOff, n)
    let p: PointProjective = PointProjective()
    scalarMultBase(n, p)
    if (0 == checkPoint(p))        {
            throw new IllegalStateException() {
    }
    F.copy(p.x, 0, x, 0)
    F.copy(p.y, 0, y, 0)
    }

    static public func scalarMultOrderVar(p: PointAffine, r: PointProjective) {
    let ws_p: Array<Int8> = Array<Int8>(447)
    // NOTE: WNAF_WIDTH_225 because of the special structure of the order
    he order         Scalar448.getOrderWnafVar(WNAF_WIDTH_225, ws_p)
    let count: Int64 = 1 << (WNAF_WIDTH_225 - 2)
    let tp: Array<PointProjective> = Array<PointProjective>(count)
    let t: PointTemp = PointTemp()
    pointPrecompute(p, tp, 0, count, t)
    pointSetNeutral(r)
    var bit = 446
    while (;)        {
            int wp = ws_p[bit]) {
        let index: Int64 = (wp >> 1) ^ (wp >> 31)
        pointAddVar(wp < 0, tp[index], r, t)
        }

            if (--bit < 0)
            {                break
        }

            pointDouble(r, t)
        if (wp != 0
    }
    }

    static public func scalarMultStraus225Var(nb: Array<Int64>, np: Array<Int64>, p: PointAffine, nq: Array<Int64>, q: PointAffine, r: PointProjective) {
    //        assert nb.length == SCALAR_INTS;
    //        assert nb[SCALAR_INTS - 1] >>> 30 == 0;
    //        assert np.length == 8;
    //        assert np[7] >> 31 == np[7];
    //        assert nq.length == 8;
    //        assert nq[7] >> 31 == nq[7];
    precompute()
    let ws_b: Array<Int8> = Array<Int8>(450)
    let ws_p: Array<Int8> = Array<Int8>(225)
    let ws_q: Array<Int8> = Array<Int8>(225)
    Wnaf.getSignedVar(nb, WNAF_WIDTH_BASE, ws_b)
    Wnaf.getSignedVar(np, WNAF_WIDTH_225, ws_p)
    Wnaf.getSignedVar(nq, WNAF_WIDTH_225, ws_q)
    let count: Int64 = 1 << (WNAF_WIDTH_225 - 2)
    let tp: Array<PointProjective> = Array<PointProjective>(count)
    let tq: Array<PointProjective> = Array<PointProjective>(count)
    let t: PointTemp = PointTemp()
    pointPrecompute(p, tp, 0, count, t)
    pointPrecompute(q, tq, 0, count, t)
    pointSetNeutral(r)
    let bit: Int64 = 225
    while (--bit >= 0)        {
            if ((ws_b[bit] | ws_b[225 + bit] | ws_p[bit] | ws_q[bit]) != 0) {
        break
        }
    }
    while (--bit)                    {
            int wb = ws_b[bit]) {
        let index: Int64 = (wb >> 1) ^ (wb >> 31)
        pointAddVar(wb < 0, PRECOMP_BASE_WNAF[index], r, t)
        }

            int wb225 = ws_b[225 + bit];
            if (wb225 != 0)
            {                int index = (wb225 >> 1) ^ (wb225 >> 31)
        pointAddVar(wb225 < 0, PRECOMP_BASE225_WNAF[index], r, t)
        }

            int wp = ws_p[bit];
            if (wp != 0)
            {                int index = (wp >> 1) ^ (wp >> 31)
        pointAddVar(wp < 0, tp[index], r, t)
        }

            int wq = ws_q[bit];
            if (wq != 0)
            {                int index = (wq >> 1) ^ (wq >> 31)
        pointAddVar(wq < 0, tq[index], r, t)
        }

            pointDouble(r, t)
        if (wb != 0
    }
    // NOTE: Together with the final pointDouble of the loop, this clears the cofactor of 4
    ctor of 4        pointDouble(r, t)
    }

    static public func sign(sk: Array<Int8>, skOff: Int64, ctx: Array<Int8>, m: Array<Int8>, mOff: Int64, mLen: Int64, sig: Array<Int8>, sigOff: Int64) {
    let phflag: Int8 = 0x00
    implSign(sk, skOff, ctx, phflag, m, mOff, mLen, sig, sigOff)
    }

    static public func signPrehash(sk: Array<Int8>, skOff: Int64, ctx: Array<Int8>, ph: Array<Int8>, phOff: Int64, sig: Array<Int8>, sigOff: Int64) {
    let phflag: Int8 = 0x01
    implSign(sk, skOff, ctx, phflag, ph, phOff, PREHASH_SIZE, sig, sigOff)
    }

    static public func validatePublicKeyFull(pk: Array<Int8>, pkOff: Int64): Bool {
    Arrays.validateSegment(pk, pkOff, PUBLIC_KEY_SIZE)
    let A: Array<Int8> = copy(pk, pkOff, PUBLIC_KEY_SIZE)
    if (!checkPointFullVar(A)) {
        return false
    }
    let pA: PointAffine = PointAffine()
    if (!decodePointVar(A, false, pA)) {
        return false
    }
    return checkPointOrderVar(pA)
    }

    static public func validatePublicKeyFullExport(pk: Array<Int8>, pkOff: Int64): PublicPoint {
    Arrays.validateSegment(pk, pkOff, PUBLIC_KEY_SIZE)
    let A: Array<Int8> = copy(pk, pkOff, PUBLIC_KEY_SIZE)
    if (!checkPointFullVar(A)) {
        return null
    }
    let pA: PointAffine = PointAffine()
    if (!decodePointVar(A, false, pA)) {
        return null
    }
    if (!checkPointOrderVar(pA)) {
        return null
    }
    return exportPoint(pA)
    }

    static public func validatePublicKeyPartial(pk: Array<Int8>, pkOff: Int64): Bool {
    Arrays.validateSegment(pk, pkOff, PUBLIC_KEY_SIZE)
    let A: Array<Int8> = copy(pk, pkOff, PUBLIC_KEY_SIZE)
    if (!checkPointFullVar(A)) {
        return false
    }
    let pA: PointAffine = PointAffine()
    return decodePointVar(A, false, pA)
    }

    static public func validatePublicKeyPartialExport(pk: Array<Int8>, pkOff: Int64): PublicPoint {
    Arrays.validateSegment(pk, pkOff, PUBLIC_KEY_SIZE)
    let A: Array<Int8> = copy(pk, pkOff, PUBLIC_KEY_SIZE)
    if (!checkPointFullVar(A)) {
        return null
    }
    let pA: PointAffine = PointAffine()
    if (!decodePointVar(A, false, pA)) {
        return null
    }
    return exportPoint(pA)
    }

    static public func verify(sig: Array<Int8>, sigOff: Int64, pk: Array<Int8>, pkOff: Int64, ctx: Array<Int8>, m: Array<Int8>, mOff: Int64, mLen: Int64): Bool {
    let phflag: Int8 = 0x00
    return implVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, mOff, mLen)
    }

    static public func verifyPrehash(sig: Array<Int8>, sigOff: Int64, pk: Array<Int8>, pkOff: Int64, ctx: Array<Int8>, ph: Array<Int8>, phOff: Int64): Bool {
    let phflag: Int8 = 0x01
    return implVerify(sig, sigOff, pk, pkOff, ctx, phflag, ph, phOff, PREHASH_SIZE)
    }

}