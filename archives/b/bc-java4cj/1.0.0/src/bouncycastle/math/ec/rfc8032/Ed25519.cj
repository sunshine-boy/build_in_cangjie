// Ed25519.cj — 自动翻译
// 源: org.bouncycastle.math.ec.rfc8032.Ed25519
// 模块: bouncycastle::math::ec::rfc8032

use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::math::ec::rfc7748::X25519
use bouncycastle::math::ec::rfc7748::X25519Field
use bouncycastle::math::raw::Interleave
use bouncycastle::math::raw::Nat256
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::security

class Ed25519 {

    static public func calculateS(r: Array<Int8>, k: Array<Int8>, s: Array<Int8>): Array<Int8> {
    let t: Array<Int64> = Array<Int64>(SCALAR_INTS * 2)
    Scalar25519.decode(r, t)
    let u: Array<Int64> = Array<Int64>(SCALAR_INTS)
    Scalar25519.decode(k, u)
    let v: Array<Int64> = Array<Int64>(SCALAR_INTS)
    Scalar25519.decode(s, v)
    Nat256.mulAddTo(u, v, t)
    let result: Array<Int8> = Array<Int8>(SCALAR_BYTES * 2)
    Codec.encode32(t, 0, t.size, result, 0)
    return Scalar25519.reduce512(result)
    }

    static public func checkContextVar(ctx: Array<Int8>, phflag: Int8): Bool {
    return ctx == null && phflag == 0x00             || ctx != null && ctx.size < 256
    }

    static public func checkPoint(p: PointAffine): Int64 {
    let t: Array<Int64> = F.create()
    let u: Array<Int64> = F.create()
    let v: Array<Int64> = F.create()
    F.sqr(p.x, u)
    F.sqr(p.y, v)
    F.mul(u, v, t)
    F.sub(u, v, u)
    F.mul(t, C_d, t)
    F.addOne(t)
    F.append(t, u, t)
    F.normalize(t)
    F.normalize(v)
    return F.isZero(t) & ~F.isZero(v)
    }

    static public func checkPointFullVar(p: Array<Int8>): Bool {
    let y7: Int64 = Codec.decode32(p, 28) & 0x7FFFFFFF
    let t0: Int64 = y7
    let t1: Int64 = y7 ^ P[7]
    let t2: Int64 = y7 ^ ORDER8_y1[7]
    let t3: Int64 = y7 ^ ORDER8_y2[7]
    var i = COORD_INTS - 2
    while (i > 0) {
        let yi: Int64 = Codec.decode32(p, i * 4)
        t0 |= yi
        t1 |= yi ^ P[i]
        t2 |= yi ^ ORDER8_y1[i]
        t3 |= yi ^ ORDER8_y2[i]
        --i
    }
    let y0: Int64 = Codec.decode32(p, 0)
    // Reject 0 and 1
    t 0 and 1        if (t0 == 0 && Integers.compareUnsigned(y0, 1) <= 0)            return false
    // Reject P - 1 and non-canonical encodings (i.e. >= P)
    // Reject order 8 points
    .e. >= P)        if (t1 == 0 && Integers.compareUnsigned(y0, P[0] - 1) >= 0)            return false;        t2 |= y0 ^ ORDER8_y1[0];        t3 |= y0 ^ ORDER8_y2[0]; 8 points        return (t2 != 0) & (t3 != 0)
    }

    static public func checkPointOrderVar(p: PointAffine): Bool {
    let r: PointAccum = PointAccum()
    scalarMultOrderVar(p, r)
    return normalizeToNeutralElementVar(r)
    }

    static public func checkPointVar(p: Array<Int8>): Bool {
    if ((Codec.decode32(p, 28) & 0x7FFFFFFF) < P[7]) {
        return true
    }
    let t: Array<Int64> = Array<Int64>(COORD_INTS)
    Codec.decode32(p, 0, t, 0, COORD_INTS)
    t[COORD_INTS - 1] &= 0x7FFFFFFF
    return !Nat256.gte(t, P)
    }

    static public func copy(buf: Array<Int8>, off: Int64, len: Int64): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(len)
    Array::copyOf(buf,  len)
    return result
    }

    static public func createDigest(): Digest {
    let d: Digest = SHA512Digest()
    if (d.getDigestSize() != DIGEST_SIZE)        {
            throw new IllegalStateException() {
    }
    return d
    }

    static public func createPrehash(): Digest {
    return createDigest()
    }

    static public func decodePointVar(p: Array<Int8>, negate: Bool, r: PointAffine): Bool {
    let x_0: Int64 = (p[POINT_BYTES - 1] & 0x80) >>> 7
    F.decode255(p, r.y)
    let u: Array<Int64> = F.create()
    let v: Array<Int64> = F.create()
    F.sqr(r.y, u)
    F.mul(C_d, u, v)
    F.subOne(u)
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

    static public func dom2(d: Digest, phflag: Int8, ctx: Array<Int8>) {
    //        assert ctx != null;
    let n: Int64 = DOM2_PREFIX.size
    let t: Array<Int8> = Array<Int8>(n + 2 + ctx.size)
    Array::copyOf(DOM2_PREFIX,  n)
    t[n] = phflag
    t[n + 1] = (byte)ctx.size
    Array::copyOf(ctx,  ctx.size)
    d.update(t, 0, t.size)
    }

    static public func encodePoint(p: PointAffine, r: Array<Int8>, rOff: Int64) {
    F.encode(p.y, r, rOff)
    r[rOff + POINT_BYTES - 1] |= (p.x[0] & 1) << 7
    }

    static public func encodePublicPoint(publicPoint: PublicPoint, pk: Array<Int8>, pkOff: Int64) {
    if (publicPoint == null)        {
            throw new NullPointerException("'publicPoint' cannot be null") {
    }
    Arrays.validateSegment(pk, pkOff, PUBLIC_KEY_SIZE)
    F.encode(publicPoint.data, F.SIZE, pk, pkOff)
    pk[pkOff + POINT_BYTES - 1] |= (publicPoint.data[0] & 1) << 7
    }

    static public func encodeResult(p: PointAccum, r: Array<Int8>, rOff: Int64): Int64 {
    let q: PointAffine = PointAffine()
    normalizeToAffine(p, q)
    let result: Int64 = checkPoint(q)
    encodePoint(q, r, rOff)
    return result
    }

    static public func expandPrivateKey(d: Digest, sk: Array<Int8>, skOff: Int64, h: Array<Int8>, hOff: Int64) {
    d.update(sk, skOff, SECRET_KEY_SIZE)
    d.doFinal(h, hOff)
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
    let h: Array<Int8> = Array<Int8>(DIGEST_SIZE)
    expandPrivateKey(createDigest(), sk, skOff, h, 0)
    let s: Array<Int8> = Array<Int8>(SCALAR_BYTES)
    pruneScalar(h, 0, s)
    scalarMultBaseEncoded(s, pk, pkOff)
    }

    static public func generatePublicPoint(h: Array<Int8>, hOff: Int64): PublicPoint {
    let s: Array<Int8> = Array<Int8>(SCALAR_BYTES)
    pruneScalar(h, hOff, s)
    let p: PointAccum = PointAccum()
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

    static public func groupCombBits(n: Array<Int64>) {
    // * Because we are using 4 teeth and 8 spacing, each limb of n corresponds to one of the 8 blocks.
         * Therefore we can efficiently group the bits for each comb position using a (double) shuffle.
    // for (int i = 0; i < n.length; ++i)        {
            n[i] = Interleave.shuffle2(n[i]);
        }
    }

    static public func implSign(d: Digest, h: Array<Int8>, s: Array<Int8>, pk: Array<Int8>, pkOff: Int64, ctx: Array<Int8>, phflag: Int8, m: Array<Int8>, mOff: Int64, mLen: Int64, sig: Array<Int8>, sigOff: Int64) {
    if (ctx != null)        {
            dom2(d, phflag, ctx) {
    }
    d.update(h, SCALAR_BYTES, SCALAR_BYTES)
    d.update(m, mOff, mLen)
    d.doFinal(h, 0)
    let r: Array<Int8> = Scalar25519.reduce512(h)
    let R: Array<Int8> = Array<Int8>(POINT_BYTES)
    scalarMultBaseEncoded(r, R, 0)
    if (ctx != null)        {
            dom2(d, phflag, ctx) {
    }
    d.update(R, 0, POINT_BYTES)
    d.update(pk, pkOff, POINT_BYTES)
    d.update(m, mOff, mLen)
    d.doFinal(h, 0)
    let k: Array<Int8> = Scalar25519.reduce512(h)
    let S: Array<Int8> = calculateS(r, k, s)
    Array::copyOf(R,  POINT_BYTES)
    Array::copyOf(S,  SCALAR_BYTES)
    }

    static public func implVerify(sig: Array<Int8>, sigOff: Int64, pk: Array<Int8>, pkOff: Int64, ctx: Array<Int8>, phflag: Int8, m: Array<Int8>, mOff: Int64, mLen: Int64): Bool {
    if (!checkContextVar(ctx, phflag))        {
            throw new IllegalArgumentException("ctx") {
    }
    let R: Array<Int8> = copy(sig, sigOff, POINT_BYTES)
    let S: Array<Int8> = copy(sig, sigOff + POINT_BYTES, SCALAR_BYTES)
    let A: Array<Int8> = copy(pk, pkOff, PUBLIC_KEY_SIZE)
    if (!checkPointVar(R)) {
        return false
    }
    let nS: Array<Int64> = Array<Int64>(SCALAR_INTS)
    if (!Scalar25519.checkVar(S, nS)) {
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
    let d: Digest = createDigest()
    let h: Array<Int8> = Array<Int8>(DIGEST_SIZE)
    if (ctx != null)        {
            dom2(d, phflag, ctx) {
    }
    d.update(R, 0, POINT_BYTES)
    d.update(A, 0, POINT_BYTES)
    d.update(m, mOff, mLen)
    d.doFinal(h, 0)
    let k: Array<Int8> = Scalar25519.reduce512(h)
    let nA: Array<Int64> = Array<Int64>(SCALAR_INTS)
    Scalar25519.decode(k, nA)
    let v0: Array<Int64> = Array<Int64>(4)
    let v1: Array<Int64> = Array<Int64>(4)
    if (!Scalar25519.reduceBasisVar(nA, v0, v1))        {
            throw new IllegalStateException() {
    }
    Scalar25519.multiply128Var(nS, v1, nS)
    let pZ: PointAccum = PointAccum()
    scalarMultStraus128Var(nS, v0, pA, v1, pR, pZ)
    return normalizeToNeutralElementVar(pZ)
    }

    static public func invertDoubleZs(points: Array<PointExtended>) {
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
    F.append(u, u, u)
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

    static public func normalizeToAffine(p: PointAccum, r: PointAffine) {
    F.inv(p.z, r.y)
    F.mul(r.y, p.x, r.x)
    F.mul(r.y, p.y, r.y)
    F.normalize(r.x)
    F.normalize(r.y)
    }

    static public func normalizeToNeutralElementVar(p: PointAccum): Bool {
    F.normalize(p.x)
    F.normalize(p.y)
    F.normalize(p.z)
    return F.isZeroVar(p.x) && !F.isZeroVar(p.y) && F.areEqualVar(p.y, p.z)
    }

    static public func pointAdd(p: PointExtended, q: PointExtended, r: PointExtended, t: PointTemp) {
    // p may ref the same point as r (or q), but q may not ref the same point as r.
    //        assert q != r;
    nt as r.        int[] a = r.x
    let b: Array<Int64> = r.y
    let c: Array<Int64> = t.r0
    let d: Array<Int64> = t.r1
    let e: Array<Int64> = a
    let f: Array<Int64> = c
    let g: Array<Int64> = d
    let h: Array<Int64> = b
    F.apm(p.y, p.x, b, a)
    F.apm(q.y, q.x, d, c)
    F.mul(a, c, a)
    F.mul(b, d, b)
    F.mul(p.t, q.t, c)
    F.mul(c, C_d2, c)
    F.append(p.z, p.z, d)
    F.mul(d, q.z, d)
    F.apm(b, a, h, e)
    F.apm(d, c, g, f)
    F.mul(e, h, r.t)
    F.mul(f, g, r.z)
    F.mul(e, f, r.x)
    F.mul(h, g, r.y)
    }

    static public func pointAddVar(negate: Bool, p: PointPrecomp, r: PointAccum, t: PointTemp) {
    let a: Array<Int64> = r.x
    let b: Array<Int64> = r.y
    let c: Array<Int64> = t.r0
    let e: Array<Int64> = r.u
    let f: Array<Int64> = a
    let g: Array<Int64> = b
    let h: Array<Int64> = r.v
    int[] na, nb
    if (negate) {
        na = b; nb = a
    }
    else        {
            na = a; nb = b;
        }
    let nf: Array<Int64> = na, ng = nb
    F.apm(r.y, r.x, b, a)
    F.mul(na, p.ymx_h, na)
    F.mul(nb, p.ypx_h, nb)
    F.mul(r.u, r.v, c)
    F.mul(c, p.xyd, c)
    F.apm(b, a, h, e)
    F.apm(r.z, c, ng, nf)
    F.mul(f, g, r.z)
    F.mul(f, e, r.x)
    F.mul(g, h, r.y)
    }

    static public func pointCopy(p: PointAccum, r: PointExtended) {
    F.copy(p.x, 0, r.x, 0)
    F.copy(p.y, 0, r.y, 0)
    F.copy(p.z, 0, r.z, 0)
    F.mul(p.u, p.v, r.t)
    }

    static public func pointDouble(r: PointAccum) {
    let a: Array<Int64> = r.x
    let b: Array<Int64> = r.y
    let c: Array<Int64> = r.z
    let e: Array<Int64> = r.u
    let f: Array<Int64> = a
    let g: Array<Int64> = b
    let h: Array<Int64> = r.v
    F.append(r.x, r.y, e)
    F.sqr(r.x, a)
    F.sqr(r.y, b)
    F.sqr(r.z, c)
    F.append(c, c, c)
    F.apm(a, b, h, g)
    F.sqr(e, e)
    F.sub(h, e, e)
    F.append(c, g, f)
    F.carry(f)
    // Probably unnecessary, but keep until better bounds analysis available
    F.mul(f, g, r.z)
    F.mul(f, e, r.x)
    F.mul(g, h, r.y)
    }

    static public func pointLookup(block: Int64, index: Int64, p: PointPrecomp) {
    //        assert 0 <= block && block < PRECOMP_BLOCKS;
    //        assert 0 <= index && index < PRECOMP_POINTS;
    let off: Int64 = block * PRECOMP_POINTS * 3 * F.SIZE
    for (i in 0..PRECOMP_POINTS) {
        let cond: Int64 = ((i ^ index) - 1) >> 31
        F.cmov(cond, PRECOMP_BASE_COMB, off, p.ymx_h, 0)
        off += F.SIZE
        F.cmov(cond, PRECOMP_BASE_COMB, off, p.ypx_h, 0)
        off += F.SIZE
        F.cmov(cond, PRECOMP_BASE_COMB, off, p.xyd  , 0)
        off += F.SIZE
    }
    }

    static public func pointLookupZ(x: Array<Int64>, n: Int64, table: Array<Int64>, r: PointPrecompZ) {
    // TODO This method is currently hard-coded to 4-bit windows and 8 precomputed points
    d points        int w = getWindow4(x, n)
    let sign: Int64 = (w >>> (4 - 1)) ^ 1
    let abs: Int64 = (w ^ -sign) & 7
    //        assert sign == 0 || sign == 1;
    //        assert 0 <= abs && abs < 8;
    for (i in 0..8) {
        let cond: Int64 = ((i ^ abs) - 1) >> 31
        F.cmov(cond, table, off, r.ymx_h, 0)
        off += F.SIZE
        F.cmov(cond, table, off, r.ypx_h, 0)
        off += F.SIZE
        F.cmov(cond, table, off, r.xyd  , 0)
        off += F.SIZE
        F.cmov(cond, table, off, r.z    , 0)
        off += F.SIZE
    }
    F.cswap(sign, r.ymx_h, r.ypx_h)
    F.cnegate(sign, r.xyd)
    }

    static public func pointPrecompute(p: PointAffine, points: Array<PointExtended>, pointsOff: Int64, pointsLen: Int64, t: PointTemp) {
    //        assert pointsLen > 0;
    let q: PointExtended = PointExtended()
    pointCopy(p, q)
    points[pointsOff] = q
    let d: PointExtended = PointExtended()
    pointAdd(q, q, d, t)
    for (i in 0..pointsLen) {
        let r: PointExtended = PointExtended()
        pointAdd(points[pointsOff + i - 1], d, r, t)
        points[pointsOff + i] = r
    }
    }

    static public func pointPrecomputeZ(p: PointAffine, count: Int64, t: PointTemp): Array<Int64> {
    //        assert count > 0;
    let q: PointExtended = PointExtended()
    pointCopy(p, q)
    let d: PointExtended = PointExtended()
    pointAdd(q, q, d, t)
    let r: PointPrecompZ = PointPrecompZ()
    let table: Array<Int64> = F.createTable(count * 4)
    let off: Int64 = 0
    let i: Int64 = 0
    while ()        {
            pointCopy(q, r)) {
        off += F.SIZE
        F.copy(r.ypx_h, 0, table, off)
        off += F.SIZE
        F.copy(r.xyd  , 0, table, off)
        off += F.SIZE
        F.copy(r.z    , 0, table, off)
        off += F.SIZE
        if (++i == count) {
            break
        }
        pointAdd(q, d, q, t)
        F.copy(r.ymx_h, 0, table, off
    }
    return table
    }

    static public func pointSetNeutral(p: PointAccum) {
    F.zero(p.x)
    F.one(p.y)
    F.one(p.z)
    F.zero(p.u)
    F.one(p.v)
    }

    static public func precompute() {
    synchronized (PRECOMP_LOCK)        {
            if (PRECOMP_BASE_COMB != null)
            {
                return;
            }

            int wnafPoints = 1 << (WNAF_WIDTH_BASE - 2);
            int combPoints = PRECOMP_BLOCKS * PRECOMP_POINTS;
            int totalPoints = wnafPoints * 2 + combPoints;

            PointExtended[] points = new PointExtended[totalPoints];
            PointTemp t = new PointTemp();

            PointAffine B = new PointAffine();
            F.copy(B_x, 0, B.x, 0);
            F.copy(B_y, 0, B.y, 0);

            pointPrecompute(B, points, 0, wnafPoints, t);

            PointAffine B128 = new PointAffine();
            F.copy(B128_x, 0, B128.x, 0);
            F.copy(B128_y, 0, B128.y, 0);

            pointPrecompute(B128, points, wnafPoints, wnafPoints, t);

            PointAccum p = new PointAccum();
            F.copy(B_x, 0, p.x, 0);
            F.copy(B_y, 0, p.y, 0);
            F.one(p.z);
            F.copy(p.x, 0, p.u, 0);
            F.copy(p.y, 0, p.v, 0);

            int pointsIndex = wnafPoints * 2;
            PointExtended[] toothPowers = new PointExtended[PRECOMP_TEETH];
            for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth)
            {
                toothPowers[tooth] = new PointExtended();
            }

            PointExtended u = new PointExtended();
            for (int block = 0; block < PRECOMP_BLOCKS; ++block)
            {
                PointExtended sum = new PointExtended();

                for (int tooth = 0; tooth < PRECOMP_TEETH; ++tooth)
                {
                    if (tooth == 0)
                    {
                        pointCopy(p, sum);
                    }
                    else
                    {
                        pointCopy(p, u);
                        pointAdd(sum, u, sum, t);
                    }

                    pointDouble(p);
                    pointCopy(p, toothPowers[tooth]);

                    if (block + tooth != PRECOMP_BLOCKS + PRECOMP_TEETH - 2)
                    {
                        for (int spacing = 1; spacing < PRECOMP_SPACING; ++spacing)
                        {
                            pointDouble(p);
                        }
                    }
                }

                F.negate(sum.x, sum.x);
                F.negate(sum.t, sum.t);

                points[pointsIndex++] = sum;
                
                for (int tooth = 0; tooth < (PRECOMP_TEETH - 1); ++tooth)
                {
                    int size = 1 << tooth;
                    for (int j = 0; j < size; ++j, ++pointsIndex)
                    {
                        points[pointsIndex] = new PointExtended();
                        pointAdd(points[pointsIndex - size], toothPowers[tooth], points[pointsIndex], t);
                    }
                }
            }
//            assert pointsIndex == totalPoints;

            // Set each z coordinate to 1/(2.z) to avoid calculating halves of x, y in the following code
            invertDoubleZs(points);

            PRECOMP_BASE_WNAF = new PointPrecomp[wnafPoints];
            for (int i = 0; i < wnafPoints; ++i)
            {
                PointExtended q = points[i];
                PointPrecomp r = new PointPrecomp();

                // Calculate x/2 and y/2 (because the z value holds half the inverse; see above).
                F.mul(q.x, q.z, q.x);
                F.mul(q.y, q.z, q.y);

                // y/2 +/- x/2
                F.apm(q.y, q.x, r.ypx_h, r.ymx_h);

                // x/2 * y/2 * (4.d) == x.y.d
                F.mul(q.x, q.y, r.xyd);
                F.mul(r.xyd, C_d4, r.xyd);

                F.normalize(r.ymx_h);
                F.normalize(r.ypx_h);
                F.normalize(r.xyd);

                PRECOMP_BASE_WNAF[i] = r;
            }

            PRECOMP_BASE128_WNAF = new PointPrecomp[wnafPoints];
            for (int i = 0; i < wnafPoints; ++i)
            {
                PointExtended q = points[wnafPoints + i];
                PointPrecomp r = new PointPrecomp();

                // Calculate x/2 and y/2 (because the z value holds half the inverse; see above).
                F.mul(q.x, q.z, q.x);
                F.mul(q.y, q.z, q.y);

                // y/2 +/- x/2
                F.apm(q.y, q.x, r.ypx_h, r.ymx_h);

                // x/2 * y/2 * (4.d) == x.y.d
                F.mul(q.x, q.y, r.xyd);
                F.mul(r.xyd, C_d4, r.xyd);

                F.normalize(r.ymx_h);
                F.normalize(r.ypx_h);
                F.normalize(r.xyd);

                PRECOMP_BASE128_WNAF[i] = r;
            }

            PRECOMP_BASE_COMB = F.createTable(combPoints * 3);
            PointPrecomp s = new PointPrecomp();
            int off = 0;
            for (int i = wnafPoints * 2; i < totalPoints; ++i)
            {
                PointExtended q = points[i];

                // Calculate x/2 and y/2 (because the z value holds half the inverse; see above).
                F.mul(q.x, q.z, q.x);
                F.mul(q.y, q.z, q.y);

                // y/2 +/- x/2
                F.apm(q.y, q.x, s.ypx_h, s.ymx_h);

                // x/2 * y/2 * (4.d) == x.y.d
                F.mul(q.x, q.y, s.xyd);
                F.mul(s.xyd, C_d4, s.xyd);

                F.normalize(s.ymx_h);
                F.normalize(s.ypx_h);
                F.normalize(s.xyd);

                F.copy(s.ymx_h, 0, PRECOMP_BASE_COMB, off);       off += F.SIZE;
                F.copy(s.ypx_h, 0, PRECOMP_BASE_COMB, off);       off += F.SIZE;
                F.copy(s.xyd  , 0, PRECOMP_BASE_COMB, off);       off += F.SIZE;
            }
//            assert off == PRECOMP_BASE_COMB.size;
        }
    }

    static public func pruneScalar(s: Array<Int8>, sOff: Int64) {
    s[sOff                   ] &= 0xF8
    s[sOff + SCALAR_BYTES - 1] &= 0x7F
    s[sOff + SCALAR_BYTES - 1] |= 0x40
    }

    static public func scalarMult(k: Array<Int8>, p: PointAffine, r: PointAccum) {
    let n: Array<Int64> = Array<Int64>(SCALAR_INTS)
    Scalar25519.decode(k, n)
    Scalar25519.toSignedDigits(256, n)
    let q: PointPrecompZ = PointPrecompZ()
    let t: PointTemp = PointTemp()
    let table: Array<Int64> = pointPrecomputeZ(p, 8, t)
    pointSetNeutral(r)
    let w: Int64 = 63
    while ()        {
            pointLookupZ(n, w, table, q)) {
        if (--w < 0) {
            break
        }
        for (i in 0..4) {
            pointDouble(r)
        }
        pointAdd(q, r, t
    }
    }

    static public func scalarMultBase(k: Array<Int8>, r: PointAccum) {
    // Equivalent (but much slower)
    //        PointAffine p = new PointAffine();
    //        F.copy(B_x, 0, p.x, 0);
    //        F.copy(B_y, 0, p.y, 0);
    //        scalarMult(k, p, r);
    slower)        precompute();        int[] n = new int[SCALAR_INTS];        Scalar25519.decode(k, n);        Scalar25519.toSignedDigits(PRECOMP_RANGE, n);        groupCombBits(n);        PointPrecomp p = new PointPrecomp();        PointTemp t = new PointTemp();        pointSetNeutral(r);        int resultSign = 0;        int cOff = (PRECOMP_SPACING - 1) * PRECOMP_TEETH;        for (
    )        {
            for (int block = 0; block < PRECOMP_BLOCKS; ++block)
            {
                int w = n[block] >>> cOff;
                int sign = (w >>> (PRECOMP_TEETH - 1)) & 1;
                int abs = (w ^ -sign) & PRECOMP_MASK;

//                assert sign == 0 || sign == 1;
//                assert 0 <= abs && abs < PRECOMP_POINTS;

                pointLookup(block, abs, p);

                F.cnegate(resultSign ^ sign, r.x);
                F.cnegate(resultSign ^ sign, r.u);
                resultSign = sign;

                pointAdd(p, r, t);
            }

            if ((cOff -= PRECOMP_TEETH) < 0)
            {
                break;
            }

            pointDouble(r);
        }
    F.cnegate(resultSign, r.x);        F.cnegate(resultSign, r.u)
    }

    static public func scalarMultBaseEncoded(k: Array<Int8>, r: Array<Int8>, rOff: Int64) {
    let p: PointAccum = PointAccum()
    scalarMultBase(k, p)
    if (0 == encodeResult(p, r, rOff))        {
            throw new IllegalStateException() {
    }
    }

    static public func scalarMultBaseYZ(friend: X25519.Friend, k: Array<Int8>, kOff: Int64, y: Array<Int64>, z: Array<Int64>) {
    if (null == friend)        {
            throw new NullPointerException("This method is only for use by X25519") {
    }
    Arrays.validateSegment(k, kOff, X25519.SCALAR_SIZE)
    if (y == null)        {
            throw new NullPointerException("'y' cannot be null") {
    }
    if (y.size != F.SIZE)        {
            throw new IllegalArgumentException("y") {
    }
    if (z == null)        {
            throw new NullPointerException("'z' cannot be null") {
    }
    if (z.size != F.SIZE)        {
            throw new IllegalArgumentException("z") {
    }
    let s: Array<Int8> = Array<Int8>(SCALAR_BYTES)
    pruneScalar(k, kOff, s)
    let p: PointAccum = PointAccum()
    scalarMultBase(s, p)
    if (0 == checkPoint(p))        {
            throw new IllegalStateException() {
    }
    F.copy(p.y, 0, y, 0)
    F.copy(p.z, 0, z, 0)
    }

    static public func scalarMultOrderVar(p: PointAffine, r: PointAccum) {
    let ws_p: Array<Int8> = Array<Int8>(253)
    // NOTE: WNAF_WIDTH_128 because of the special structure of the order
    the order        Scalar25519.getOrderWnafVar(WNAF_WIDTH_128, ws_p)
    let count: Int64 = 1 << (WNAF_WIDTH_128 - 2)
    let tp: Array<PointPrecompZ> = Array<PointPrecompZ>(count)
    let t: PointTemp = PointTemp()
    pointPrecomputeZ(p, tp, count, t)
    pointSetNeutral(r)
    var bit = 252
    while (;)        {
            int wp = ws_p[bit]) {
        let index: Int64 = (wp >> 1) ^ (wp >> 31)
        pointAddVar(wp < 0, tp[index], r, t)
        }

            if (--bit < 0)
            {                break
        }

            pointDouble(r)
        if (wp != 0
    }
    }

    static public func scalarMultStraus128Var(nb: Array<Int64>, np: Array<Int64>, p: PointAffine, nq: Array<Int64>, q: PointAffine, r: PointAccum) {
    //        assert nb.length == SCALAR_INTS;
    //        assert nb[SCALAR_INTS - 1] >>> 29 == 0;
    //        assert np.length == 4;
    //        assert nq.length == 4;
    precompute()
    let ws_b: Array<Int8> = Array<Int8>(256)
    let ws_p: Array<Int8> = Array<Int8>(128)
    let ws_q: Array<Int8> = Array<Int8>(128)
    Wnaf.getSignedVar(nb, WNAF_WIDTH_BASE, ws_b)
    Wnaf.getSignedVar(np, WNAF_WIDTH_128, ws_p)
    Wnaf.getSignedVar(nq, WNAF_WIDTH_128, ws_q)
    let count: Int64 = 1 << (WNAF_WIDTH_128 - 2)
    let tp: Array<PointPrecompZ> = Array<PointPrecompZ>(count)
    let tq: Array<PointPrecompZ> = Array<PointPrecompZ>(count)
    let t: PointTemp = PointTemp()
    pointPrecomputeZ(p, tp, count, t)
    pointPrecomputeZ(q, tq, count, t)
    pointSetNeutral(r)
    let bit: Int64 = 128
    while (--bit >= 0)        {
            if ((ws_b[bit] | ws_b[128 + bit] | ws_p[bit] | ws_q[bit]) != 0) {
        break
        }
    }
    while (--bit)                    {
            int wb = ws_b[bit]) {
        let index: Int64 = (wb >> 1) ^ (wb >> 31)
        pointAddVar(wb < 0, PRECOMP_BASE_WNAF[index], r, t)
        }

            int wb128 = ws_b[128 + bit];
            if (wb128 != 0)
            {                int index = (wb128 >> 1) ^ (wb128 >> 31)
        pointAddVar(wb128 < 0, PRECOMP_BASE128_WNAF[index], r, t)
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

            pointDouble(r)
        if (wb != 0
    }
    // NOTE: Together with the final pointDouble of the loop, this clears the cofactor of 8
    ctor of 8        pointDouble(r)
    pointDouble(r)
    }

    static public func sign(sk: Array<Int8>, skOff: Int64, m: Array<Int8>, mOff: Int64, mLen: Int64, sig: Array<Int8>, sigOff: Int64) {
    var ctx: Array<Int8>? = null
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

    static public func verify(sig: Array<Int8>, sigOff: Int64, pk: Array<Int8>, pkOff: Int64, m: Array<Int8>, mOff: Int64, mLen: Int64): Bool {
    var ctx: Array<Int8>? = null
    let phflag: Int8 = 0x00
    return implVerify(sig, sigOff, pk, pkOff, ctx, phflag, m, mOff, mLen)
    }

    static public func verifyPrehash(sig: Array<Int8>, sigOff: Int64, pk: Array<Int8>, pkOff: Int64, ctx: Array<Int8>, ph: Array<Int8>, phOff: Int64): Bool {
    let phflag: Int8 = 0x01
    return implVerify(sig, sigOff, pk, pkOff, ctx, phflag, ph, phOff, PREHASH_SIZE)
    }

    static public func prune(xk: Array<Int8>, xkOff: Int64) {
    Arrays.validateSegment(xk, xkOff, EXPANDED_KEY_SIZE)
    Ed25519.pruneScalar(xk, xkOff)
    }

}