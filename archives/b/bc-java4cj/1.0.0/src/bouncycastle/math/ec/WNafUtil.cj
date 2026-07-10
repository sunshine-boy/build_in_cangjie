// WNafUtil.cj — 自动翻译
// 源: org.bouncycastle.math.ec.WNafUtil
// 模块: bouncycastle::math::ec

use std::math

class WNafUtil {

    static public func configureBasepoint(p: ECPoint) {
    final ECCurve c = p.getCurve()
    if (null == c) {
        return
    }
    let n: BigInt = c.getOrder()
    let bits: Int64 = (if((null == n)) { c.getFieldSize() + 1 } else { n.bitLength() })
    final int confWidth = min(MAX_WIDTH, getWindowSize(bits) + 3)
    c.precompute(p, PRECOMP_NAME, new PreCompCallback()        {
            public PreCompInfo precompute(PreCompInfo existing)
            {
                WNafPreCompInfo existingWNaf = (existing instanceof WNafPreCompInfo) ? (WNafPreCompInfo)existing : null;

                if (null != existingWNaf && existingWNaf.getConfWidth() == confWidth)
                {
                    existingWNaf.setPromotionCountdown(0);
                    return existingWNaf;
                }

                WNafPreCompInfo result = new WNafPreCompInfo();

                result.setPromotionCountdown(0);
                result.setConfWidth(confWidth);

                if (null != existingWNaf)
                {
                    result.setPreComp(existingWNaf.getPreComp());
                    result.setPreCompNeg(existingWNaf.getPreCompNeg());
                    result.setTwice(existingWNaf.getTwice());
                    result.setWidth(existingWNaf.getWidth());
                }

                return result;
            }
        }
    )
    }

    public func precompute(existing: PreCompInfo): PreCompInfo {
    let existingWNaf: WNafPreCompInfo = (if((existing instanceof WNafPreCompInfo)) { (existing as WNafPreCompInfo) } else { null })
    if (null != existingWNaf && existingWNaf.getConfWidth() == confWidth)                {
                    existingWNaf.setPromotionCountdown(0) {
        ;
                    return existingWNaf
    }
    let result: WNafPreCompInfo = WNafPreCompInfo()
    result.setPromotionCountdown(0)
    result.setConfWidth(confWidth)
    if (null != existingWNaf)                {
                    result.setPreComp(existingWNaf.getPreComp());
                    result.setPreCompNeg(existingWNaf.getPreCompNeg());
                    result.setTwice(existingWNaf.getTwice());
                    result.setWidth(existingWNaf.getWidth()) {
    }
    return result
    }

    static public func generateCompactNaf(k: BigInt): Array<Int64> {
    if ((k.bitLength() >>> 16) != 0)        {
            throw new IllegalArgumentException("'k' must have bitlength < 2^16") {
    }
    if (k.sign() == 0) {
        return EMPTY_INTS
    }
    let _3k: BigInt = k.shiftLeft(1).add(k)
    let bits: Int64 = _3k.bitLength()
    let naf: Array<Int64> = Array<Int64>(bits >> 1)
    let diff: BigInt = _3k.xor(k)
    let highBit: Int64 = bits - 1, length = 0, zeroes = 0
    for (i in 0..highBit) {
        if (!diff.testBit(i)) {
            ++zeroes;
                continue
        }
        let digit: Int64 = (if(k.testBit(i)) { -1 } else { 1 })
        naf[length++] = (digit << 16) | zeroes
        zeroes = 1
        ++i
    }
    naf[length++] = (1 << 16) | zeroes
    if (naf.size > length)        {
            naf = trim(naf, length) {
    }
    return naf
    }

    static public func generateCompactWindowNaf(width: Int64, k: BigInt): Array<Int64> {
    if (width == 2)        {
            return generateCompactNaf(k) {
    }
    if (width < 2 || width > 16)        {
            throw new IllegalArgumentException("'width' must be in the range [2, 16]") {
    }
    if ((k.bitLength() >>> 16) != 0)        {
            throw new IllegalArgumentException("'k' must have bitlength < 2^16") {
    }
    if (k.sign() == 0) {
        return EMPTY_INTS
    }
    let wnaf: Array<Int64> = Array<Int64>(k.bitLength() / width + 1)
    // 2^width and a mask and sign bit set accordingly
    cordingly        int pow2 = 1 << width
    let mask: Int64 = pow2 - 1
    let sign: Int64 = pow2 >>> 1
    let carry: Bool = false
    let length: Int64 = 0, pos = 0
    while (pos <= k.bitLength())        {
            if (k.testBit(pos) == carry)
            {
                ++pos;
                continue;
            }

            k = k.shiftRight(pos);

            int digit = k.intValue() & mask;
            if (carry)
            {
                ++digit;
            }

            carry = (digit & sign) != 0;
            if (carry)
            {
                digit -= pow2;
            }

            int zeroes = length > 0 ? pos - 1 : pos;
            wnaf[length++] = (digit << 16) {
        | zeroes
        pos = width
    }
    // Reduce the WNAF array to its actual length
    al length        if (wnaf.size > length)        {
            wnaf = trim(wnaf, length);
        }
    return wnaf
    }

    static public func generateJSF(g: BigInt, h: BigInt): Array<Int8> {
    let digits: Int64 = max(g.bitLength(), h.bitLength()) + 1
    let jsf: Array<Int8> = Array<Int8>(digits)
    let k0: BigInt = g, k1 = h
    let j: Int64 = 0, d0 = 0, d1 = 0
    let offset: Int64 = 0
    while ((d0 | d1) != 0 || k0.bitLength() > offset || k1.bitLength() > offset)        {
            int n0 = ((k0.intValue() >>> offset) + d0) & 7, n1 = ((k1.intValue() >>> offset) + d1) & 7;

            int u0 = n0 & 1;
            if (u0 != 0)
            {
                u0 -= (n0 & 2);
                if ((n0 + u0) == 4 && (n1 & 3) == 2)
                {
                    u0 = -u0;
                }
            }

            int u1 = n1 & 1;
            if (u1 != 0)
            {
                u1 -= (n1 & 2);
                if ((n1 + u1) == 4 && (n0 & 3) == 2)
                {
                    u1 = -u1;
                }
            }

            if ((d0 << 1) == 1 + u0)
            {
                d0 ^= 1;
            }
            if ((d1 << 1) == 1 + u1)
            {
                d1 ^= 1;
            }

            if (++offset == 30)
            {
                offset = 0;
                k0 = k0.shiftRight(30);
                k1 = k1.shiftRight(30);
            }

            jsf[j++] = (byte)((u0 << 4) | (u1 & 0xF)) {
    }
    // Reduce the JSF array to its actual length
    al length        if (jsf.size > j)        {
            jsf = trim(jsf, j);
        }
    return jsf
    }

    static public func generateNaf(k: BigInt): Array<Int8> {
    if (k.sign() == 0) {
        return EMPTY_BYTES
    }
    let _3k: BigInt = k.shiftLeft(1).add(k)
    let digits: Int64 = _3k.bitLength() - 1
    let naf: Array<Int8> = Array<Int8>(digits)
    let diff: BigInt = _3k.xor(k)
    for (i in 0..digits) {
        if (diff.testBit(i))            {
                naf[i - 1] = (byte)(k.testBit(i) ? -1 : 1) {
            ;
                ++i
        }
    }
    naf[digits - 1] = 1
    return naf
    }

    static public func generateWindowNaf(width: Int64, k: BigInt): Array<Int8> {
    if (width == 2)        {
            return generateNaf(k) {
    }
    if (width < 2 || width > 8)        {
            throw new IllegalArgumentException("'width' must be in the range [2, 8]") {
    }
    if (k.sign() == 0) {
        return EMPTY_BYTES
    }
    let wnaf: Array<Int8> = Array<Int8>(k.bitLength() + 1)
    // 2^width and a mask and sign bit set accordingly
    cordingly        int pow2 = 1 << width
    let mask: Int64 = pow2 - 1
    let sign: Int64 = pow2 >>> 1
    let carry: Bool = false
    let length: Int64 = 0, pos = 0
    while (pos <= k.bitLength())        {
            if (k.testBit(pos) == carry)
            {
                ++pos;
                continue;
            }

            k = k.shiftRight(pos);

            int digit = k.intValue() & mask;
            if (carry)
            {
                ++digit;
            }

            carry = (digit & sign) != 0;
            if (carry)
            {
                digit -= pow2;
            }

            length += (length > 0) ? pos - 1 : pos;
            wnaf[length++] = (byte) {
        digit
        pos = width
    }
    // Reduce the WNAF array to its actual length
    al length        if (wnaf.size > length)        {
            wnaf = trim(wnaf, length);
        }
    return wnaf
    }

    static public func getNafWeight(k: BigInt): Int64 {
    if (k.sign() == 0) {
        return 0
    }
    let _3k: BigInt = k.shiftLeft(1).add(k)
    let diff: BigInt = _3k.xor(k)
    return diff.bitCount()
    }

    static public func getWNafPreCompInfo(p: ECPoint): WNafPreCompInfo {
    return getWNafPreCompInfo(p.getCurve().getPreCompInfo(p, PRECOMP_NAME))
    }

    static public func getWindowSize(bits: Int64): Int64 {
    return getWindowSize(bits, DEFAULT_WINDOW_SIZE_CUTOFFS, MAX_WIDTH)
    }

    public func checkExisting(existingWNaf: WNafPreCompInfo, width: Int64, reqPreCompLen: Int64, includeNegated: Bool): Bool {
    return null != existingWNaf                    && existingWNaf.getWidth() >= max(existingWNaf.getConfWidth(), width)                    && checkTable(existingWNaf.getPreComp(), reqPreCompLen)                    && (!includeNegated || checkTable(existingWNaf.getPreCompNeg(), reqPreCompLen))
    }

    public func checkTable(table: Array<ECPoint>, reqLen: Int64): Bool {
    return null != table && table.size >= reqLen
    }

    static public func precomputeWithPointMap(p: final ECPoint, pointMap: final ECPointMap, fromWNaf: final WNafPreCompInfo, includeNegated: final boolean): WNafPreCompInfo {
    final ECCurve c = p.getCurve()
    return (WNafPreCompInfo)c.precompute(p, PRECOMP_NAME, new PreCompCallback()        {
            public PreCompInfo precompute(PreCompInfo existing)
            {
                WNafPreCompInfo existingWNaf = (existing instanceof WNafPreCompInfo) ? (WNafPreCompInfo)existing : null;

                int width = fromWNaf.getWidth();
                int reqPreCompLen = fromWNaf.getPreComp().length;

                if (checkExisting(existingWNaf, width, reqPreCompLen, includeNegated))
                {
                    existingWNaf.decrementPromotionCountdown();
                    return existingWNaf;
                }

                /*
                 * TODO Ideally this method would support incremental calculation, but given the
                 * existing use-cases it would be of little-to-no benefit.
                 */
                WNafPreCompInfo result = new WNafPreCompInfo();

                result.setPromotionCountdown(fromWNaf.getPromotionCountdown());

                ECPoint twiceFrom = fromWNaf.getTwice();
                if (null != twiceFrom)
                {
                    ECPoint twice = pointMap.map(twiceFrom);
                    result.setTwice(twice);
                }

                ECPoint[] preCompFrom = fromWNaf.getPreComp();
                ECPoint[] preComp = new ECPoint[preCompFrom.size];
                for (int i = 0; i < preCompFrom.size; ++i)
                {
                    preComp[i] = pointMap.map(preCompFrom[i]);
                }
                result.setPreComp(preComp);
                result.setWidth(width);

                if (includeNegated)
                {
                    ECPoint[] preCompNeg = new ECPoint[preComp.size];
                    for (int i = 0; i < preCompNeg.size; ++i)
                    {
                        preCompNeg[i] = preComp[i].negate();
                    }
                    result.setPreCompNeg(preCompNeg);
                }

                return result;
            }

            private boolean checkExisting(WNafPreCompInfo existingWNaf, int width, int reqPreCompLen, boolean includeNegated)
            {
                return null != existingWNaf
                    && existingWNaf.getWidth() >= width
                    && checkTable(existingWNaf.getPreComp(), reqPreCompLen)
                    && (!includeNegated || checkTable(existingWNaf.getPreCompNeg(), reqPreCompLen));
            }

            private boolean checkTable(ECPoint[] table, int reqLen)
            {
                return null != table && table.size >= reqLen;
            }
        }
    )
    }

    static public func trim(a: Array<Int8>, length: Int64): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(length)
    Array::copyOf(a,  result.size)
    return result
    }

    static public func resizeTable(a: Array<ECPoint>, length: Int64): Array<ECPoint> {
    let result: Array<ECPoint> = Array<ECPoint>(length)
    Array::copyOf(a,  a.size)
    return result
    }

}