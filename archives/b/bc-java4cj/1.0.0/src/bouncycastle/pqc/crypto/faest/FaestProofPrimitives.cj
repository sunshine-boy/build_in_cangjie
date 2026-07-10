// FaestProofPrimitives.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.FaestProofPrimitives
// 模块: bouncycastle::pqc::crypto::faest

class FaestProofPrimitives {

    static public func shiftRowsSrc(Nst: Int64, c: Int64, r: Int64): Int64 {
    let s: Int64 = (if(((Nst != 8) || (r <= 1))) { r } else { (r + 1) })
    return 4 * ((c + s) % Nst) + r
    }

    static public func inverseShiftRowsSrc(Nst: Int64, c: Int64, r: Int64): Int64 {
    let s: Int64 = (if(((Nst != 8) || (r <= 1))) { r } else { (r + 1) })
    return 4 * ((c + Nst - s) % Nst) + r
    }

    static public func sboxAffineConstants128(C: Array<Int64>, dosq: Bool) {
    let src: Array<Int64> = (if(dosq) { SBOX_AFFINE_X_SQ } else { SBOX_AFFINE_X })
    let tmp: Array<Int8> = Array<Int8>(8)
    for (i in 0..9) {
        for (j in 0..8) {
            tmp[j] = (byte)((src[i] >>> j) & 1)
        }
        BF128.byteCombineBits(C, i * BF128.LIMBS, tmp, 0)
    }
    }

    static public func sboxAffineConstants192(C: Array<Int64>, dosq: Bool) {
    let src: Array<Int64> = (if(dosq) { SBOX_AFFINE_X_SQ } else { SBOX_AFFINE_X })
    let tmp: Array<Int8> = Array<Int8>(8)
    for (i in 0..9) {
        for (j in 0..8) {
            tmp[j] = (byte)((src[i] >>> j) & 1)
        }
        BF192.byteCombineBits(C, i * BF192.LIMBS, tmp, 0)
    }
    }

    static public func sboxAffineConstants256(C: Array<Int64>, dosq: Bool) {
    let src: Array<Int64> = (if(dosq) { SBOX_AFFINE_X_SQ } else { SBOX_AFFINE_X })
    let tmp: Array<Int8> = Array<Int8>(8)
    for (i in 0..9) {
        for (j in 0..8) {
            tmp[j] = (byte)((src[i] >>> j) & 1)
        }
        BF256.byteCombineBits(C, i * BF256.LIMBS, tmp, 0)
    }
    }

    static public func mixColumnsCoeffs128(v1: Array<Int64>, v2: Array<Int64>, v3: Array<Int64>, dosq: Bool) {
    let one: Array<Int8> = {1,0,0,0,0,0,0,0}
    let two: Array<Int8> = {0,1,0,0,0,0,0,0}
    let three: Array<Int8> = {1,1,0,0,0,0,0,0}
    BF128.byteCombineBits(v1, 0, one, 0)
    BF128.byteCombineBits(v2, 0, two, 0)
    BF128.byteCombineBits(v3, 0, three, 0)
    if (dosq)        {
            BF128.mul(v1, 0, v1, 0, v1, 0);
            BF128.mul(v2, 0, v2, 0, v2, 0);
            BF128.mul(v3, 0, v3, 0, v3, 0) {
    }
    }

    static public func mixColumnsCoeffs192(v1: Array<Int64>, v2: Array<Int64>, v3: Array<Int64>, dosq: Bool) {
    let one: Array<Int8> = {1,0,0,0,0,0,0,0}
    let two: Array<Int8> = {0,1,0,0,0,0,0,0}
    let three: Array<Int8> = {1,1,0,0,0,0,0,0}
    BF192.byteCombineBits(v1, 0, one, 0)
    BF192.byteCombineBits(v2, 0, two, 0)
    BF192.byteCombineBits(v3, 0, three, 0)
    if (dosq)        {
            BF192.mul(v1, 0, v1, 0, v1, 0);
            BF192.mul(v2, 0, v2, 0, v2, 0);
            BF192.mul(v3, 0, v3, 0, v3, 0) {
    }
    }

    static public func mixColumnsCoeffs256(v1: Array<Int64>, v2: Array<Int64>, v3: Array<Int64>, dosq: Bool) {
    let one: Array<Int8> = {1,0,0,0,0,0,0,0}
    let two: Array<Int8> = {0,1,0,0,0,0,0,0}
    let three: Array<Int8> = {1,1,0,0,0,0,0,0}
    BF256.byteCombineBits(v1, 0, one, 0)
    BF256.byteCombineBits(v2, 0, two, 0)
    BF256.byteCombineBits(v3, 0, three, 0)
    if (dosq)        {
            BF256.mul(v1, 0, v1, 0, v1, 0);
            BF256.mul(v2, 0, v2, 0, v2, 0);
            BF256.mul(v3, 0, v3, 0, v3, 0) {
    }
    }

    static public func mixRow128(out: Array<Int64>, outOff: Int64, in: Array<Int64>, inOff: Int64, cA: Array<Int64>, cB: Array<Int64>, cC: Array<Int64>, cD: Array<Int64>) {
    let t: Array<Int64> = Array<Int64>(BF128.LIMBS)
    BF128.mul(out, outOff, in, inOff, cA, 0)
    BF128.mul(t, 0, in, inOff + 1 * BF128.LIMBS, cB, 0)
    BF128.addInPlace(out, outOff, t, 0)
    BF128.mul(t, 0, in, inOff + 2 * BF128.LIMBS, cC, 0)
    BF128.addInPlace(out, outOff, t, 0)
    BF128.mul(t, 0, in, inOff + 3 * BF128.LIMBS, cD, 0)
    BF128.addInPlace(out, outOff, t, 0)
    }

    static public func mixRow192(out: Array<Int64>, outOff: Int64, in: Array<Int64>, inOff: Int64, cA: Array<Int64>, cB: Array<Int64>, cC: Array<Int64>, cD: Array<Int64>) {
    let t: Array<Int64> = Array<Int64>(BF192.LIMBS)
    BF192.mul(out, outOff, in, inOff, cA, 0)
    BF192.mul(t, 0, in, inOff + 1 * BF192.LIMBS, cB, 0)
    BF192.addInPlace(out, outOff, t, 0)
    BF192.mul(t, 0, in, inOff + 2 * BF192.LIMBS, cC, 0)
    BF192.addInPlace(out, outOff, t, 0)
    BF192.mul(t, 0, in, inOff + 3 * BF192.LIMBS, cD, 0)
    BF192.addInPlace(out, outOff, t, 0)
    }

    static public func mixRow256(out: Array<Int64>, outOff: Int64, in: Array<Int64>, inOff: Int64, cA: Array<Int64>, cB: Array<Int64>, cC: Array<Int64>, cD: Array<Int64>) {
    let t: Array<Int64> = Array<Int64>(BF256.LIMBS)
    BF256.mul(out, outOff, in, inOff, cA, 0)
    BF256.mul(t, 0, in, inOff + 1 * BF256.LIMBS, cB, 0)
    BF256.addInPlace(out, outOff, t, 0)
    BF256.mul(t, 0, in, inOff + 2 * BF256.LIMBS, cC, 0)
    BF256.addInPlace(out, outOff, t, 0)
    BF256.mul(t, 0, in, inOff + 3 * BF256.LIMBS, cD, 0)
    BF256.addInPlace(out, outOff, t, 0)
    }

    static public func invAffineSrc(bitI: Int64, offset: Int64): Int64 {
    // offsets: -1, -3, -6 mod 8
    -6 mod 8        return ((bitI - offset) + 8) & 7
    }

    static public func xtime128(aBits: Array<Int8>, aTag: Array<Int64>, bBits: Array<Int8>, bTag: Array<Int64>, r: Int64) {
    // b[0] = a[7];      b[1] = a[0] ^ a[7]; b[2] = a[1];      b[3] = a[2] ^ a[7];
    ^ a[7]
    // b[4] = a[3] ^ a[7]; b[5] = a[4]; b[6] = a[5];           b[7] = a[6];
    = a[6]
    let ab: Int64 = r * 8
    bBits[ab + 0] = aBits[ab + 7]
    bBits[ab + 1] = (byte)((aBits[ab + 0] ^ aBits[ab + 7]) & 1)
    bBits[ab + 2] = aBits[ab + 1]
    bBits[ab + 3] = (byte)((aBits[ab + 2] ^ aBits[ab + 7]) & 1)
    bBits[ab + 4] = (byte)((aBits[ab + 3] ^ aBits[ab + 7]) & 1)
    bBits[ab + 5] = aBits[ab + 4]
    bBits[ab + 6] = aBits[ab + 5]
    bBits[ab + 7] = aBits[ab + 6]
    let abL: Int64 = ab * BF128.LIMBS
    Array::copyOf(aTag,  BF128.LIMBS)
    BF128.append(bTag, abL + 1 * BF128.LIMBS, aTag, (ab + 0) * BF128.LIMBS,            aTag, (ab + 7) * BF128.LIMBS)
    Array::copyOf(aTag,  BF128.LIMBS)
    BF128.append(bTag, abL + 3 * BF128.LIMBS, aTag, (ab + 2) * BF128.LIMBS,            aTag, (ab + 7) * BF128.LIMBS)
    BF128.append(bTag, abL + 4 * BF128.LIMBS, aTag, (ab + 3) * BF128.LIMBS,            aTag, (ab + 7) * BF128.LIMBS)
    Array::copyOf(aTag,  BF128.LIMBS)
    Array::copyOf(aTag,  BF128.LIMBS)
    Array::copyOf(aTag,  BF128.LIMBS)
    }

    static public func xtime192(aBits: Array<Int8>, aTag: Array<Int64>, bBits: Array<Int8>, bTag: Array<Int64>, r: Int64) {
    let ab: Int64 = r * 8
    bBits[ab + 0] = aBits[ab + 7]
    bBits[ab + 1] = (byte)((aBits[ab + 0] ^ aBits[ab + 7]) & 1)
    bBits[ab + 2] = aBits[ab + 1]
    bBits[ab + 3] = (byte)((aBits[ab + 2] ^ aBits[ab + 7]) & 1)
    bBits[ab + 4] = (byte)((aBits[ab + 3] ^ aBits[ab + 7]) & 1)
    bBits[ab + 5] = aBits[ab + 4]
    bBits[ab + 6] = aBits[ab + 5]
    bBits[ab + 7] = aBits[ab + 6]
    let abL: Int64 = ab * BF192.LIMBS
    Array::copyOf(aTag,  BF192.LIMBS)
    BF192.append(bTag, abL + 1 * BF192.LIMBS, aTag, (ab + 0) * BF192.LIMBS,            aTag, (ab + 7) * BF192.LIMBS)
    Array::copyOf(aTag,  BF192.LIMBS)
    BF192.append(bTag, abL + 3 * BF192.LIMBS, aTag, (ab + 2) * BF192.LIMBS,            aTag, (ab + 7) * BF192.LIMBS)
    BF192.append(bTag, abL + 4 * BF192.LIMBS, aTag, (ab + 3) * BF192.LIMBS,            aTag, (ab + 7) * BF192.LIMBS)
    Array::copyOf(aTag,  BF192.LIMBS)
    Array::copyOf(aTag,  BF192.LIMBS)
    Array::copyOf(aTag,  BF192.LIMBS)
    }

    static public func xtime256(aBits: Array<Int8>, aTag: Array<Int64>, bBits: Array<Int8>, bTag: Array<Int64>, r: Int64) {
    let ab: Int64 = r * 8
    bBits[ab + 0] = aBits[ab + 7]
    bBits[ab + 1] = (byte)((aBits[ab + 0] ^ aBits[ab + 7]) & 1)
    bBits[ab + 2] = aBits[ab + 1]
    bBits[ab + 3] = (byte)((aBits[ab + 2] ^ aBits[ab + 7]) & 1)
    bBits[ab + 4] = (byte)((aBits[ab + 3] ^ aBits[ab + 7]) & 1)
    bBits[ab + 5] = aBits[ab + 4]
    bBits[ab + 6] = aBits[ab + 5]
    bBits[ab + 7] = aBits[ab + 6]
    let abL: Int64 = ab * BF256.LIMBS
    Array::copyOf(aTag,  BF256.LIMBS)
    BF256.append(bTag, abL + 1 * BF256.LIMBS, aTag, (ab + 0) * BF256.LIMBS,            aTag, (ab + 7) * BF256.LIMBS)
    Array::copyOf(aTag,  BF256.LIMBS)
    BF256.append(bTag, abL + 3 * BF256.LIMBS, aTag, (ab + 2) * BF256.LIMBS,            aTag, (ab + 7) * BF256.LIMBS)
    BF256.append(bTag, abL + 4 * BF256.LIMBS, aTag, (ab + 3) * BF256.LIMBS,            aTag, (ab + 7) * BF256.LIMBS)
    Array::copyOf(aTag,  BF256.LIMBS)
    Array::copyOf(aTag,  BF256.LIMBS)
    Array::copyOf(aTag,  BF256.LIMBS)
    }

    static public func bitwiseMixRowBit128(out: Array<Int8>, outTag: Array<Int64>, dstByte: Int64, ib: Int64, bBits: Array<Int8>, bTag: Array<Int64>, aBits: Array<Int8>, aTag: Array<Int64>, rB0: Int64, rA1: Int64, rA2: Int64, rB1: Int64, rALast: Int64) {
    let outIdx: Int64 = (dstByte * 8 + ib)
    out[outIdx] = (byte)((bBits[rB0 * 8 + ib]            ^ aBits[rA1 * 8 + ib]            ^ aBits[rA2 * 8 + ib]            ^ bBits[rB1 * 8 + ib]            ^ aBits[rALast * 8 + ib]) & 1)
    BF128.append(outTag, outIdx * BF128.LIMBS,            bTag, (rB0 * 8 + ib) * BF128.LIMBS, aTag, (rA1 * 8 + ib) * BF128.LIMBS)
    BF128.addInPlace(outTag, outIdx * BF128.LIMBS, aTag, (rA2 * 8 + ib) * BF128.LIMBS)
    BF128.addInPlace(outTag, outIdx * BF128.LIMBS, bTag, (rB1 * 8 + ib) * BF128.LIMBS)
    BF128.addInPlace(outTag, outIdx * BF128.LIMBS, aTag, (rALast * 8 + ib) * BF128.LIMBS)
    }

    static public func bitwiseMixRowBit192(out: Array<Int8>, outTag: Array<Int64>, dstByte: Int64, ib: Int64, bBits: Array<Int8>, bTag: Array<Int64>, aBits: Array<Int8>, aTag: Array<Int64>, rB0: Int64, rA1: Int64, rA2: Int64, rB1: Int64, rALast: Int64) {
    let outIdx: Int64 = (dstByte * 8 + ib)
    out[outIdx] = (byte)((bBits[rB0 * 8 + ib]            ^ aBits[rA1 * 8 + ib]            ^ aBits[rA2 * 8 + ib]            ^ bBits[rB1 * 8 + ib]            ^ aBits[rALast * 8 + ib]) & 1)
    BF192.append(outTag, outIdx * BF192.LIMBS,            bTag, (rB0 * 8 + ib) * BF192.LIMBS, aTag, (rA1 * 8 + ib) * BF192.LIMBS)
    BF192.addInPlace(outTag, outIdx * BF192.LIMBS, aTag, (rA2 * 8 + ib) * BF192.LIMBS)
    BF192.addInPlace(outTag, outIdx * BF192.LIMBS, bTag, (rB1 * 8 + ib) * BF192.LIMBS)
    BF192.addInPlace(outTag, outIdx * BF192.LIMBS, aTag, (rALast * 8 + ib) * BF192.LIMBS)
    }

    static public func bitwiseMixRowBit256(out: Array<Int8>, outTag: Array<Int64>, dstByte: Int64, ib: Int64, bBits: Array<Int8>, bTag: Array<Int64>, aBits: Array<Int8>, aTag: Array<Int64>, rB0: Int64, rA1: Int64, rA2: Int64, rB1: Int64, rALast: Int64) {
    let outIdx: Int64 = (dstByte * 8 + ib)
    out[outIdx] = (byte)((bBits[rB0 * 8 + ib]            ^ aBits[rA1 * 8 + ib]            ^ aBits[rA2 * 8 + ib]            ^ bBits[rB1 * 8 + ib]            ^ aBits[rALast * 8 + ib]) & 1)
    BF256.append(outTag, outIdx * BF256.LIMBS,            bTag, (rB0 * 8 + ib) * BF256.LIMBS, aTag, (rA1 * 8 + ib) * BF256.LIMBS)
    BF256.addInPlace(outTag, outIdx * BF256.LIMBS, aTag, (rA2 * 8 + ib) * BF256.LIMBS)
    BF256.addInPlace(outTag, outIdx * BF256.LIMBS, bTag, (rB1 * 8 + ib) * BF256.LIMBS)
    BF256.addInPlace(outTag, outIdx * BF256.LIMBS, aTag, (rALast * 8 + ib) * BF256.LIMBS)
    }

    static public func bitwiseMixRowKey128(outKey: Array<Int64>, dstByte: Int64, ib: Int64, bKey: Array<Int64>, aKey: Array<Int64>, rB0: Int64, rA1: Int64, rA2: Int64, rB1: Int64, rALast: Int64) {
    let outIdx: Int64 = (dstByte * 8 + ib) * BF128.LIMBS
    BF128.append(outKey, outIdx, bKey, (rB0 * 8 + ib) * BF128.LIMBS, aKey, (rA1 * 8 + ib) * BF128.LIMBS)
    BF128.addInPlace(outKey, outIdx, aKey, (rA2 * 8 + ib) * BF128.LIMBS)
    BF128.addInPlace(outKey, outIdx, bKey, (rB1 * 8 + ib) * BF128.LIMBS)
    BF128.addInPlace(outKey, outIdx, aKey, (rALast * 8 + ib) * BF128.LIMBS)
    }

    static public func bitwiseMixRowKey192(outKey: Array<Int64>, dstByte: Int64, ib: Int64, bKey: Array<Int64>, aKey: Array<Int64>, rB0: Int64, rA1: Int64, rA2: Int64, rB1: Int64, rALast: Int64) {
    let outIdx: Int64 = (dstByte * 8 + ib) * BF192.LIMBS
    BF192.append(outKey, outIdx, bKey, (rB0 * 8 + ib) * BF192.LIMBS, aKey, (rA1 * 8 + ib) * BF192.LIMBS)
    BF192.addInPlace(outKey, outIdx, aKey, (rA2 * 8 + ib) * BF192.LIMBS)
    BF192.addInPlace(outKey, outIdx, bKey, (rB1 * 8 + ib) * BF192.LIMBS)
    BF192.addInPlace(outKey, outIdx, aKey, (rALast * 8 + ib) * BF192.LIMBS)
    }

    static public func bitwiseMixRowKey256(outKey: Array<Int64>, dstByte: Int64, ib: Int64, bKey: Array<Int64>, aKey: Array<Int64>, rB0: Int64, rA1: Int64, rA2: Int64, rB1: Int64, rALast: Int64) {
    let outIdx: Int64 = (dstByte * 8 + ib) * BF256.LIMBS
    BF256.append(outKey, outIdx, bKey, (rB0 * 8 + ib) * BF256.LIMBS, aKey, (rA1 * 8 + ib) * BF256.LIMBS)
    BF256.addInPlace(outKey, outIdx, aKey, (rA2 * 8 + ib) * BF256.LIMBS)
    BF256.addInPlace(outKey, outIdx, bKey, (rB1 * 8 + ib) * BF256.LIMBS)
    BF256.addInPlace(outKey, outIdx, aKey, (rALast * 8 + ib) * BF256.LIMBS)
    }

}