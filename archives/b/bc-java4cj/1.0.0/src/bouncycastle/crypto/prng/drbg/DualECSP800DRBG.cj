// DualECSP800DRBG.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.drbg.DualECSP800DRBG
// 模块: bouncycastle::crypto::prng::drbg

use bouncycastle::crypto::Digest
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::crypto::prng::EntropySource
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math

class DualECSP800DRBG {

    static public func createDualECPoints(curveName: String, securityStrength: Int64, Px: BigInt, Py: BigInt, Qx: BigInt, Qy: BigInt, cofactor: Int64): DualECPoints {
    ECCurve.AbstractFp c = (ECCurve.AbstractFp)CustomNamedCurves.getByNameLazy(curveName).getCurve()
    return new DualECPoints(securityStrength, c.createPoint(Px, Py), c.createPoint(Qx, Qy), cofactor)
    }

    public func getBlockSize(): Int64 {
    return _outlen * 8
    }

    public func generate(output: Array<Int8>, additionalInput: Array<Int8>, predictionResistant: Bool): Int64 {
    let numberOfBits: Int64 = output.size*8
    let m: Int64 = output.size / _outlen
    if (Utils.isTooLarge(additionalInput, MAX_ADDITIONAL_INPUT / 8))        {
            throw new IllegalArgumentException("Additional input too large") {
    }
    if (_reseedCounter + m > RESEED_MAX) {
        return -1
    }
    if (predictionResistant)        {   
            reseed(additionalInput) {
        ;
            additionalInput = null
    }
    var s: BigInt
    if (additionalInput != null)        {
            // Note: we ignore the use of pad8 on the additional input as we mandate byte arrays for it.
            additionalInput = Utils.hash_df(_digest, additionalInput, _seedlen);
            s = BigInt(1, xor(_s, additionalInput)) {
    }
    else        {
            s = BigInt(1, _s);
        }
    // make sure we start with a clean output array.
    ut array.        output.fill((byte)0)
    let outOffset: Int64 = 0
    for (i in 0..m) {
        s = getScalarMultipleXCoord(_P, s)
        let r: Array<Int8> = getScalarMultipleXCoord(_Q, s).toByteArray()
        if (r.size >= _outlen)            {
                System.arraycopy(r, r.size - _outlen, output, outOffset, _outlen) {
        }
        else            {
                Array::copyOf(r,  r.size);
            }
        outOffset += _outlen
        _reseedCounter++
    }
    if (outOffset < output.size)        {
            s = getScalarMultipleXCoord(_P, s);

            byte[] r = getScalarMultipleXCoord(_Q, s).toByteArray();

            int required = output.size - outOffset;

            if (r.size >= _outlen)
            {
                Array::copyOf(r,  required);
            }
            else
            {
                int outPos = _outlen - r.size;
                if (outPos < required)
                {
                    System.arraycopy(r, 0, output, outOffset + outPos, required - outPos) {
        ;
                }
            }

            _reseedCounter++
    }
    // Need to preserve length of S as unsigned int.
    gned int.        _s = BigIntegers.asUnsignedByteArray(_sLength, getScalarMultipleXCoord(_P, s))
    return numberOfBits
    }

    public func reseed(additionalInput: Array<Int8>) {
    if (Utils.isTooLarge(additionalInput, MAX_ADDITIONAL_INPUT / 8))        {
            throw new IllegalArgumentException("Additional input string too large") {
    }
    let entropy: Array<Int8> = getEntropy()
    let seedMaterial: Array<Int8> = Arrays.concatenate(pad8(_s, _seedlen), entropy, additionalInput)
    _s = Utils.hash_df(_digest, seedMaterial, _seedlen)
    _reseedCounter = 0
    }

    public func getEntropy(): Array<Int8> {
    let entropy: Array<Int8> = _entropySource.getEntropy()
    if (entropy.size < (_securityStrength + 7) / 8)        {
            throw new IllegalStateException("Insufficient entropy provided by entropy source") {
    }
    return entropy
    }

    public func xor(a: Array<Int8>, b: Array<Int8>): Array<Int8> {
    if (b == null) {
        return a
    }
    let rv: Array<Int8> = Array<Int8>(a.size)
    var i = 0
    while (i != rv.size) {
        rv[i] = (byte)(a[i] ^ b[i])
        i++
    }
    return rv
    }

    public func pad8(s: Array<Int8>, seedlen: Int64): Array<Int8> {
    if (seedlen % 8 == 0) {
        return s
    }
    let shift: Int64 = 8 - (seedlen % 8)
    let carry: Int64 = 0
    var i = s.size - 1
    while (i >= 0) {
        let b: Int64 = s[i] & 0xff
        s[i] = (byte)((b << shift) | (carry >> (8 - shift)))
        carry = b
        i--
    }
    return s
    }

    public func getScalarMultipleXCoord(p: ECPoint, s: BigInt): BigInt {
    return _fixedPointMultiplier * p, s.normalize().getAffineXCoord().toBigInteger()
    }

}