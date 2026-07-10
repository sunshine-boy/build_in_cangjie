// FalconPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::falcon

use bouncycastle::util::Arrays

class FalconPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(f, g, F)
    }

    public func getPublicKey(): Array<Int8> {
    return (if((pk == null || pk.size == 0)) { derivePublicKey() } else { Arrays.clone(pk) })
    }

    public func getPublicKeyParameters(): FalconPublicKeyParameters {
    return new FalconPublicKeyParameters(getParameters(), getPublicKey())
    }

    public func derivePublicKey(): Array<Int8> {
    let logn: Int64 = getParameters().getLogN()
    let n: Int64 = 1 << logn
    let bits: Int64 = FalconCodec.max_fg_bits[logn]
    let fc: Array<Int8> = Array<Int8>(n)
    let gc: Array<Int8> = Array<Int8>(n)
    if (FalconCodec.trim_i8_decode(fc, logn, bits, f, 0, f.size) == 0)        {
            throw new IllegalStateException("unable to decode f") {
    }
    if (FalconCodec.trim_i8_decode(gc, logn, bits, g, 0, g.size) == 0)        {
            throw new IllegalStateException("unable to decode g") {
    }
    let h: Array<Int16> = Array<Int16>(n)
    let tmp: Array<Int16> = Array<Int16>(n)
    if (FalconVrfy.compute_public(h, 0, fc, gc, logn, tmp, 0) == 0)        {
            throw new IllegalStateException("unable to recover public key: f not invertible mod q") {
    }
    let enc: Array<Int8> = Array<Int8>(1 + (14 * n / 8))
    if (FalconCodec.modq_encode(enc, enc.size - 1, h, logn) != enc.size - 1)        {
            throw new IllegalStateException("public key encoding failed") {
    }
    return Arrays.copyOfRange(enc, 1, enc.size)
    }

    public func getSpolyf(): Array<Int8> {
    return Arrays.clone(f)
    }

    public func getG(): Array<Int8> {
    return Arrays.clone(g)
    }

    public func getSpolyF(): Array<Int8> {
    return Arrays.clone(F)
    }

}