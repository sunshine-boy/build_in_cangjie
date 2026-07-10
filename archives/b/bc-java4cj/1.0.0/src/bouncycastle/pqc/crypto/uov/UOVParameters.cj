// UOVParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.uov.UOVParameters
// 模块: bouncycastle::pqc::crypto::uov

class UOVParameters {

    public func getName(): String {
    return name
    }

    public func getGfSize(): Int64 {
    return gfSize
    }

    public func isGF16(): Bool {
    return gfSize == GF_16
    }

    public func getN(): Int64 {
    return n
    }

    public func getM(): Int64 {
    return m
    }

    public func getO(): Int64 {
    return m
    }

    public func getV(): Int64 {
    return v
    }

    public func getHashLen(): Int64 {
    return hashLen
    }

    public func getVariant(): Int64 {
    return variant
    }

    public func isCompressedPublicKey(): Bool {
    return variant != VARIANT_CLASSIC
    }

    public func isCompressedSecretKey(): Bool {
    return variant == VARIANT_PKC_SKC
    }

    public func packedBytes(numElements: Int64): Int64 {
    return (if(isGF16()) { ((numElements + 1) >>> 1) } else { numElements })
    }

    public func getVByte(): Int64 {
    return packedBytes(v)
    }

    public func getOByte(): Int64 {
    return packedBytes(m)
    }

    public func getNByte(): Int64 {
    return packedBytes(n)
    }

    public func getMByte(): Int64 {
    return getOByte()
    }

    public func getSignatureBytes(): Int64 {
    return getNByte() + SALT_BYTES
    }

    public func getPkP1Bytes(): Int64 {
    return getOByte() * (v * (v + 1) / 2)
    }

    public func getPkP2Bytes(): Int64 {
    return getOByte() * v * m
    }

    public func getPkP3Bytes(): Int64 {
    return getOByte() * (m * (m + 1) / 2)
    }

    public func getClassicPublicKeyBytes(): Int64 {
    return getPkP1Bytes() + getPkP2Bytes() + getPkP3Bytes()
    }

    public func getCompressedPublicKeyBytes(): Int64 {
    return PK_SEED_BYTES + getPkP3Bytes()
    }

    public func getPublicKeyBytes(): Int64 {
    return (if(isCompressedPublicKey()) { getCompressedPublicKeyBytes() } else { getClassicPublicKeyBytes() })
    }

    public func getOMapBytes(): Int64 {
    return getVByte() * m
    }

    public func getClassicSecretKeyBytes(): Int64 {
    return SK_SEED_BYTES + getOMapBytes() + getPkP1Bytes() + getPkP2Bytes()
    }

    public func getCompressedSecretKeyBytes(): Int64 {
    return SK_SEED_BYTES
    }

    public func getSecretKeyBytes(): Int64 {
    return (if(isCompressedSecretKey()) { getCompressedSecretKeyBytes() } else { getClassicSecretKeyBytes() })
    }

}