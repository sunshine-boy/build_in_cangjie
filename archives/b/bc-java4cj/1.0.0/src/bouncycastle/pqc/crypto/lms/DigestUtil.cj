// DigestUtil.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.DigestUtil
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHAKEDigest

class DigestUtil {

    static public func createDigest(oid: ASN1ObjectIdentifier, length: Int64): Digest {
    let digest: Digest = createDigest(oid)
    if (NISTObjectIdentifiers.id_shake256_len == oid ||            digest.getDigestSize() != length)        {
            return new WrapperDigest(digest, length) {
    }
    return digest
    }

    public func getAlgorithmName(): String {
    return digest.getAlgorithmName() + "/" + length * 8
    }

    public func getDigestSize(): Int64 {
    return length
    }

    public func update(in: Int8) {
    digest.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let digOut: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(digOut, 0)
    Array::copyOf(digOut,  length)
    return length
    }

    public func reset() {
    digest.reset()
    }

}