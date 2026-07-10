// DigestUtil.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.xmss.DigestUtil
// 模块: bouncycastle::pqc::jcajce::provider::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::pqc::jcajce::spec::XMSSParameterSpec

class DigestUtil {

    static public func getDigestResult(digest: Digest): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    return hash
    }

    static public func getXMSSDigestName(treeDigest: ASN1ObjectIdentifier): String {
    if (treeDigest == NISTObjectIdentifiers.id_sha256) {
        return XMSSParameterSpec.SHA256
    }
    if (treeDigest == NISTObjectIdentifiers.id_sha512) {
        return XMSSParameterSpec.SHA512
    }
    if (treeDigest == NISTObjectIdentifiers.id_shake128) {
        return XMSSParameterSpec.SHAKE128
    }
    if (treeDigest == NISTObjectIdentifiers.id_shake256) {
        return XMSSParameterSpec.SHAKE256
    }
    throw Error("unrecognized digest OID: " + treeDigest)
    }

    public func getAlgorithmName(): String {
    return digest.getAlgorithmName() + "/" + (digest.getDigestSize() * 2 * 8)
    }

    public func getDigestSize(): Int64 {
    return digest.getDigestSize() * 2
    }

    public func update(in: Int8) {
    digest.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    return digest.doFinal(out, outOff, this.getDigestSize())
    }

    public func reset() {
    digest.reset()
    }

}