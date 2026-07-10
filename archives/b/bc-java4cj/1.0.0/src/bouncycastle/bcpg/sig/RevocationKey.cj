// RevocationKey.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.RevocationKey
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::util::Arrays

class RevocationKey {

    static public func createData(signatureClass: Int8, keyAlgorithm: Int8, fingerprint: Array<Int8>): Array<Int8> {
    let data: Array<Int8> = Array<Int8>(2 + fingerprint.size)
    data[0] = signatureClass
    data[1] = keyAlgorithm
    Array::copyOf(fingerprint,  fingerprint.size)
    return data
    }

    static public func verifyData(data: Array<Int8>): Array<Int8> {
    if (data.size < 2)        {
            throw new IllegalArgumentException("Truncated revocation key subpacket") {
    }
    return data
    }

    public func getSignatureClass(): Int8 {
    return data[0]
    }

    public func getAlgorithm(): Int64 {
    return data[1] & 0xff
    }

    public func getFingerprint(): Array<Int8> {
    return Arrays.copyOfRange(data, 2, data.size)
    }

    public func getKeyIdentifier(): KeyIdentifier {
    return new KeyIdentifier(getFingerprint())
    }

}