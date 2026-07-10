// EncryptedPrivateKeyData.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.EncryptedPrivateKeyData
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::pkcs::EncryptedPrivateKeyInfo
use bouncycastle::asn1::x509::Certificate

class EncryptedPrivateKeyData {

    static public func getInstance(o: Any): EncryptedPrivateKeyData {
    if (o instanceof EncryptedPrivateKeyData)        {
            return (EncryptedPrivateKeyData) {
        o
    }
    else if (o != null)        {
            return new EncryptedPrivateKeyData(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getCertificateChain(): Array<Certificate> {
    let tmp: Array<Certificate> = Array<Certificate>(certificateChain.size)
    Array::copyOf(certificateChain,  certificateChain.size)
    return tmp
    }

    public func getEncryptedPrivateKeyInfo(): EncryptedPrivateKeyInfo {
    return encryptedPrivateKeyInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(encryptedPrivateKeyInfo, new DERSequence(certificateChain))
    }

}