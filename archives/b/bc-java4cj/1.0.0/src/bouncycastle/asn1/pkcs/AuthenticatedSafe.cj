// AuthenticatedSafe.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.AuthenticatedSafe
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::DLSequence

class AuthenticatedSafe {

    static public func getInstance(o: Any): AuthenticatedSafe {
    if (o instanceof AuthenticatedSafe)        {
            return (AuthenticatedSafe) {
        o
    }
    if (o != null)        {
            return new AuthenticatedSafe(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getContentInfo(): Array<ContentInfo> {
    return copy(info)
    }

    public func copy(infos: Array<ContentInfo>): Array<ContentInfo> {
    let tmp: Array<ContentInfo> = Array<ContentInfo>(infos.size)
    Array::copyOf(infos,  tmp.size)
    return tmp
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (isBer)        {
            return new BERSequence(info) {
    }
    else        {
            return new DLSequence(info);
        }
    }

}