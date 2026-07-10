// PublicKeyDataObject.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.PublicKeyDataObject
// 模块: bouncycastle::asn1::eac

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence

class PublicKeyDataObject {

    static public func getInstance(obj: Any): PublicKeyDataObject {
    if (obj instanceof PublicKeyDataObject)        {
            return (PublicKeyDataObject) {
        obj
    }
    if (obj != null)        {
            ASN1Sequence seq = ASN1Sequence.getInstance(obj);
            ASN1ObjectIdentifier usage = ASN1ObjectIdentifier.getInstance(seq.getObjectAt(0));

            if (usage.on(EACObjectIdentifiers.id_TA_ECDSA))
            {
                return new ECDSAPublicKey(seq);
            }
            else
            {
                return new RSAPublicKey(seq) {
        ;
            }
    }
    return null
    }

}