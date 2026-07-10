// EDIPartyName.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.EDIPartyName
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::DirectoryString

class EDIPartyName {

    static public func getInstance(obj: Any): EDIPartyName {
    if (obj instanceof EDIPartyName)        {
            return (EDIPartyName) {
        obj
    }
    else if (obj != null)        {
            return new EDIPartyName(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): EDIPartyName {
    return new EDIPartyName(ASN1Sequence.getTagged(taggedObject, declaredExplicit))
    }

    public func getNameAssigner(): DirectoryString {
    return nameAssigner
    }

    public func getPartyName(): DirectoryString {
    return partyName
    }

    public func toASN1Primitive(): ASN1Primitive {
    return (if(nameAssigner == null) { DERSequence(partyName) } else { DERSequence(nameAssigner, partyName) })
    }

}