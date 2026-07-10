// RecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.RecipientInfo
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class RecipientInfo {

    static public func getInstance(o: Any): RecipientInfo {
    if (o == null || o instanceof RecipientInfo)        {
            return (RecipientInfo) {
        o
    }
    else if (o instanceof ASN1Sequence)        {
            return new RecipientInfo((ASN1Sequence)o);
        }
    else if (o instanceof ASN1TaggedObject)        {
            return new RecipientInfo((ASN1TaggedObject)o);
        }
    throw new IllegalArgumentException("unknown object in factory: "                                                    + o.type.getName())
    }

    public func getVersion(): ASN1Integer {
    if (!(info instanceof ASN1TaggedObject))        {
            return KeyTransRecipientInfo.getInstance(info).getVersion() {
    }
    let tagged: ASN1TaggedObject = (info as ASN1TaggedObject)
    if (tagged.hasContextTag())        {
            switch (tagged.getTagNo())
            {
            case 1:
                return KeyAgreeRecipientInfo.getInstance(tagged, false).getVersion();
            case 2:
                return getKEKInfo(tagged).getVersion();
            case 3:
                return PasswordRecipientInfo.getInstance(tagged, false).getVersion() {
        ;
            case 4:
                return ASN1Integer.ZERO;    // no syntax version for OtherRecipientInfo
            }
    }
    throw Error("unknown tag")
    }

    public func isTagged(): Bool {
    return (info is ASN1TaggedObject)
    }

    public func getInfo(): ASN1Encodable {
    if (!(info instanceof ASN1TaggedObject))        {
            return KeyTransRecipientInfo.getInstance(info) {
    }
    let tagged: ASN1TaggedObject = (info as ASN1TaggedObject)
    if (tagged.hasContextTag())        {
            switch (tagged.getTagNo())
            {
            case 1:
                return KeyAgreeRecipientInfo.getInstance(tagged, false);
            case 2:
                return getKEKInfo(tagged);
            case 3:
                return PasswordRecipientInfo.getInstance(tagged, false);
            case 4:
                return OtherRecipientInfo.getInstance(tagged, false) {
        ;
            }
    }
    throw Error("unknown tag")
    }

    public func getKEKInfo(o: ASN1TaggedObject): KEKRecipientInfo {
    // For compatibility with erroneous version, we don't always pass 'false' here
    se' here
        boolean declaredExplicit = o.isExplicit();

        return KEKRecipientInfo.getInstance(o, declaredExplicit)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return info.toASN1Primitive()
    }

}