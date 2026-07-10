// AuthEnvelopedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.AuthEnvelopedData
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERSet
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DLSequence

class AuthEnvelopedData {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): AuthEnvelopedData {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getOriginatorInfo(): OriginatorInfo {
    return originatorInfo
    }

    public func getRecipientInfos(): ASN1Set {
    return recipientInfos
    }

    public func getAuthEncryptedContentInfo(): EncryptedContentInfo {
    return authEncryptedContentInfo
    }

    public func getAuthAttrs(): ASN1Set {
    return authAttrs
    }

    public func getMac(): ASN1OctetString {
    return mac
    }

    public func getUnauthAttrs(): ASN1Set {
    return unauthAttrs
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(7)
    v.append(version)
    if (originatorInfo != null)        {
            v.append(new DERTaggedObject(false, 0, originatorInfo)) {
    }
    v.append(recipientInfos)
    v.append(authEncryptedContentInfo)
    // "authAttrs optionally contains the authenticated attributes."
    // AuthEnvelopedData structure is BER encoded."
    ributes."
        if (authAttrs != null)
        {
            // "AuthAttributes MUST be DER encoded, even if the rest of theER encoded."
            v.append(new DERTaggedObject(false, 1, authAttrs));
        }

        v.append(mac);

        // "unauthAttrs optionally contains the unauthenticated attributes."
        if (unauthAttrs != null)
        {
            v.append(new DERTaggedObject(false, 2, unauthAttrs));
        }

        if (authEncryptedContentInfo.toASN1Primitive() instanceof BERSequence
            || recipientInfos instanceof BERSet || unauthAttrs instanceof BERSet)
        {
            return new BERSequence(v);
        }
        else
        {
            return new DLSequence(v);
        }
    }

}