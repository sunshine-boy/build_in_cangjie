// POPOSigningKeyInput.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.POPOSigningKeyInput
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::SubjectPublicKeyInfo

class POPOSigningKeyInput {

    static public func getInstance(o: Any): POPOSigningKeyInput {
    if (o instanceof POPOSigningKeyInput)        {
            return (POPOSigningKeyInput) {
        o
    }
    if (o != null)        {
            return new POPOSigningKeyInput(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getSender(): GeneralName {
    return sender
    }

    public func getPublicKeyMAC(): PKMACValue {
    return publicKeyMAC
    }

    public func getPublicKey(): SubjectPublicKeyInfo {
    return publicKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (sender != null)        {
            v.append(new DERTaggedObject(false, 0, sender)) {
    }
    else        {
            v.append(publicKeyMAC);
        }
    v.append(publicKey)
    return DERSequence(v)
    }

}