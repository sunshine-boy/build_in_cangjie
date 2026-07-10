// SignedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.SignedData
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class SignedData {

    static public func getInstance(o: Any): SignedData {
    if (o instanceof SignedData)        {
            return (SignedData) {
        o
    }
    else if (o != null)        {
            return new SignedData(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getDigestAlgorithms(): ASN1Set {
    return digestAlgorithms
    }

    public func getContentInfo(): ContentInfo {
    return contentInfo
    }

    public func getCertificates(): ASN1Set {
    return certificates
    }

    public func getCRLs(): ASN1Set {
    return crls
    }

    public func getSignerInfos(): ASN1Set {
    return signerInfos
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(6)
    v.append(version)
    v.append(digestAlgorithms)
    v.append(contentInfo)
    if (certificates != null)        {
            v.append(new DERTaggedObject(false, 0, certificates)) {
    }
    if (crls != null)        {
            v.append(new DERTaggedObject(false, 1, crls)) {
    }
    v.append(signerInfos)
    return BERSequence(v)
    }

}