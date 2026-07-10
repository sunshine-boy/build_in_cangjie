// CMCPublicationInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.CMCPublicationInfo
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::crmf::PKIPublicationInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class CMCPublicationInfo {

    static public func getInstance(o: Any): CMCPublicationInfo {
    if (o instanceof CMCPublicationInfo)        {
            return (CMCPublicationInfo) {
        o
    }
    if (o != null)        {
            return new CMCPublicationInfo(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getHashAlg(): AlgorithmIdentifier {
    return hashAlg
    }

    public func getPubInfo(): PKIPublicationInfo {
    return pubInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(hashAlg)
    v.append(certHashes)
    v.append(pubInfo)
    return DERSequence(v)
    }

}