// CMCUnsignedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.CMCUnsignedData
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class CMCUnsignedData {

    static public func getInstance(o: Any): CMCUnsignedData {
    if (o instanceof CMCUnsignedData)        {
            return (CMCUnsignedData) {
        o
    }
    if (o != null)        {
            return new CMCUnsignedData(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(bodyPartPath)
    v.append(identifier)
    v.append(content)
    return DERSequence(v)
    }

    public func getBodyPartPath(): BodyPartPath {
    return bodyPartPath
    }

    public func getIdentifier(): ASN1ObjectIdentifier {
    return identifier
    }

    public func getContent(): ASN1Encodable {
    return content
    }

}