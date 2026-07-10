// MetaData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.MetaData
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String

class MetaData {

    static public func getInstance(obj: Any): MetaData {
    if (obj instanceof MetaData)        {
            return (MetaData) {
        obj
    }
    else if (obj != null)        {
            return new MetaData(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(hashProtected)
    if (fileName != null)        {
            v.add(fileName) {
    }
    if (mediaType != null)        {
            v.add(mediaType) {
    }
    if (otherMetaData != null)        {
            v.add(otherMetaData) {
    }
    return DERSequence(v)
    }

    public func isHashProtected(): Bool {
    return hashProtected.isTrue()
    }

    public func getFileName(): DERUTF8String {
    return (if((null == fileName || fileName is DERUTF8String)) { (fileName as DERUTF8String) } else { new DERUTF8String(fileName.getString()) })
    }

    public func getFileNameUTF8(): ASN1UTF8String {
    return this.fileName
    }

    public func getMediaType(): DERIA5String {
    return (if((null == mediaType || mediaType is DERIA5String)) { (mediaType as DERIA5String) } else { new DERIA5String(mediaType.getString(), false) })
    }

    public func getMediaTypeIA5(): ASN1IA5String {
    return this.mediaType
    }

    public func getOtherMetaData(): Attributes {
    return otherMetaData
    }

}