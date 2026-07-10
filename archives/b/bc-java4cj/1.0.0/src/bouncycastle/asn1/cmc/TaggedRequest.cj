// TaggedRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.TaggedRequest
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::crmf::CertReqMsg
use std::io

class TaggedRequest {

    static public func getInstance(obj: Any): TaggedRequest {
    if (obj instanceof TaggedRequest)        {
            return (TaggedRequest) {
        obj
    }
    if (obj != null)        {
            if (obj instanceof ASN1Encodable)
            {
                ASN1TaggedObject asn1Prim = ASN1TaggedObject.getInstance(((ASN1Encodable)obj).toASN1Primitive());

                switch (asn1Prim.getTagNo())
                {
                case 0:
                    return new TaggedRequest(TaggedCertificationRequest.getInstance(asn1Prim, false));
                case 1:
                    return new TaggedRequest(CertReqMsg.getInstance(asn1Prim, false));
                case 2:
                    return new TaggedRequest(ASN1Sequence.getInstance(asn1Prim, false));
                default:
                    throw new IllegalArgumentException("unknown tag in getInstance(): " + asn1Prim.getTagNo());
                }
            }
            if (obj instanceof byte[])
            {
                try
                {
                    return getInstance(ASN1Primitive.fromByteArray((byte[])obj));
                }
                catch (IOException e)
                {
                    throw new IllegalArgumentException("unknown encoding in getInstance()");
                }
            }
            throw new IllegalArgumentException("unknown object in getInstance(): " + obj.type.getName()) {
    }
    return null
    }

    public func getTagNo(): Int64 {
    return tagNo
    }

    public func getValue(): ASN1Encodable {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(false, tagNo, value)
    }

}