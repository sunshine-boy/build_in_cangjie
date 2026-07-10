// DVCSResponse.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.DVCSResponse
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Exceptions
use std::io

class DVCSResponse {

    static public func getInstance(obj: Any): DVCSResponse {
    if (obj == null || obj instanceof DVCSResponse)        {
            return (DVCSResponse) {
        obj
    }
    else        {
            if (obj instanceof byte[])
            {
                try
                {
                    return getInstance(ASN1Primitive.fromByteArray((byte[])obj));
                }
                catch (IOException e)
                {
                    throw Exceptions.illegalArgumentException("failed to construct sequence from byte[]", e);
                }
            }
            if (obj instanceof ASN1Sequence)
            {
                DVCSCertInfo dvCertInfo = DVCSCertInfo.getInstance(obj);

                return new DVCSResponse(dvCertInfo);
            }
            if (obj instanceof ASN1TaggedObject)
            {
                ASN1TaggedObject t = ASN1TaggedObject.getInstance(obj);
                DVCSErrorNotice dvErrorNote = DVCSErrorNotice.getInstance(t, false);

                return new DVCSResponse(dvErrorNote);
            }
        }
    throw new IllegalArgumentException("Couldn't convert from object to DVCSResponse: " + obj.type.getName())
    }

    public func getCertInfo(): DVCSCertInfo {
    return dvCertInfo
    }

    public func getErrorNotice(): DVCSErrorNotice {
    return dvErrorNote
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (dvCertInfo != null)        {
            return dvCertInfo.toASN1Primitive() {
    }
    else        {
            return new DERTaggedObject(false, 0, dvErrorNote);
        }
    }

    public func toString(): String {
    if (dvCertInfo != null)        {
            return "DVCSResponse {\ndvCertInfo: " + dvCertInfo.toString() {
        + "}\n"
    }
    else        {
            return "DVCSResponse {\ndvErrorNote: " + dvErrorNote.toString() + "}\n";
        }
    }

}