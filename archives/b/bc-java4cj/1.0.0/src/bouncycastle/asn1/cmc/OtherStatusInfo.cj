// OtherStatusInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.OtherStatusInfo
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::util::Exceptions
use std::io

class OtherStatusInfo {

    static public func getInstance(obj: Any): OtherStatusInfo {
    if (obj instanceof OtherStatusInfo)        {
            return (OtherStatusInfo) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Encodable asn1Value = ((ASN1Encodable)obj).toASN1Primitive();

            if (asn1Value instanceof ASN1Integer) // CMCFail info is an asn1 integer.
            {
                return new OtherStatusInfo(CMCFailInfo.getInstance(asn1Value));
            }
            else if (asn1Value instanceof ASN1Sequence) // PendInfo is a sequence.
            {
                if (((ASN1Sequence)asn1Value).getObjectAt(0) instanceof ASN1ObjectIdentifier)
                {
                    return new OtherStatusInfo(ExtendedFailInfo.getInstance(asn1Value));
                }
                return new OtherStatusInfo(PendInfo.getInstance(asn1Value)) {
        ;
            }
    }
    else if (obj instanceof byte[])        {
            try
            {
                return getInstance(ASN1Primitive.fromByteArray((byte[])obj));
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("parsing error", e);
            }
        }
    throw new IllegalArgumentException("unknown object in getInstance(): " + obj.type.getName())
    }

    public func isPendingInfo(): Bool {
    return pendInfo != null
    }

    public func isFailInfo(): Bool {
    return failInfo != null
    }

    public func isExtendedFailInfo(): Bool {
    return extendedFailInfo != null
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (pendInfo != null)        {
            return pendInfo.toASN1Primitive() {
    }
    else if (failInfo != null)        {
            return failInfo.toASN1Primitive();
        }
    return extendedFailInfo.toASN1Primitive()
    }

}