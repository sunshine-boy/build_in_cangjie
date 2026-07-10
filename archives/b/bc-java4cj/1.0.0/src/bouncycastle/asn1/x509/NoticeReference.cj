// NoticeReference.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.NoticeReference
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class NoticeReference {

    static public func convertVector(numbers: Vector): ASN1EncodableVector {
    let av: ASN1EncodableVector = new ASN1EncodableVector(numbers.size)
    let it: Enumeration = numbers.elements()
    while (it.hasMoreElements())        {
            Object o = it.nextElement();
            ASN1Integer di;

            if (o instanceof BigInteger)
            {
                di = new ASN1Integer((BigInteger)o);
            }
            else if (o instanceof Integer)
            {
                di = ((Integero).intValue());
            }
            else
            {
                throw new IllegalArgumentException();
            }

            av.add(di) {
    }
    return av
    }

    static public func getInstance(as: Any): NoticeReference {
    if (as instanceof NoticeReference)      {
          return (NoticeReference) {
        as
    }
    else if (as != null)      {
          return new NoticeReference(ASN1Sequence.getInstance(as));
      }
    return null
    }

    public func getOrganization(): DisplayText {
    return organization
    }

    public func getNoticeNumbers(): Array<ASN1Integer> {
    let tmp: Array<ASN1Integer> = Array<ASN1Integer>(noticeNumbers.size)
    var i = 0
    while (i != noticeNumbers.size) {
        tmp[i] = ASN1Integer.getInstance(noticeNumbers.getObjectAt(i))
        i++
    }
    return tmp
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(organization, noticeNumbers)
    }

}