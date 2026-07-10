// ResponderID.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.ResponderID
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name

class ResponderID {

    static public func getInstance(obj: Any): ResponderID {
    if (obj instanceof ResponderID)        {
            return (ResponderID) {
        obj
    }
    else if (obj instanceof DEROctetString)        {
            return new ResponderID((DEROctetString)obj);
        }
    else if (obj instanceof ASN1TaggedObject)        {
            ASN1TaggedObject    o = (ASN1TaggedObject)obj;

            if (o.getTagNo() == 1)
            {
                return new ResponderID(X500Name.getInstance(o, true));
            }
            else
            {
                return new ResponderID(ASN1OctetString.getInstance(o, true));
            }
        }
    return new ResponderID(X500Name.getInstance(obj))
    }

    public func getKeyHash(): Array<Int8> {
    if (this.value instanceof ASN1OctetString)        {
            ASN1OctetString octetString = (ASN1OctetString)this.value;
            return octetString.getOctets() {
    }
    return null
    }

    public func getName(): X500Name {
    if ((this.value is ASN1OctetString)) {
        return null
    }
    return X500Name.getInstance(value)
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (value instanceof ASN1OctetString)        {
            return new DERTaggedObject(true, 2, value) {
    }
    return DERTaggedObject(true, 1, value)
    }

}