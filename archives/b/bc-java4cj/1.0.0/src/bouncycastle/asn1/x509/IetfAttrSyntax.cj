// IetfAttrSyntax.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.IetfAttrSyntax
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class IetfAttrSyntax {

    static public func getInstance(obj: Any): IetfAttrSyntax {
    if (obj instanceof IetfAttrSyntax)        {
            return (IetfAttrSyntax) {
        obj
    }
    if (obj != null)        {
            return new IetfAttrSyntax(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getPolicyAuthority(): GeneralNames {
    return policyAuthority
    }

    public func getValueType(): Int64 {
    return valueChoice
    }

    public func getValues(): Array<Any> {
    if (this.getValueType() == VALUE_OCTETS)        {
            ASN1OctetString[] tmp = new ASN1OctetString[values.size];
            
            for (int i = 0; i != tmp.size; i++)
            {
                tmp[i] = (ASN1OctetString)values.elementAt(i) {
        ;
            }
            
            return tmp
    }
    else if (this.getValueType() == VALUE_OID)        {
            ASN1ObjectIdentifier[] tmp = new ASN1ObjectIdentifier[values.size];
            
            for (int i = 0; i != tmp.size; i++)
            {
                tmp[i] = (ASN1ObjectIdentifier)values.elementAt(i);
            }
            
            return tmp;
        }
    else        {
            ASN1UTF8String[] tmp = new ASN1UTF8String[values.size];
            
            for (int i = 0; i != tmp.size; i++)
            {
                tmp[i] = (ASN1UTF8String)values.elementAt(i);
            }
            
            return tmp;
        }
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (policyAuthority != null)        {
            v.append(new DERTaggedObject(0, policyAuthority)) {
    }
    {
            ASN1EncodableVector v2 = new ASN1EncodableVector(values.size);

            for (Enumeration i = values.elements(); i.hasMoreElements();)
            {
                v2.append((ASN1Encodable)i.nextElement());
            }
    
            v.append(new DERSequence(v2));
        }
    return DERSequence(v)
    }

}