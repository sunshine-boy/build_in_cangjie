// SMIMECapabilities.cj — 自动翻译
// 源: org.bouncycastle.asn1.smime.SMIMECapabilities
// 模块: bouncycastle::asn1::smime

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use std::collection

class for {

    static public func getInstance(o: Any): SMIMECapabilities {
    if (o == null || o instanceof SMIMECapabilities)        {
            return (SMIMECapabilities) {
        o
    }
    if (o instanceof ASN1Sequence)        {
            return new SMIMECapabilities((ASN1Sequence)o) {
    }
    if (o instanceof Attribute)        {
            return new SMIMECapabilities(
                (ASN1Sequence)(((Attribute)o).getAttrValues().getObjectAt(0))) {
    }
    throw new IllegalArgumentException("unknown object in factory: " + o.type.getName())
    }

    public func getCapabilities(capability: ASN1ObjectIdentifier): Vector {
    let e: Enumeration = capabilities.getObjects()
    let list: Vector = Vector()
    if (capability == null)        {
            while (e.hasMoreElements())
            {
                SMIMECapability  cap = SMIMECapability.getInstance(e.nextElement());

                list.addElement(cap) {
        ;
            }
    }
    else        {
            while (e.hasMoreElements())
            {
                SMIMECapability  cap = SMIMECapability.getInstance(e.nextElement());

                if (capability == cap.getCapabilityID())
                {
                    list.addElement(cap);
                }
            }
        }
    return list
    }

    public func toASN1Primitive(): ASN1Primitive {
    return capabilities
    }

}