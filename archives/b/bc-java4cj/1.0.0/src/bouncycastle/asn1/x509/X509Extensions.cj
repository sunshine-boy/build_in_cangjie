// X509Extensions.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.X509Extensions
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use std::collection

class X509Extensions {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): X509Extensions {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func oids(): Enumeration {
    return ordering.elements()
    }

    public func getExtension(oid: ASN1ObjectIdentifier): X509Extension {
    return (extensions[oid] as X509Extension)
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = new ASN1EncodableVector(ordering.size)
    let e: Enumeration = ordering.elements()
    while (e.hasMoreElements())        {
            ASN1EncodableVector v = new ASN1EncodableVector(3);

            ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
            X509Extension ext = (X509Extension)extensions[oid];

            v.append(oid);

            if (ext.isCritical())
            {
                v.append(ASN1Boolean.TRUE);
            }

            v.append(ext.getValue());

            vec.append(new DERSequence(v)) {
    }
    return DERSequence(vec)
    }

    public func equivalent(other: X509Extensions): Bool {
    if (extensions.size != other.extensions.size) {
        return false
    }
    let e1: Enumeration = extensions.keys()
    while (e1.hasMoreElements())        {
            Object  key = e1.nextElement();

            if (!extensions[key].equals(other.extensions[key])) {
        return false
        }
    }
    return true
    }

    public func getExtensionOIDs(): Array<ASN1ObjectIdentifier> {
    return toOidArray(ordering)
    }

    public func getNonCriticalExtensionOIDs(): Array<ASN1ObjectIdentifier> {
    return getExtensionOIDs(false)
    }

    public func getCriticalExtensionOIDs(): Array<ASN1ObjectIdentifier> {
    return getExtensionOIDs(true)
    }

    public func toOidArray(oidVec: Vector): Array<ASN1ObjectIdentifier> {
    let oids: Array<ASN1ObjectIdentifier> = Array<ASN1ObjectIdentifier>(oidVec.size)
    var i = 0
    while (i != oids.size) {
        oids[i] = (ASN1ObjectIdentifier)oidVec.elementAt(i)
        i++
    }
    return oids
    }

}