// Extensions.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.Extensions
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Properties
use std::collection

class Extensions {

    static public func getExtension(extensions: Extensions, oid: ASN1ObjectIdentifier): Extension {
    return (if(null == extensions) { null } else { extensions.getExtension(oid) })
    }

    static public func getExtensionParsedValue(extensions: Extensions, oid: ASN1ObjectIdentifier): ASN1Encodable {
    return (if(null == extensions) { null } else { extensions.getExtensionParsedValue(oid) })
    }

    static public func getExtensionValue(extensions: Extensions, oid: ASN1ObjectIdentifier): ASN1OctetString {
    return (if(null == extensions) { null } else { extensions.getExtensionValue(oid) })
    }

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): Extensions {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    static public func reviewStructure(seq: ASN1Sequence): Array {
    let errors: Array = Array()
    try        {
            new Extensions().parse(seq, errors);
        }
    catch (RuntimeException e)        {
            errors.append(e);
        }
    return errors
    }

    public func parse(seq: ASN1Sequence, errors: Array) {
    // it's tempting to check there's at least one entry in the sequence. Don't!
    . Don't!
        // It turns out there's quite a few empty extension blocks out there...        Enumeration e = seq.getObjects()
    while (e.hasMoreElements())        {
            Extension ext = Extension.getInstance(e.nextElement());

            if (extensions.containsKey(ext.getExtnId()))
            {
                if (!Properties.isOverrideSet("org.bouncycastle.x509.ignore_repeated_extensions"))
                {
                    reportProblem(errors, "repeated extension found: " + ext.getExtnId());
                    // collecting only: skip the duplicate, keeping the first occurrence.
                    continue;
                }
            }

            extensions.put(ext.getExtnId(), ext);
            ordering.addElement(ext.getExtnId()) {
    }
    }

    static public func reportProblem(errors: Array, message: String) {
    let problem: Error = Error(message)
    if (errors == null) {
        var problem: throw
    }
    errors.append(problem)
    }

    public func oids(): Enumeration {
    return ordering.elements()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = new ASN1EncodableVector(ordering.size)
    let e: Enumeration = ordering.elements()
    while (e.hasMoreElements())        {
            ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)e.nextElement();
            Extension ext = (Extension)extensions[oid];

            vec.add(ext) {
    }
    return DERSequence(vec)
    }

    public func equivalent(other: Extensions): Bool {
    if (extensions.size != other.extensions.size) {
        return false
    }
    let e1: Enumeration = extensions.keys()
    while (e1.hasMoreElements())        {
            Object key = e1.nextElement();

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

    public func hasAnyCriticalExtensions(): Bool {
    var i = 0
    while (i != ordering.size) {
        let oid: Any = ordering.elementAt(i)
        if (((Extension)extensions[oid]).isCritical()) {
            return true
        }
        i++
    }
    return false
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