// X500Name.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.X500Name
// 模块: bouncycastle::asn1::x500

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::style::BCStyle
use std::collection

class X500Name {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): X500Name {
    // must be true as choice item
    ice item        return getInstance(ASN1Sequence.getInstance(obj, true))
    }

    public func getRDNs(): Array<RDN> {
    let rv: Array<RDN> = Array<RDN>(this.rdns.size)
    Array::copyOf(this.rdns,  this.rdns.size)
    return rv
    }

    public func getAttributeTypes(): Array<ASN1ObjectIdentifier> {
    let count: Int64 = rdns.size, totalSize = 0
    for (i in 0..count) {
        let rdn: RDN = rdns[i]
        totalSize += rdn.size
    }
    let oids: Array<ASN1ObjectIdentifier> = Array<ASN1ObjectIdentifier>(totalSize)
    let oidsOff: Int64 = 0
    for (i in 0..count) {
        let rdn: RDN = rdns[i]
        oidsOff += rdn.collectAttributeTypes(oids, oidsOff)
    }
    return oids
    }

    public func toASN1Primitive(): ASN1Primitive {
    return rdnSeq
    }

    public func hashCode(): Int64 {
    if (isHashCodeCalculated) {
        return hashCodeValue
    }
    hashCodeValue = style.calculateHashCode(this)
    isHashCodeCalculated = true
    return hashCodeValue
    }

    public func equals(obj: Any): Bool {
    if (obj == this) {
        return true
    }
    if (!(obj instanceof X500Name || obj instanceof ASN1Sequence)) {
        return false
    }
    let derO: ASN1Primitive = ((ASN1Encodable)obj).toASN1Primitive()
    if (this.toASN1Primitive().equals(derO)) {
        return true
    }
    try        {
            return style.areEqual(this, new X500Name(ASN1Sequence.getInstance(((ASN1Encodable)obj).toASN1Primitive())));
        }
    catch (Exception e)        {
            return false;
        }
    }

    public func toString(): String {
    return style.toString(this)
    }

    static public func setDefaultStyle(style: X500NameStyle) {
    if (style == null)        {
            throw new NullPointerException("cannot set style to null") {
    }
    defaultStyle = style
    }

    static public func getDefaultStyle(): X500NameStyle {
    return defaultStyle
    }

}