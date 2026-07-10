// X500NameBuilder.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.X500NameBuilder
// 模块: bouncycastle::asn1::x500

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x500::style::BCStyle
use std::collection

class for {

    public func getStyle(): X500NameStyle {
    return style
    }

    public func addRDN(oid: ASN1ObjectIdentifier, value: String): X500NameBuilder {
    this.addRDN(oid, style.stringToValue(oid, value))
    return this
    }

    public func addMultiValuedRDN(oids: Array<ASN1ObjectIdentifier>, values: Array<String>): X500NameBuilder {
    let vals: Array<ASN1Encodable> = Array<ASN1Encodable>(values.size)
    var i = 0
    while (i != vals.size) {
        vals[i] = style.stringToValue(oids[i], values[i])
        i++
    }
    return addMultiValuedRDN(oids, vals)
    }

    public func build(): X500Name {
    return new X500Name(style, buildRDNs())
    }

    public func buildRDNs(): Array<RDN> {
    let vals: Array<RDN> = Array<RDN>(rdns.size)
    var i = 0
    while (i != vals.size) {
        vals[i] = (RDN)rdns.elementAt(i)
        i++
    }
    return vals
    }

}