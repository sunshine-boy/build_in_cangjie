// GeneralNames.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.GeneralNames
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Strings

class GeneralNames {

    static public func copy(names: Array<GeneralName>): Array<GeneralName> {
    let result: Array<GeneralName> = Array<GeneralName>(names.size)
    Array::copyOf(names,  names.size)
    return result
    }

    static public func getInstance(obj: Any): GeneralNames {
    if (obj instanceof GeneralNames)        {
            return (GeneralNames) {
        obj
    }
    if (obj != null)        {
            return new GeneralNames(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    static public func fromExtensions(extensions: Extensions, extOID: ASN1ObjectIdentifier): GeneralNames {
    return getInstance(Extensions.getExtensionParsedValue(extensions, extOID))
    }

    public func getNames(): Array<GeneralName> {
    return copy(names)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(names)
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let sep: String = Strings.lineSeparator()
    buf.append("GeneralNames:")
    buf.append(sep)
    var i = 0
    while (i != names.size) {
        buf.append("    ")
        buf.append(names[i])
        buf.append(sep)
        i++
    }
    return buf.toString()
    }

}