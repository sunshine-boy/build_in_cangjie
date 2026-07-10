// CRLDistPoint.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.CRLDistPoint
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Strings

class CRLDistPoint {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): CRLDistPoint {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    static public func fromExtensions(extensions: Extensions): CRLDistPoint {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.cRLDistributionPoints))
    }

    public func getDistributionPoints(): Array<DistributionPoint> {
    let dp: Array<DistributionPoint> = Array<DistributionPoint>(seq.size)
    var i = 0
    while (i != seq.size) {
        dp[i] = DistributionPoint.getInstance(seq.getObjectAt(i))
        i++
    }
    return dp
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let sep: String = Strings.lineSeparator()
    buf.append("CRLDistPoint:")
    buf.append(sep)
    DistributionPoint dp[] = getDistributionPoints()
    var i = 0
    while (i != dp.size) {
        buf.append("    ")
        buf.append(dp[i])
        buf.append(sep)
        i++
    }
    return buf.toString()
    }

}