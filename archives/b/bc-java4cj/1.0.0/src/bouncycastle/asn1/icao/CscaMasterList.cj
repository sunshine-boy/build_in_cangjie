// CscaMasterList.cj — 自动翻译
// 源: org.bouncycastle.asn1.icao.CscaMasterList
// 模块: bouncycastle::asn1::icao

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::x509::Certificate

class CscaMasterList {

    static public func getInstance(obj: Any): CscaMasterList {
    if (obj instanceof CscaMasterList)        {
            return (CscaMasterList) {
        obj
    }
    else if (obj != null)        {
            return new CscaMasterList(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getVersion(): Int64 {
    return version.intValueExact()
    }

    public func getCertStructs(): Array<Certificate> {
    return copyCertList(certList)
    }

    public func copyCertList(orig: Array<Certificate>): Array<Certificate> {
    let certs: Array<Certificate> = Array<Certificate>(orig.size)
    var i = 0
    while (i != certs.size) {
        certs[i] = orig[i]
        i++
    }
    return certs
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(version, new DERSet(certList))
    }

}