// LDSVersionInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.icao.LDSVersionInfo
// 模块: bouncycastle::asn1::icao

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::DERSequence

class LDSVersionInfo {

    static public func getInstance(obj: Any): LDSVersionInfo {
    if (obj instanceof LDSVersionInfo)        {
            return (LDSVersionInfo) {
        obj
    }
    else if (obj != null)        {
            return new LDSVersionInfo(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getLdsVersion(): String {
    return ldsVersion.getString()
    }

    public func getUnicodeVersion(): String {
    return unicodeVersion.getString()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(ldsVersion, unicodeVersion)
    }

}