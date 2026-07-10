// CrlEntry.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.CrlEntry
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId

class CrlEntry {

    static public func getInstance(o: Any): CrlEntry {
    if (o instanceof CrlEntry)        {
            return (CrlEntry) {
        o
    }
    if (o != null)        {
            return new CrlEntry(ASN1OctetString.getInstance(o)) {
    }
    return null
    }

}