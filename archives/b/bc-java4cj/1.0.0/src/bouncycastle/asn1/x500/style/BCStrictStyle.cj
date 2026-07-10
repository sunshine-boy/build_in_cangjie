// BCStrictStyle.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.style.BCStrictStyle
// 模块: bouncycastle::asn1::x500::style

use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::X500NameStyle

class BCStrictStyle {

    public func areEqual(name1: X500Name, name2: X500Name): Bool {
    if (name1.size != name2.size) {
        return false
    }
    let rdns1: Array<RDN> = name1.getRDNs()
    let rdns2: Array<RDN> = name2.getRDNs()
    var i = 0
    while (i != rdns1.size) {
        if (!rdnAreEqual(rdns1[i], rdns2[i])) {
            return false
        }
        i++
    }
    return true
    }

}