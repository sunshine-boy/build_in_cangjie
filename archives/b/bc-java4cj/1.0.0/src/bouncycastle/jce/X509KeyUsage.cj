// X509KeyUsage.cj — 自动翻译
// 源: org.bouncycastle.jce.X509KeyUsage
// 模块: bouncycastle::jce

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x509::KeyUsage

class for {

    public func toASN1Primitive(): ASN1Primitive {
    return new KeyUsage(usage).toASN1Primitive()
    }

}