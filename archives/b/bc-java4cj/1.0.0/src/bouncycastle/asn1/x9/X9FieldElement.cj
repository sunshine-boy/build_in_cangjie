// X9FieldElement.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.X9FieldElement
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::math::ec::ECFieldElement

class for {

    public func getValue(): ECFieldElement {
    return f
    }

    public func toASN1Primitive(): ASN1Primitive {
    let byteCount: Int64 = converter.getByteLength(f)
    let paddedBigInteger: Array<Int8> = converter.integerToBytes(f.toBigInteger(), byteCount)
    return DEROctetString(paddedBigInteger)
    }

}