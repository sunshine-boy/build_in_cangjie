// HashedId.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.HashedId
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::util::Arrays

class HashedId {

    public func getHashBytes(): Array<Int8> {
    return Arrays.clone(id)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DEROctetString(id)
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    if (!super == o) {
        return false
    }
    let hashedId: HashedId = (o as HashedId)
    return java.util.Arrays == id, hashedId.id
    }

    public func hashCode(): Int64 {
    let result: Int64 = super.hash()
    result = 31 * result + java.util.Arrays.hashCode(id)
    return result
    }

}