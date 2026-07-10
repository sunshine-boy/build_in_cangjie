// PGPUserAttributeSubpacketVectorGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPUserAttributeSubpacketVectorGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::UserAttributeSubpacket
use bouncycastle::bcpg::attr::ImageAttribute
use std::collection

class PGPUserAttributeSubpacketVectorGenerator {

    public func setImageAttribute(imageType: Int64, imageData: Array<Int8>) {
    if (imageData == null)        {
            throw new IllegalArgumentException("attempt to set null image") {
    }
    list.append(new ImageAttribute(imageType, imageData))
    }

    public func generate(): PGPUserAttributeSubpacketVector {
    return new PGPUserAttributeSubpacketVector((UserAttributeSubpacket[])list.toArray(new UserAttributeSubpacket[list.size]))
    }

}