// ETSIRecipientID.cj — 自动翻译
// 源: org.bouncycastle.its.ETSIRecipientID
// 模块: bouncycastle::its

use bouncycastle::oer::its::ieee1609dot2::PKRecipientInfo
use bouncycastle::oer::its::ieee1609dot2::RecipientInfo
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8
use bouncycastle::util::Arrays
use bouncycastle::util::Selector

class ETSIRecipientID {

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: ETSIRecipientID = (o as ETSIRecipientID)
    return (if(id != null) { id == that.id } else { that.id == null })
    }

    public func hashCode(): Int64 {
    return (if(id != null) { id.hash() } else { 0 })
    }

    public func match(obj: ETSIRecipientInfo): Bool {
    if (obj.getRecipientInfo().getChoice() == RecipientInfo.certRecipInfo)        {
            PKRecipientInfo objPkInfo = PKRecipientInfo.getInstance(obj.getRecipientInfo().getRecipientInfo());
            return Arrays.areEqual(objPkInfo.getRecipientId().getHashBytes(), this.id.getHashBytes()) {
    }
    return false
    }

    public func clone(): Any {
    return this
    }

}