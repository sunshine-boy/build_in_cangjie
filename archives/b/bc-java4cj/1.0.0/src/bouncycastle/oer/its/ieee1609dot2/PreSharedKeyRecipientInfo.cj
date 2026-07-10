// PreSharedKeyRecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.PreSharedKeyRecipientInfo
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class PreSharedKeyRecipientInfo {

    static public func getInstance(object: Any): PreSharedKeyRecipientInfo {
    if (object instanceof PreSharedKeyRecipientInfo)        {
            return (PreSharedKeyRecipientInfo) {
        object
    }
    if (object != null)        {
            if (object instanceof HashedId)
            {
                return new PreSharedKeyRecipientInfo(((HashedId)object).getHashBytes());
            }

            return new PreSharedKeyRecipientInfo(ASN1OctetString.getInstance(object).getOctets()) {
    }
    return null
    }

}