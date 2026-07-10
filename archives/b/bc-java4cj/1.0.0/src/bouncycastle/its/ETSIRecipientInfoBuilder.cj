// ETSIRecipientInfoBuilder.cj — 自动翻译
// 源: org.bouncycastle.its.ETSIRecipientInfoBuilder
// 模块: bouncycastle::its

use bouncycastle::oer::its::ieee1609dot2::PKRecipientInfo
use bouncycastle::oer::its::ieee1609dot2::RecipientInfo
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8

class ETSIRecipientInfoBuilder {

    public func build(secretKey: Array<Int8>): RecipientInfo {
    try        {
            return RecipientInfo.certRecipInfo(PKRecipientInfo.builder()
                .setRecipientId(new HashedId8(recipientID))
                .setEncKey(keyWrapper.wrap(secretKey))
                .createPKRecipientInfo());
        }
    catch (Exception ex)        {
            throw new RuntimeException(ex.getMessage(), ex);
        }
    }

}