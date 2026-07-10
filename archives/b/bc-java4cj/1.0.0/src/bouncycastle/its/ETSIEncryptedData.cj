// ETSIEncryptedData.cj — 自动翻译
// 源: org.bouncycastle.its.ETSIEncryptedData
// 模块: bouncycastle::its

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::oer::Element
use bouncycastle::oer::OEREncoder
use bouncycastle::oer::OERInputStream
use bouncycastle::oer::its::etsi103097::EtsiTs103097DataEncrypted
use bouncycastle::oer::its::ieee1609dot2::EncryptedData
use bouncycastle::oer::its::ieee1609dot2::Ieee1609Dot2Content
use bouncycastle::oer::its::ieee1609dot2::RecipientInfo
use bouncycastle::oer::its::template::etsi103097::EtsiTs103097Module
use bouncycastle::util::CollectionStore
use bouncycastle::util::Store
use std::collection
use std::io

class ETSIEncryptedData {

    public func getEncoded(): Array<Int8> {
    return OEREncoder.toByteArray(new EtsiTs103097DataEncrypted(            Ieee1609Dot2Content                .encryptedData(encryptedData)        ), oerDef)
    }

    public func getEncryptedData(): EncryptedData {
    return encryptedData
    }

    public func getRecipients(): Store<ETSIRecipientInfo> {
    let recipients: ETSIRecipientInfo = ArrayList()
    for (ri in encryptedData.getRecipients() {
        .getRecipientInfos())        {
            recipients.append(new ETSIRecipientInfo(encryptedData, ri))
    }
    return new CollectionStore<ETSIRecipientInfo>(recipients)
    }

}