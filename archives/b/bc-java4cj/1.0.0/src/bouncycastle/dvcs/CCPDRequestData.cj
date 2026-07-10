// CCPDRequestData.cj — 自动翻译
// 源: org.bouncycastle.dvcs.CCPDRequestData
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::dvcs::Data

interface CCPDRequestData {

    public func initDigest() {
    if (data.getMessageImprint() == null)        {
            throw new DVCSConstructionException("DVCSRequest.data.messageImprint should be specified for CCPD service") {
    }
    }

    public func getMessageImprint(): MessageImprint {
    return new MessageImprint(data.getMessageImprint())
    }

}