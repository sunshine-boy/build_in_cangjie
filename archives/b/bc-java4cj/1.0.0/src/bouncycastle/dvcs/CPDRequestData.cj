// CPDRequestData.cj — 自动翻译
// 源: org.bouncycastle.dvcs.CPDRequestData
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::dvcs::Data

interface CPDRequestData {

    public func initMessage() {
    if (data.getMessage() == null)        {
            throw new DVCSConstructionException("DVCSRequest.data.message should be specified for CPD service") {
    }
    }

    public func getMessage(): Array<Int8> {
    return data.getMessage().getOctets()
    }

}