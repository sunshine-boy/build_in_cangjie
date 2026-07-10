// CCPDRequestBuilder.cj — 自动翻译
// 源: org.bouncycastle.dvcs.CCPDRequestBuilder
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::dvcs::DVCSRequestInformationBuilder
use bouncycastle::asn1::dvcs::Data
use bouncycastle::asn1::dvcs::ServiceType

class CCPDRequestBuilder {

    public func build(messageImprint: MessageImprint): DVCSRequest {
    let data: Data = new Data(messageImprint.toASN1Structure())
    return createDVCRequest(data)
    }

}