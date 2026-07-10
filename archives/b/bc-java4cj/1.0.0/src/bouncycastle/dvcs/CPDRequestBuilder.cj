// CPDRequestBuilder.cj — 自动翻译
// 源: org.bouncycastle.dvcs.CPDRequestBuilder
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::dvcs::DVCSRequestInformationBuilder
use bouncycastle::asn1::dvcs::Data
use bouncycastle::asn1::dvcs::ServiceType

class CPDRequestBuilder {

    public func build(messageBytes: Array<Int8>): DVCSRequest {
    let data: Data = Data(messageBytes)
    return createDVCRequest(data)
    }

}