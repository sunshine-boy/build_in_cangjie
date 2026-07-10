// VSDRequestBuilder.cj — 自动翻译
// 源: org.bouncycastle.dvcs.VSDRequestBuilder
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::dvcs::DVCSRequestInformationBuilder
use bouncycastle::asn1::dvcs::DVCSTime
use bouncycastle::asn1::dvcs::Data
use bouncycastle::asn1::dvcs::ServiceType
use bouncycastle::cms::CMSSignedData
use std::collection
use std::io

class VSDRequestBuilder {

    public func setRequestTime(requestTime: Date) {
    requestInformationBuilder.setRequestTime(new DVCSTime(requestTime))
    }

    public func build(document: CMSSignedData): DVCSRequest {
    try        {
            Data data = new Data(document.getEncoded());

            return createDVCRequest(data);
        }
    catch (IOException e)        {
            throw new DVCSException("Failed to encode CMS signed data", e);
        }
    }

}