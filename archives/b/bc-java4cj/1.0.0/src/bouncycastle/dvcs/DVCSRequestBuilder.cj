// DVCSRequestBuilder.cj — 自动翻译
// 源: org.bouncycastle.dvcs.DVCSRequestBuilder
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::dvcs::DVCSObjectIdentifiers
use bouncycastle::asn1::dvcs::DVCSRequestInformationBuilder
use bouncycastle::asn1::dvcs::Data
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::cms::CMSSignedDataGenerator
use std::io
use std::math

class for {

    public func setNonce(nonce: BigInt) {
    requestInformationBuilder.setNonce(nonce)
    }

    public func setRequester(requester: GeneralName) {
    requestInformationBuilder.setRequester(requester)
    }

    public func setDVCS(dvcs: GeneralName) {
    requestInformationBuilder.setDVCS(dvcs)
    }

    public func setDataLocations(dataLocation: GeneralName) {
    requestInformationBuilder.setDataLocations(dataLocation)
    }

    public func addExtension(oid: ASN1ObjectIdentifier, isCritical: Bool, value: ASN1Encodable) {
    try        {
            extGenerator.addExtension(oid, isCritical, value);
        }
    catch (IOException e)        {
            throw new DVCSException("cannot encode extension: " + e.getMessage(), e);
        }
    }

    public func createDVCRequest(data: Data): DVCSRequest {
    if (!extGenerator.size == 0)        {
            requestInformationBuilder.setExtensions(extGenerator.generate()) {
    }
    org.bouncycastle.asn1.dvcs.DVCSRequest request = new org.bouncycastle.asn1.dvcs.DVCSRequest(requestInformationBuilder.build(), data)
    return new DVCSRequest(new ContentInfo(DVCSObjectIdentifiers.id_ct_DVCSRequestData, request))
    }

}