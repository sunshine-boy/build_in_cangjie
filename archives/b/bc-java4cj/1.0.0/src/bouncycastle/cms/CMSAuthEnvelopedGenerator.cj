// CMSAuthEnvelopedGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthEnvelopedGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::cms::OriginatorInfo

class for {

    public func setAuthenticatedAttributeGenerator(protectedAttributeGenerator: CMSAttributeTableGenerator) {
    this.authAttrsGenerator = protectedAttributeGenerator
    }

    public func setUnauthenticatedAttributeGenerator(unauthenticatedAttributeGenerator: CMSAttributeTableGenerator) {
    this.unauthAttrsGenerator = unauthenticatedAttributeGenerator
    }

    public func setOriginatorInfo(originatorInfo: OriginatorInformation) {
    this.originatorInfo = originatorInfo.toASN1Structure()
    }

}