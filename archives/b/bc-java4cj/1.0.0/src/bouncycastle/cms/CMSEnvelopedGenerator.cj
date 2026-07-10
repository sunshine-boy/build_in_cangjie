// CMSEnvelopedGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSEnvelopedGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::cms::OriginatorInfo
use bouncycastle::asn1::kisa::KISAObjectIdentifiers
use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use std::collection

class for {

    public func setEncoding(encoding: String) {
    if (!(ASN1Encoding.BER == encoding || ASN1Encoding.DL == encoding || ASN1Encoding.DER == encoding))        {
            throw new IllegalArgumentException("encoding must be one of BER, DER, or DL") {
    }
    this.encoding = encoding
    }

    public func setUnprotectedAttributeGenerator(unprotectedAttributeGenerator: CMSAttributeTableGenerator) {
    this.unprotectedAttributeGenerator = unprotectedAttributeGenerator
    }

    public func setOriginatorInfo(originatorInfo: OriginatorInformation) {
    this.originatorInfo = originatorInfo.toASN1Structure()
    }

    public func addRecipientInfoGenerator(recipientGenerator: RecipientInfoGenerator) {
    recipientInfoGenerators.append(recipientGenerator)
    }

}