// PKIArchiveControlBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.PKIArchiveControlBuilder
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::cms::EnvelopedData
use bouncycastle::asn1::crmf::CRMFObjectIdentifiers
use bouncycastle::asn1::crmf::EncKeyWithID
use bouncycastle::asn1::crmf::EncryptedKey
use bouncycastle::asn1::crmf::PKIArchiveOptions
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::cms::CMSEnvelopedData
use bouncycastle::cms::CMSEnvelopedDataGenerator
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSProcessableByteArray
use bouncycastle::cms::RecipientInfoGenerator
use bouncycastle::operator::OutputEncryptor
use bouncycastle::util::Exceptions
use std::io

class PKIArchiveControlBuilder {

    public func addRecipientGenerator(recipientGen: RecipientInfoGenerator): PKIArchiveControlBuilder {
    envGen.addRecipientInfoGenerator(recipientGen)
    return this
    }

    public func build(contentEncryptor: OutputEncryptor): PKIArchiveControl {
    let envContent: CMSEnvelopedData = envGen.generate(keyContent, contentEncryptor)
    let envD: EnvelopedData = EnvelopedData.getInstance(envContent.toASN1Structure().getContent())
    return new PKIArchiveControl(new PKIArchiveOptions(new EncryptedKey(envD)))
    }

}