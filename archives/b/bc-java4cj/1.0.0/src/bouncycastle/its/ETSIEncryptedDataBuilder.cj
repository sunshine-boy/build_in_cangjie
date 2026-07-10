// ETSIEncryptedDataBuilder.cj — 自动翻译
// 源: org.bouncycastle.its.ETSIEncryptedDataBuilder
// 模块: bouncycastle::its

use bouncycastle::its::operator::ETSIDataEncryptor
use bouncycastle::oer::its::ieee1609dot2::AesCcmCiphertext
use bouncycastle::oer::its::ieee1609dot2::EncryptedData
use bouncycastle::oer::its::ieee1609dot2::SequenceOfRecipientInfo
use bouncycastle::oer::its::ieee1609dot2::SymmetricCiphertext
use std::collection

class ETSIEncryptedDataBuilder {

    public func addRecipientInfoBuilder(recipientInfoBuilder: ETSIRecipientInfoBuilder) {
    recipientInfoBuilders.append(recipientInfoBuilder)
    }

    public func build(encryptor: ETSIDataEncryptor, content: Array<Int8>): ETSIEncryptedData {
    let opaque: Array<Int8> = encryptor.encrypt(content)
    let key: Array<Int8> = encryptor.getKey()
    let nonce: Array<Int8> = encryptor.getNonce()
    SequenceOfRecipientInfo.Builder builder = SequenceOfRecipientInfo.builder()
    for (recipientInfoBuilder in recipientInfoBuilders) {
        builder.addRecipients(recipientInfoBuilder.build(key))
    }
    // Encryption goes here
    goes here        return new ETSIEncryptedData(EncryptedData.builder()            .setRecipients(builder.createSequenceOfRecipientInfo())            .setCiphertext(SymmetricCiphertext.aes128ccm(AesCcmCiphertext.builder()                .setCcmCiphertext(opaque)                .setNonce(nonce)                .createAesCcmCiphertext())).createEncryptedData()        )
    }

}