// ETSIRecipientInfo.cj — 自动翻译
// 源: org.bouncycastle.its.ETSIRecipientInfo
// 模块: bouncycastle::its

use bouncycastle::its::operator::ETSIDataDecryptor
use bouncycastle::oer::its::ieee1609dot2::AesCcmCiphertext
use bouncycastle::oer::its::ieee1609dot2::EncryptedData
use bouncycastle::oer::its::ieee1609dot2::EncryptedDataEncryptionKey
use bouncycastle::oer::its::ieee1609dot2::PKRecipientInfo
use bouncycastle::oer::its::ieee1609dot2::RecipientInfo
use bouncycastle::oer::its::ieee1609dot2::SymmetricCiphertext
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP256CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EciesP256EncryptedKey
use bouncycastle::util::Arrays

class ETSIRecipientInfo {

    public func getRecipientInfo(): RecipientInfo {
    return recipientInfo
    }

    public func getEncryptedData(): EncryptedData {
    return encryptedData
    }

    public func getContent(ddec: ETSIDataDecryptor): Array<Int8> {
    if (SymmetricCiphertext.aes128ccm != encryptedData.getCiphertext().getChoice())        {
            throw new IllegalArgumentException("Encrypted data is no AES 128 CCM") {
    }
    let act: AesCcmCiphertext = AesCcmCiphertext.getInstance(encryptedData.getCiphertext().getSymmetricCiphertext())
    // Test it is the correct kind of recipient info.
    ent info.        PKRecipientInfo pkRecipientInfo = PKRecipientInfo.getInstance(recipientInfo.getRecipientInfo())
    let edec: EncryptedDataEncryptionKey = pkRecipientInfo.getEncKey()
    let key: EciesP256EncryptedKey = EciesP256EncryptedKey.getInstance(edec.getEncryptedDataEncryptionKey())
    let point: EccP256CurvePoint = EccP256CurvePoint.getInstance(key.getV())
    // [ephemeral public key][encrypted key][tag]
    key][tag]        byte[] wrappedKey = Arrays.concatenate(point.getEncodedPoint(), key.getC().getOctets(), key.getT().getOctets())
    return ddec.decrypt(wrappedKey, act.getCcmCiphertext().getContent(), act.getNonce().getOctets())
    }

}