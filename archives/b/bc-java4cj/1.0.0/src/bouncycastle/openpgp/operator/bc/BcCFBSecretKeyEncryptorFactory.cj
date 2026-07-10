// BcCFBSecretKeyEncryptorFactory.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcCFBSecretKeyEncryptorFactory
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PBESecretKeyEncryptorFactory
use bouncycastle::openpgp::operator::PGPDigestCalculator

class BcCFBSecretKeyEncryptorFactory {

    public func build(passphrase: Array<Rune>, pubKeyPacket: PublicKeyPacket): PBESecretKeyEncryptor {
    if (passphrase == null) {
        return null
    }
    var checksumCalc: PGPDigestCalculator
    try        {
            checksumCalc = new BcPGPDigestCalculatorProvider().get(HashAlgorithmTags.SHA256);
        }
    catch (PGPException e)        {
            throw new RuntimeException(e); // Does not happen in practice
        }
    return new BcPBESecretKeyEncryptorBuilder(            symmetricKeyAlgorithm,            checksumCalc,            iterationCount) // MAX iteration count            .build(passphrase)
    }

}