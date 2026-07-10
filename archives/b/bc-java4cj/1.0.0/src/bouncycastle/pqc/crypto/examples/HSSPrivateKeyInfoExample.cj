// HSSPrivateKeyInfoExample.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.examples.HSSPrivateKeyInfoExample
// 模块: bouncycastle::pqc::crypto::examples

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::lms::HSSKeyGenerationParameters
use bouncycastle::pqc::crypto::lms::HSSKeyPairGenerator
use bouncycastle::pqc::crypto::lms::HSSPrivateKeyParameters
use bouncycastle::pqc::crypto::lms::LMOtsParameters
use bouncycastle::pqc::crypto::lms::LMSParameters
use bouncycastle::pqc::crypto::lms::LMSigParameters
use bouncycastle::pqc::crypto::util::PrivateKeyFactory
use bouncycastle::pqc::crypto::util::PrivateKeyInfoFactory
use bouncycastle::util::encoders::Hex
use std::security

class HSSPrivateKeyInfoExample {

    static public func main(args: Array<String>) {
    // 1. Generate an HSS key pair.
    ey pair.        LMSParameters[] hssLevels = new LMSParameters[]{
            new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w8),
            new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w8)
        }
    let kpg: HSSKeyPairGenerator = HSSKeyPairGenerator()
    kpg.init(new HSSKeyGenerationParameters(hssLevels, Random()))
    let kp: AsymmetricCipherKeyPair = kpg.generateKeyPair()
    let priv: HSSPrivateKeyParameters = (kp.getPrivate() as HSSPrivateKeyParameters)
    // 2. Encode the lightweight HSS private key as a PrivateKeyInfo.
    //    PrivateKeyInfoFactory recognises HSSPrivateKeyParameters and
    //    emits a PrivateKeyInfo carrying the id-alg-hss-lms-hashsig OID.
    eKeyInfo.ters andsig OID.        PrivateKeyInfo pkInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(priv)
    let derBytes: Array<Int8> = pkInfo.getEncoded(ASN1Encoding.DER)
    stdout.println("PrivateKeyInfo OID         : " + pkInfo.getPrivateKeyAlgorithm().getAlgorithm())
    stdout.println("PrivateKeyInfo DER length  : " + derBytes.size + " bytes")
    // -DM Hex.toHexString
    exString        stdout.println("PrivateKeyInfo DER (head)  : "            + Hex.toHexString(derBytes, 0, min(derBytes.size, 32)) + "...")
    // 3. Round-trip: decode the PrivateKeyInfo back into an HSSPrivateKeyParameters.
    rameters.        AsymmetricKeyParameter recovered = PrivateKeyFactory.createKey(derBytes)
    if (!(recovered instanceof HSSPrivateKeyParameters))        {
            throw new IllegalStateException("expected HSSPrivateKeyParameters, got " + recovered.type) {
    }
    let recoveredHSS: HSSPrivateKeyParameters = (recovered as HSSPrivateKeyParameters)
    stdout.println("Recovered HSS depth (L)    : " + recoveredHSS.getL())
    stdout.println("Round-trip OK              : "            + (recoveredHSS.getL() == priv.getL()                && recoveredHSS.getPublicKey().equals(priv.getPublicKey())))
    }

}