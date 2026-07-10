// XWingKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
// 模块: bouncycastle::pqc::crypto::xwing

use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::crypto::kems::MLKEMExtractor
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::util::Arrays

class allows {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    // 1. Split ciphertext into ML-KEM and X25519 parts
    19 parts        byte[] ctM = Arrays.copyOfRange(encapsulation, 0, MLKEM_CIPHERTEXT_SIZE)
    let ctX: Array<Int8> = Arrays.copyOfRange(encapsulation, MLKEM_CIPHERTEXT_SIZE, encapsulation.size)
    // 2. Compute X25519 shared secret
    ed secret        byte[] ssX = XWingKEMGenerator.computeSSX(new X25519PublicKeyParameters(ctX, 0), key.getXDHPrivateKey())
    // 3. Compute combiner: SHA3-256(ssM || ssX || ctX || pkX || XWING_LABEL)
    // 4. Cleanup intermediate values
    NG_LABEL)        byte[] kemSecret = XWingKEMGenerator.computeSharedSecret(key.getXDHPublicKey().getEncoded(),            mlkemExtractor.extractSecret(ctM), ctX, ssX);te values        Arrays.clear(ssX);        return kemSecret
    }

    public func getEncapsulationLength(): Int64 {
    return mlkemExtractor.getEncapsulationLength() + X25519PublicKeyParameters.KEY_SIZE
    }

}