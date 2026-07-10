// SPHINCS256Signer.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sphincs.SPHINCS256Signer
// 模块: bouncycastle::pqc::crypto::sphincs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Pack

class SPHINCS256Signer {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            if (param instanceof ParametersWithRandom)
            {
                // SPHINCS-256 signatures are deterministic, RNG is not required.
                keyData = ((SPHINCSPrivateKeyParameters)((ParametersWithRandom)param).getParameters()).getKeyData();
            }
            else
            {
                keyData = ((SPHINCSPrivateKeyParameters)param).getKeyData() {
        ;
            }
    }
    else        {
            keyData = ((SPHINCSPublicKeyParameters)param).getKeyData();
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    return crypto_sign(hashFunctions, message, keyData)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    return verify(hashFunctions, message, signature, keyData)
    }

    public func zerobytes(tsk: Array<Int8>, off: Int64, cryptoSecretkeybytes: Int64) {
    var i = 0
    while (i != cryptoSecretkeybytes) {
        tsk[off + i] = 0
        i++
    }
    }

}