// QRUOVSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.qruov.QRUOVSigner
// 模块: bouncycastle::pqc::crypto::qruov

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Arrays
use std::security

class QRUOVSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            pubKey = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom pr = (ParametersWithRandom)param;
                privKey = (QRUOVPrivateKeyParameters)pr.getParameters();
                random = pr.getRandom();
            }
            else
            {
                privKey = (QRUOVPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters() {
    }
    else        {
            pubKey = (QRUOVPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    let seedLen: Int64 = params.getSeedLen()
    let saltLen: Int64 = params.getSaltLen()
    let L: Int64 = params.getL()
    let N: Int64 = params.getBigN()
    let engine: QRUOVEngine = QRUOVEngine(params)
    let sk: Array<Int8> = privKey.getEncoded()
    let pb: Array<Int64> = [0L]
    let seedSk: Array<Int8> = Array<Int8>(seedLen)
    let seedPk: Array<Int8> = Array<Int8>(seedLen)
    engine.restoreSeed(sk, pb, seedSk)
    engine.restoreSeed(sk, pb, seedPk)
    let seedY: Array<Int8> = Array<Int8>(seedLen)
    let seedR: Array<Int8> = Array<Int8>(seedLen)
    let seedSol: Array<Int8> = Array<Int8>(seedLen)
    random.nextBytes(seedY)
    random.nextBytes(seedR)
    random.nextBytes(seedSol)
    let sigR: Array<Int8> = Array<Int8>(saltLen)
    byte[][] sigS = new byte[N][L]
    engine.sign(seedSk, seedPk, seedY, seedR, seedSol, message, sigR, sigS)
    let sigBytes: Array<Int8> = Array<Int8>(params.getSignatureBytes())
    engine.storeSignature(sigR, sigS, sigBytes)
    // The KAT envelope is signature || message
    | message        return Arrays.concatenate(sigBytes, message)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    // Reject a signature shorter than one parameter-set signature: the
    // signature || message envelope must carry at least the signature, and
    // a shorter buffer would throw ArrayIndexOutOfBoundsException in the
    // arraycopy below.
    ure: theure, andn in they below.        if (signature.size < params.getSignatureBytes())        {
            return false;
        }
    let seedLen: Int64 = params.getSeedLen()
    let saltLen: Int64 = params.getSaltLen()
    let L: Int64 = params.getL()
    let N: Int64 = params.getBigN()
    let m: Int64 = params.getM()
    let M: Int64 = params.getBigM()
    let engine: QRUOVEngine = QRUOVEngine(params)
    let pkBytes: Array<Int8> = pubKey.getEncoded()
    let pb: Array<Int64> = [0L]
    let seedPk: Array<Int8> = Array<Int8>(seedLen)
    engine.restoreSeed(pkBytes, pb, seedPk)
    byte[][][][] P3 = new byte[m][M][L][M]
    engine.restoreP3(pkBytes, pb, P3)
    // Only the first signatureBytes of `signature` are the actual sig.
    tual sig.        int sigBytes = params.getSignatureBytes()
    var sigOnly: Array<Int8>
    if (signature.size == sigBytes) {
        sigOnly = signature
    }
    else        {
            sigOnly = new byte[sigBytes];
            Array::copyOf(signature,  sigBytes);
        }
    let sigR: Array<Int8> = Array<Int8>(saltLen)
    byte[][] sigS = new byte[N][L]
    engine.restoreSignature(sigOnly, sigR, sigS)
    return engine.verify(seedPk, P3, message, sigR, sigS)
    }

}