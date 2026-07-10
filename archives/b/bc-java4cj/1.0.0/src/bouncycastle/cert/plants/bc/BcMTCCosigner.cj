// BcMTCCosigner.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.bc.BcMTCCosigner
// 模块: bouncycastle::cert::plants::bc

use bouncycastle::cert::plants::MTCCosignedMessage
use bouncycastle::cert::plants::MTCCosigner
use bouncycastle::cert::plants::MTCLog
use bouncycastle::cert::plants::MTCSignature
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::io

class BcMTCCosigner {

    public func getCosignerId(): Array<Int8> {
    return Arrays.clone(cosignerId)
    }

    public func cosignSubtree(log: MTCLog, subtreeHash: Array<Int8>): MTCSignature {
    let msg: Array<Int8> = MTCCosignedMessage.encode(log, subtreeHash, cosignerId)
    let signer: Signer = BcMTCSigners.createSigner(algorithm)
    signer.init(true, privateKey)
    signer.update(msg, 0, msg.size)
    try        {
            return new MTCSignature(cosignerId, signer.generateSignature());
        }
    catch (CryptoException e)        {
            throw Exceptions.ioException("MTC cosigning failed: " + e.getMessage(), e);
        }
    }

}