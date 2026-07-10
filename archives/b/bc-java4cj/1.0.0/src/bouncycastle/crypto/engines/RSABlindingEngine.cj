// RSABlindingEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RSABlindingEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSABlindingParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::util::BigIntegers
use std::math

class RSABlindingEngine {

    public func init(forEncryption: Bool, param: CipherParameters) {
    var p: RSABlindingParameters
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom rParam = (ParametersWithRandom)param;

            p = (RSABlindingParameters)rParam.getParameters() {
    }
    else        {
            p = (RSABlindingParameters)param;
        }
    core.init(forEncryption, p.getPublicKey())
    this.forEncryption = forEncryption
    this.key = p.getPublicKey()
    this.blindingFactor = p.getBlindingFactor()
    }

    public func getInputBlockSize(): Int64 {
    return core.getInputBlockSize()
    }

    public func getOutputBlockSize(): Int64 {
    return core.getOutputBlockSize()
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    let msg: BigInt = core.convertInput(in, inOff, inLen)
    if (forEncryption)        {
            msg = blindMessage(msg) {
    }
    else        {
            msg = unblindMessage(msg);
        }
    return core.convertOutput(msg)
    }

    public func blindMessage(msg: BigInt): BigInt {
    let blindMsg: BigInt = blindingFactor
    blindMsg = msg * blindMsg.modPow(key.getExponent(, key.getModulus()))
    blindMsg = blindMsg.mod(key.getModulus())
    return blindMsg
    }

    public func unblindMessage(blindedMsg: BigInt): BigInt {
    let m: BigInt = key.getModulus()
    let msg: BigInt = blindedMsg
    let blindFactorInverse: BigInt = BigIntegers.modOddInverse(m, blindingFactor)
    msg = msg * blindFactorInverse
    msg = msg.mod(m)
    return msg
    }

}