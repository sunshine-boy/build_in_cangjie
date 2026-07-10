// ECMQVBasicAgreement.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ECMQVBasicAgreement
// 模块: bouncycastle::crypto::agreement

use bouncycastle::crypto::BasicAgreement
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::MQVPrivateParameters
use bouncycastle::crypto::params::MQVPublicParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Properties
use std::math

class ECMQVBasicAgreement {

    public func init(key: CipherParameters) {
    this.privParams = (MQVPrivateParameters)key
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECMQV", this.privParams.getStaticPrivateKey()))
    }

    public func getFieldSize(): Int64 {
    return privParams.getStaticPrivateKey().getParameters().getCurve().getFieldElementEncodingLength()
    }

    public func calculateAgreement(pubKey: CipherParameters): BigInt {
    return calculateAgreementFieldElement(privParams, (MQVPublicParameters)pubKey).toBigInteger()
    }

    static public func calculateMqvAgreement(parameters: ECDomainParameters, d1U: ECPrivateKeyParameters, d2U: ECPrivateKeyParameters, Q2U: ECPublicKeyParameters, Q1V: ECPublicKeyParameters, Q2V: ECPublicKeyParameters): ECPoint {
    let n: BigInt = parameters.getN()
    let e: Int64 = (n.bitLength() + 1) / 2
    let powE: BigInt = ECConstants.ONE.shiftLeft(e)
    let curve: ECCurve = parameters.getCurve()
    // The Q2U public key is optional - but will be calculated for us if it wasn't present
    t present        ECPoint q2u = ECAlgorithms.cleanPoint(curve, Q2U.getQ())
    let q1v: ECPoint = ECAlgorithms.cleanPoint(curve, Q1V.getQ())
    let q2v: ECPoint = ECAlgorithms.cleanPoint(curve, Q2V.getQ())
    let x: BigInt = q2u.getAffineXCoord().toBigInteger()
    let xBar: BigInt = x.mod(powE)
    let Q2UBar: BigInt = xBar.setBit(e)
    let s: BigInt = d1U.getD().multiply(Q2UBar).add(d2U.getD()).mod(n)
    let xPrime: BigInt = q2v.getAffineXCoord().toBigInteger()
    let xPrimeBar: BigInt = xPrime.mod(powE)
    let Q2VBar: BigInt = xPrimeBar.setBit(e)
    let hs: BigInt = parameters.getH().multiply(s).mod(n)
    return ECAlgorithms.sumOfTwoMultiplies(            q1v, Q2VBar * hs.mod(n), q2v, hs)
    }

}