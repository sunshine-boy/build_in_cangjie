// PrivateKeyHashUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.PrivateKeyHashUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::jce::interfaces::GOST3410Params
use bouncycastle::jce::spec::ElGamalParameterSpec
use bouncycastle::jce::spec::GOST3410PublicKeyParameterSetSpec
use javax::crypto::spec::DHParameterSpec
use std::math
use std::security

interface PrivateKeyHashUtil {

    static public func dsaHashCode(params: DSAParams, x: BigInt): Int64 {
    if (params == null) {
        return 0
    }
    let y: BigInt = params.getG().modPow(x, params.getP())
    return y.hash() ^ params.getG().hashCode()            ^ params.getP().hashCode() ^ params.getQ().hashCode()
    }

    static public func dhHashCode(params: DHParameterSpec, x: BigInt): Int64 {
    let y: BigInt = params.getG().modPow(x, params.getP())
    return y.hash() ^ params.getG().hashCode()            ^ params.getP().hashCode() ^ params.getL()
    }

    static public func elGamalHashCode(params: ElGamalParameterSpec, x: BigInt): Int64 {
    let y: BigInt = params.getG().modPow(x, params.getP())
    return y.hash() ^ params.getP().hashCode() ^ params.getG().hashCode()
    }

    static public func gostHashCode(params: GOST3410Params, x: BigInt): Int64 {
    let p: GOST3410PublicKeyParameterSetSpec = params.getPublicKeyParameters()
    let y: BigInt = p.getA().modPow(x, p.getP())
    return y.hash() ^ params.hash()
    }

    static public func rsaHashCode(modulus: BigInt, publicExponent: BigInt): Int64 {
    return modulus.hash() ^ publicExponent.hash()
    }

}