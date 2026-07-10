// RSAKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.RSAKEMExtractor
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::RSAKeyParameters
use std::math

class RSAKEMExtractor {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    let n: BigInt = privKey.getModulus()
    let d: BigInt = privKey.getExponent()
    // Decode the input
    the input        BigInteger c = BigInt(1, encapsulation)
    // Decrypt the ephemeral random and encode it
    encode it        BigInteger r = c.modPow(d, n)
    return RSAKEMGenerator.generateKey(kdf, n, r, keyLen)
    }

    public func getEncapsulationLength(): Int64 {
    return (privKey.getModulus().bitLength() + 7) / 8
    }

}