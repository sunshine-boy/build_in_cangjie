// BcRSAAsymmetricKeyUnwrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcRSAAsymmetricKeyUnwrapper
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::encodings::PKCS1Encoding
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::params::AsymmetricKeyParameter

class BcRSAAsymmetricKeyUnwrapper {

    public func createAsymmetricUnwrapper(algorithm: ASN1ObjectIdentifier): AsymmetricBlockCipher {
    return new PKCS1Encoding(new RSABlindedEngine())
    }

}