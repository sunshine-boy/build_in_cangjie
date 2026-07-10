// BcRSAAsymmetricKeyWrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcRSAAsymmetricKeyWrapper
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::encodings::PKCS1Encoding
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::util::PublicKeyFactory
use std::io

class BcRSAAsymmetricKeyWrapper {

    public func createAsymmetricWrapper(algorithm: ASN1ObjectIdentifier): AsymmetricBlockCipher {
    return new PKCS1Encoding(new RSABlindedEngine())
    }

}