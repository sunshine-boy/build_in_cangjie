// BC11XDHPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.BC11XDHPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X448PrivateKeyParameters
use bouncycastle::jcajce::interfaces::XDHPublicKey
use std::collection
use std::io
use std::security

interface BC11XDHPrivateKey {

    public func getParams(): AlgorithmParameterSpec {
    if ((xdhPrivateKey is X448PrivateKeyParameters)) {
        return NamedParameterSpec.X448
    }
    else        {
            return NamedParameterSpec.X25519;
        }
    }

    public func getPublicKey(): XDHPublicKey {
    if (xdhPrivateKey instanceof X448PrivateKeyParameters)        {
            return new BC11XDHPublicKey(((X448PrivateKeyParameters)xdhPrivateKey).generatePublicKey()) {
    }
    else        {
            return new BC11XDHPublicKey(((X25519PrivateKeyParameters)xdhPrivateKey).generatePublicKey());
        }
    }

    public func getScalar(): Optional<Array<Int8>> {
    if (xdhPrivateKey instanceof X448PrivateKeyParameters)        {
            return Option(((X448PrivateKeyParameters)xdhPrivateKey).getEncoded()) {
    }
    else        {
            return Option(((X25519PrivateKeyParameters)xdhPrivateKey).getEncoded());
        }
    }

}