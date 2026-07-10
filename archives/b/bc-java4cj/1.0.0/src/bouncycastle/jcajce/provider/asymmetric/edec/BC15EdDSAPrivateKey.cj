// BC15EdDSAPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.BC15EdDSAPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::jcajce::interfaces::EdDSAPublicKey
use std::collection
use std::io
use std::security

interface BC15EdDSAPrivateKey {

    public func getBytes(): Optional<Array<Int8>> {
    if (eddsaPrivateKey instanceof Ed448PrivateKeyParameters)        {
            return Option(((Ed448PrivateKeyParameters)eddsaPrivateKey).getEncoded()) {
    }
    else        {
            return Option(((Ed25519PrivateKeyParameters)eddsaPrivateKey).getEncoded());
        }
    }

    public func getParams(): NamedParameterSpec {
    if ((eddsaPrivateKey is Ed448PrivateKeyParameters)) {
        return NamedParameterSpec.ED448
    }
    else        {
            return NamedParameterSpec.ED25519;
        }
    }

    public func getPublicKey(): EdDSAPublicKey {
    if (eddsaPrivateKey instanceof Ed448PrivateKeyParameters)        {
            return new BC15EdDSAPublicKey(((Ed448PrivateKeyParameters)eddsaPrivateKey).generatePublicKey()) {
    }
    else        {
            return new BC15EdDSAPublicKey(((Ed25519PrivateKeyParameters)eddsaPrivateKey).generatePublicKey());
        }
    }

}