// BC11XDHPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.BC11XDHPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::X448PublicKeyParameters
use std::security

interface BC11XDHPublicKey {

    public func getParams(): AlgorithmParameterSpec {
    if ((xdhPublicKey is X448PublicKeyParameters)) {
        return NamedParameterSpec.X448
    }
    else        {
            return NamedParameterSpec.X25519;
        }
    }

}