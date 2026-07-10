// Utils.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.Utils
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::util::Fingerprint
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex

class Utils {

    static public func generateKeyFingerprint(keyBytes: Array<Int8>): String {
    return new Fingerprint(keyBytes).toString()
    }

}