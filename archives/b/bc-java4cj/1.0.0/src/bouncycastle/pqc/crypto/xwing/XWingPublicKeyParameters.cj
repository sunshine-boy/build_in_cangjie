// XWingPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::xwing

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::util::Arrays

class XWingPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(kybPub.getEncoded(), xdhPub.getEncoded())
    }

}