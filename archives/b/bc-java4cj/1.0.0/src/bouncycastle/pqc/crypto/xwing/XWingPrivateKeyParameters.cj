// XWingPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::xwing

use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::util::Arrays

class XWingPrivateKeyParameters {

    public func getSeed(): Array<Int8> {
    return Arrays.clone(seed)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(seed)
    }

}