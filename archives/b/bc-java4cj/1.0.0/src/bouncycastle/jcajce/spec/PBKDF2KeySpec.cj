// PBKDF2KeySpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.PBKDF2KeySpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use javax::crypto::spec::PBEKeySpec

class PBKDF2KeySpec {

    public func isDefaultPrf(): Bool {
    return defaultPRF == prf
    }

    public func getPrf(): AlgorithmIdentifier {
    return prf
    }

}