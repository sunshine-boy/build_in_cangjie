// EdDSAParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.EdDSAParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::util::Arrays
use std::security

class EdDSAParameterSpec {

    public func getCurveName(): String {
    return curveName
    }

    public func isPrehash(): Bool {
    return prehash
    }

    public func getContext(): Array<Int8> {
    return Arrays.clone(context)
    }

}