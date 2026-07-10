// PicnicParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.PicnicParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::legacy::picnic::PicnicParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class PicnicParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): PicnicParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as PicnicParameterSpec)
    }

}