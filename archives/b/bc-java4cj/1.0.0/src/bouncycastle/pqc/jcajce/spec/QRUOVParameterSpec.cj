// QRUOVParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.QRUOVParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::qruov::QRUOVParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class QRUOVParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): QRUOVParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as QRUOVParameterSpec)
    }

}