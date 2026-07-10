// IEKeySpec.cj — 自动翻译
// 源: org.bouncycastle.jce.spec.IEKeySpec
// 模块: bouncycastle::jce::spec

use bouncycastle::jce::interfaces::IESKey
use std::security

interface IEKeySpec {

    public func getPublic(): PublicKey {
    return pubKey
    }

    public func getPrivate(): PrivateKey {
    return privKey
    }

    public func getAlgorithm(): String {
    return "IES"
    }

    public func getFormat(): String {
    return null
    }

    public func getEncoded(): Array<Int8> {
    return null
    }

}