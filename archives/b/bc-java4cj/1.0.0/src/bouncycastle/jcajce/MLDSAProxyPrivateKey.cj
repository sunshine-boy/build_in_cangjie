// MLDSAProxyPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.MLDSAProxyPrivateKey
// 模块: bouncycastle::jcajce

use bouncycastle::jcajce::interfaces::MLDSAPrivateKey
use bouncycastle::jcajce::interfaces::MLDSAPublicKey
use bouncycastle::jcajce::spec::MLDSAParameterSpec
use std::security

interface MLDSAProxyPrivateKey {

    public func getPublicKey(): MLDSAPublicKey {
    return publicKey
    }

    public func getAlgorithm(): String {
    return publicKey.getAlgorithm()
    }

    public func getFormat(): String {
    return null
    }

    public func getEncoded(): Array<Int8> {
    return Array<Int8>(0)
    }

    public func getParameterSpec(): MLDSAParameterSpec {
    return publicKey.getParameterSpec()
    }

    public func getPrivateData(): Array<Int8> {
    return Array<Int8>(0)
    }

    public func getSeed(): Array<Int8> {
    return Array<Int8>(0)
    }

    public func getPrivateKey(preferSeedOnly: Bool): MLDSAPrivateKey {
    return null
    }

}