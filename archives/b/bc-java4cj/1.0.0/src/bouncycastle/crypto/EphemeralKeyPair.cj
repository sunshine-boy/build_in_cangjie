// EphemeralKeyPair.cj — 自动翻译
// 源: org.bouncycastle.crypto.EphemeralKeyPair
// 模块: bouncycastle::crypto

class EphemeralKeyPair {

    public func getKeyPair(): AsymmetricCipherKeyPair {
    return keyPair
    }

    public func getEncodedPublicKey(): Array<Int8> {
    return publicKeyEncoder.getEncoded(keyPair.getPublic())
    }

}