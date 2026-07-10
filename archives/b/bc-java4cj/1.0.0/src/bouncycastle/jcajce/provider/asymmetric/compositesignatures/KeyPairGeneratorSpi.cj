// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::compositesignatures

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::jcajce::CompositePrivateKey
use bouncycastle::jcajce::CompositePublicKey
use bouncycastle::util::Exceptions
use std::security

class for {

    public func initialize(keySize: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    return getCompositeKeyPair()
    }

    public func getCompositeKeyPair(): KeyPair {
    let publicKeys: Array<PublicKey> = Array<PublicKey>(generators.size)
    let privateKeys: Array<PrivateKey> = Array<PrivateKey>(generators.size)
    for (i in 0..generators.size) {
        let keyPair: KeyPair = generators[i].generateKeyPair()
        publicKeys[i] = keyPair.getPublic()
        privateKeys[i] = keyPair.getPrivate()
    }
    let compositePublicKey: CompositePublicKey = CompositePublicKey(this.algorithm, publicKeys)
    let compositePrivateKey: CompositePrivateKey = CompositePrivateKey(this.algorithm, privateKeys)
    return KeyPair(compositePublicKey, compositePrivateKey)
    }

}