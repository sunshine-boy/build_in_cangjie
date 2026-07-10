// NHExchangePairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.newhope.NHExchangePairGenerator
// 模块: bouncycastle::pqc::crypto::newhope

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::pqc::crypto::ExchangePair
use bouncycastle::pqc::crypto::ExchangePairGenerator
use std::security

class NHExchangePairGenerator {

    public func GenerateExchange(senderPublicKey: AsymmetricKeyParameter): ExchangePair {
    return generateExchange(senderPublicKey)
    }

    public func generateExchange(senderPublicKey: AsymmetricKeyParameter): ExchangePair {
    let pubKey: NHPublicKeyParameters = (senderPublicKey as NHPublicKeyParameters)
    let sharedValue: Array<Int8> = Array<Int8>(NewHope.AGREEMENT_SIZE)
    let publicKeyValue: Array<Int8> = Array<Int8>(NewHope.SENDB_BYTES)
    NewHope.sharedB(random, sharedValue, publicKeyValue, pubKey.pubData)
    return new ExchangePair(new NHPublicKeyParameters(publicKeyValue), sharedValue)
    }

}