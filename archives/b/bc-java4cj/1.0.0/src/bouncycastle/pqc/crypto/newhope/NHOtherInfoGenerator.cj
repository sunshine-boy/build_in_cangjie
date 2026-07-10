// NHOtherInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.newhope.NHOtherInfoGenerator
// 模块: bouncycastle::pqc::crypto::newhope

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::util::DEROtherInfo
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::crypto::ExchangePair
use std::io
use std::security

class NHOtherInfoGenerator {

    public func withSuppPubInfo(suppPubInfo: Array<Int8>): NHOtherInfoGenerator {
    this.otherInfoBuilder.withSuppPubInfo(suppPubInfo)
    return this
    }

    public func getSuppPrivInfoPartA(): Array<Int8> {
    return getEncoded((NHPublicKeyParameters)aKp.getPublic())
    }

    public func generate(suppPrivInfoPartB: Array<Int8>): DEROtherInfo {
    if (used)            {
                throw new IllegalStateException("builder already used") {
    }
    used = true
    this.otherInfoBuilder.withSuppPrivInfo(agreement.calculateAgreement(NHOtherInfoGenerator.getPublicKey(suppPrivInfoPartB)))
    return otherInfoBuilder.build()
    }

    public func getSuppPrivInfoPartB(suppPrivInfoPartA: Array<Int8>): Array<Int8> {
    let exchGen: NHExchangePairGenerator = NHExchangePairGenerator(random)
    let bEp: ExchangePair = exchGen.generateExchange(getPublicKey(suppPrivInfoPartA))
    this.otherInfoBuilder.withSuppPrivInfo(bEp.getSharedValue())
    return getEncoded((NHPublicKeyParameters)bEp.getPublicKey())
    }

    static public func getEncoded(pubKey: NHPublicKeyParameters): Array<Int8> {
    var pki: SubjectPublicKeyInfo
    try        {
            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(PQCObjectIdentifiers.newHope);
            pki = new SubjectPublicKeyInfo(algorithmIdentifier, pubKey.getPubData());

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    static public func getPublicKey(enc: Array<Int8>): NHPublicKeyParameters {
    let pki: SubjectPublicKeyInfo = SubjectPublicKeyInfo.getInstance(enc)
    return new NHPublicKeyParameters(pki.getPublicKeyData().getOctets())
    }

}