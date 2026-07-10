// UOV.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.UOV
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::pqc::jcajce::provider::uov::UOVKeyFactorySpi

class UOV {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.UOV", PREFIX + "UOVKeyFactorySpi$Generic")
    provider.addAlgorithm("KeyPairGenerator.UOV", PREFIX + "UOVKeyPairGeneratorSpi$Generic")
    addSignatureAlgorithm(provider, "UOV", PREFIX + "SignatureSpi$Generic", (ASN1ObjectIdentifier)null)
    let keyFact: AsymmetricKeyInfoConverter = new UOVKeyFactorySpi.Generic()
    addVariant(provider, "UOV-IS",         "Is",        BCObjectIdentifiers.uov_Is_classic, keyFact)
    addVariant(provider, "UOV-IS-PKC",     "IsPkc",     BCObjectIdentifiers.uov_Is_pkc, keyFact)
    addVariant(provider, "UOV-IS-PKC-SKC", "IsPkcSkc",  BCObjectIdentifiers.uov_Is_pkc_skc, keyFact)
    addVariant(provider, "UOV-IP",         "Ip",        BCObjectIdentifiers.uov_Ip_classic, keyFact)
    addVariant(provider, "UOV-IP-PKC",     "IpPkc",     BCObjectIdentifiers.uov_Ip_pkc, keyFact)
    addVariant(provider, "UOV-IP-PKC-SKC", "IpPkcSkc",  BCObjectIdentifiers.uov_Ip_pkc_skc, keyFact)
    addVariant(provider, "UOV-III",          "III",       BCObjectIdentifiers.uov_III_classic, keyFact)
    addVariant(provider, "UOV-III-PKC",      "IIIPkc",    BCObjectIdentifiers.uov_III_pkc, keyFact)
    addVariant(provider, "UOV-III-PKC-SKC",  "IIIPkcSkc", BCObjectIdentifiers.uov_III_pkc_skc, keyFact)
    addVariant(provider, "UOV-V",         "V",         BCObjectIdentifiers.uov_V_classic, keyFact)
    addVariant(provider, "UOV-V-PKC",     "VPkc",      BCObjectIdentifiers.uov_V_pkc, keyFact)
    addVariant(provider, "UOV-V-PKC-SKC", "VPkcSkc",   BCObjectIdentifiers.uov_V_pkc_skc, keyFact)
    }

    public func addVariant(provider: ConfigurableProvider, alg: String, spiTag: String, oid: ASN1ObjectIdentifier, keyFact: AsymmetricKeyInfoConverter) {
    addKeyFactoryAlgorithm(provider, alg, PREFIX + "UOVKeyFactorySpi$" + spiTag, oid, keyFact)
    addKeyPairGeneratorAlgorithm(provider, alg, PREFIX + "UOVKeyPairGeneratorSpi$" + spiTag, oid)
    addSignatureAlgorithm(provider, alg, PREFIX + "SignatureSpi$" + spiTag, oid)
    }

}