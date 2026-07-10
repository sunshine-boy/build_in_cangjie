// MQOM.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.MQOM
// 模块: bouncycastle::pqc::jcajce::provider

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::pqc::jcajce::provider::mqom::MQOMKeyFactorySpi
use bouncycastle::util::Exceptions

class MQOM {

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("KeyFactory.MQOM", PREFIX + "MQOMKeyFactorySpi$Base")
    provider.addAlgorithm("KeyPairGenerator.MQOM", PREFIX + "MQOMKeyPairGeneratorSpi$Base")
    provider.addAlgorithm("Signature.MQOM", PREFIX + "SignatureSpi$Base")
    for (i in 0..VARIANTS.size) {
        let alias: String = VARIANTS[i][0]
        let oidName: String = VARIANTS[i][1]
        let suffix: String = VARIANTS[i][2]
        var oid: ASN1ObjectIdentifier
        try                {
                    oid = (ASN1ObjectIdentifier)BCObjectIdentifiers.class.getField(oidName).get(null);
                }
        catch (Exception e)                {
                    throw Exceptions.illegalStateException("missing BC OID for MQOM variant " + alias, e);
                }
        addKeyFactoryAlgorithm(provider, alias, PREFIX + "MQOMKeyFactorySpi$" + suffix, oid, new MQOMKeyFactorySpi(oid))
        addKeyPairGeneratorAlgorithm(provider, alias, PREFIX + "MQOMKeyPairGeneratorSpi$" + suffix, oid)
        addSignatureAlgorithm(provider, alias, PREFIX + "SignatureSpi$" + suffix, oid)
    }
    }

}