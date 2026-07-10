// JcePBMac1CalculatorProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.jcajce.JcePBMac1CalculatorProviderBuilder
// 模块: bouncycastle::pkcs::jcajce

use bouncycastle::asn1::pkcs::PBMAC1Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::PBEMacCalculatorProvider
use std::security

class JcePBMac1CalculatorProviderBuilder {

    public func setProvider(provider: Provider): JcePBMac1CalculatorProviderBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(): PBEMacCalculatorProvider {
    return new PBEMacCalculatorProvider()        {
            public MacCalculator get(AlgorithmIdentifier algorithm, char[] password)
                throws OperatorCreationException
            {
                if (!PKCSObjectIdentifiers.id_PBMAC1 == algorithm.getAlgorithm())
                {
                    throw new OperatorCreationException("protection algorithm not PB mac based");
                }

                JcePBMac1CalculatorBuilder bldr
                    = new JcePBMac1CalculatorBuilder(PBMAC1Params.getInstance(algorithm.getParameters())).setHelper(helper);

                return bldr.build(password);
            }
        }
    }

    public func get(algorithm: AlgorithmIdentifier, password: Array<Rune>): MacCalculator {
    if (!PKCSObjectIdentifiers.id_PBMAC1 == algorithm.getAlgorithm())                {
                    throw new OperatorCreationException("protection algorithm not PB mac based") {
    }
    let bldr: JcePBMac1CalculatorBuilder = new JcePBMac1CalculatorBuilder(PBMAC1Params.getInstance(algorithm.getParameters())).setHelper(helper)
    return bldr.build(password)
    }

}