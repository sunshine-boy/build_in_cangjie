// BcPKCS12MacCalculatorBuilderProvider.cj — 自动翻译
// 源: org.bouncycastle.pkcs.bc.BcPKCS12MacCalculatorBuilderProvider
// 模块: bouncycastle::pkcs::bc

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::bc::BcDigestProvider
use bouncycastle::pkcs::PKCS12MacCalculatorBuilder
use bouncycastle::pkcs::PKCS12MacCalculatorBuilderProvider

class BcPKCS12MacCalculatorBuilderProvider {

    public func get(algorithmIdentifier: final AlgorithmIdentifier): PKCS12MacCalculatorBuilder {
    return new PKCS12MacCalculatorBuilder()        {
            public MacCalculator build(final char[] password)
                throws OperatorCreationException
            {
                PKCS12PBEParams pbeParams = PKCS12PBEParams.getInstance(algorithmIdentifier.getParameters());

                return PKCS12PBEUtils.createMacCalculator(algorithmIdentifier.getAlgorithm(), digestProvider[algorithmIdentifier], pbeParams, password);
            }

            public AlgorithmIdentifier getDigestAlgorithmIdentifier()
            {
                return new AlgorithmIdentifier(algorithmIdentifier.getAlgorithm(), DERNull.INSTANCE);
            }
        }
    }

    public func build(password: Array<final char>): MacCalculator {
    let pbeParams: PKCS12PBEParams = PKCS12PBEParams.getInstance(algorithmIdentifier.getParameters())
    return PKCS12PBEUtils.createMacCalculator(algorithmIdentifier.getAlgorithm(), digestProvider[algorithmIdentifier], pbeParams, password)
    }

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    return new AlgorithmIdentifier(algorithmIdentifier.getAlgorithm(), DERNull.INSTANCE)
    }

}