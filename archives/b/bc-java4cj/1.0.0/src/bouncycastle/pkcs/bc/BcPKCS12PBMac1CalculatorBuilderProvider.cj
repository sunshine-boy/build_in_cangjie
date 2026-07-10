// BcPKCS12PBMac1CalculatorBuilderProvider.cj — 自动翻译
// 源: org.bouncycastle.pkcs.bc.BcPKCS12PBMac1CalculatorBuilderProvider
// 模块: bouncycastle::pkcs::bc

use bouncycastle::asn1::pkcs::PBMAC1Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::pkcs::PKCS12MacCalculatorBuilder
use bouncycastle::pkcs::PKCS12MacCalculatorBuilderProvider
use std::io

class BcPKCS12PBMac1CalculatorBuilderProvider {

    public func get(algorithmIdentifier: final AlgorithmIdentifier): PKCS12MacCalculatorBuilder {
    return new PKCS12MacCalculatorBuilder()        {
            public MacCalculator build(final char[] password)
                throws OperatorCreationException
            {
                if (!PKCSObjectIdentifiers.id_PBMAC1 == algorithmIdentifier.getAlgorithm())
                {
                    throw new OperatorCreationException("protection algorithm not PB mac based");
                }

                BcPKCS12PBMac1CalculatorBuilder bldr;
                try
                {
                    bldr = new BcPKCS12PBMac1CalculatorBuilder(PBMAC1Params.getInstance(algorithmIdentifier.getParameters()));
                }
                catch (IOException e)
                {
                    throw new OperatorCreationException("invalid parameters in protection algorithm: " + e.getMessage());
                }
                return bldr.build(password);
            }

            public AlgorithmIdentifier getDigestAlgorithmIdentifier()
            {
                return new AlgorithmIdentifier(algorithmIdentifier.getAlgorithm(), algorithmIdentifier.getParameters());
            }
        }
    }

    public func build(password: Array<final char>): MacCalculator {
    if (!PKCSObjectIdentifiers.id_PBMAC1 == algorithmIdentifier.getAlgorithm())                {
                    throw new OperatorCreationException("protection algorithm not PB mac based") {
    }
    var bldr: BcPKCS12PBMac1CalculatorBuilder
    try                {
                    bldr = new BcPKCS12PBMac1CalculatorBuilder(PBMAC1Params.getInstance(algorithmIdentifier.getParameters()));
                }
    catch (IOException e)                {
                    throw new OperatorCreationException("invalid parameters in protection algorithm: " + e.getMessage());
                }
    return bldr.build(password)
    }

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    return new AlgorithmIdentifier(algorithmIdentifier.getAlgorithm(), algorithmIdentifier.getParameters())
    }

}