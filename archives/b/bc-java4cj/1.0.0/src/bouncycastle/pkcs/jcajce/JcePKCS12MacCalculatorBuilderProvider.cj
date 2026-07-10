// JcePKCS12MacCalculatorBuilderProvider.cj — 自动翻译
// 源: org.bouncycastle.pkcs.jcajce.JcePKCS12MacCalculatorBuilderProvider
// 模块: bouncycastle::pkcs::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PBMAC1Params
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::PKCS12Key
use bouncycastle::jcajce::io::MacOutputStream
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::pkcs::PKCS12MacCalculatorBuilder
use bouncycastle::pkcs::PKCS12MacCalculatorBuilderProvider
use bouncycastle::pkcs::util::PKCS12Util
use javax::crypto::Mac
use javax::crypto::SecretKey
use javax::crypto::spec::PBEParameterSpec
use std::io
use std::security

class JcePKCS12MacCalculatorBuilderProvider {

    public func setProvider(provider: Provider): JcePKCS12MacCalculatorBuilderProvider {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func get(algorithmIdentifier: final AlgorithmIdentifier): PKCS12MacCalculatorBuilder {
    if (PKCSObjectIdentifiers.id_PBMAC1 == algorithmIdentifier.getAlgorithm())        {
            final PBMAC1Params pbmac1Params = PBMAC1Params.getInstance(algorithmIdentifier.getParameters());

            return new PKCS12MacCalculatorBuilder()
            {
                public MacCalculator build(char[] password)
                    throws OperatorCreationException
                {
                    return new JcePBMac1CalculatorBuilder(pbmac1Params).setHelper(helper).build(password);
                }

                public AlgorithmIdentifier getDigestAlgorithmIdentifier()
                {
                    return new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBMAC1, pbmac1Params) {
        ;
                }
            }
    }
    return new PKCS12MacCalculatorBuilder()        {
            public MacCalculator build(final char[] password)
                throws OperatorCreationException
            {
                final PKCS12PBEParams pbeParams = PKCS12PBEParams.getInstance(algorithmIdentifier.getParameters());

                try
                {
                    final ASN1ObjectIdentifier algorithm = algorithmIdentifier.getAlgorithm();

                    final Mac mac = helper.createMac(algorithm.getId());

                    PBEParameterSpec defParams = new PBEParameterSpec(pbeParams.getIV(), PKCS12Util.validateIterationCount(pbeParams.getIterations()));

                    final SecretKey key = new PKCS12Key(password);

                    mac.init(key, defParams);

                    return new MacCalculator()
                    {
                        public AlgorithmIdentifier getAlgorithmIdentifier()
                        {
                            return new AlgorithmIdentifier(algorithm, pbeParams);
                        }

                        public OutputStream getOutputStream()
                        {
                            return new MacOutputStream(mac);
                        }

                        public byte[] getMac()
                        {
                            return mac.doFinal();
                        }

                        public GenericKey getKey()
                        {
                            return new GenericKey(getAlgorithmIdentifier(), key.getEncoded());
                        }
                    };
                }
                catch (Exception e)
                {
                    throw new OperatorCreationException("unable to create MAC calculator: " + e.getMessage(), e);
                }
            }

            public AlgorithmIdentifier getDigestAlgorithmIdentifier()
            {
                return new AlgorithmIdentifier(algorithmIdentifier.getAlgorithm(), DERNull.INSTANCE);
            }
        }
    }

    public func build(password: Array<Rune>): MacCalculator {
    return new JcePBMac1CalculatorBuilder(pbmac1Params).setHelper(helper).build(password)
    }

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBMAC1, pbmac1Params)
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(algorithm, pbeParams)
    }

    public func getOutputStream(): OutputStream {
    return MacOutputStream(mac)
    }

    public func getMac(): Array<Int8> {
    return mac.doFinal()
    }

    public func getKey(): GenericKey {
    return new GenericKey(getAlgorithmIdentifier(), key.getEncoded())
    }

}