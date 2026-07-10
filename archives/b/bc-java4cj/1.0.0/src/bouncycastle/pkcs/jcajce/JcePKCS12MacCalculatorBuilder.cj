// JcePKCS12MacCalculatorBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.jcajce.JcePKCS12MacCalculatorBuilder
// 模块: bouncycastle::pkcs::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCS12PBEParams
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
use javax::crypto::Mac
use javax::crypto::SecretKey
use javax::crypto::spec::PBEParameterSpec
use std::io
use std::security

class JcePKCS12MacCalculatorBuilder {

    public func setProvider(provider: Provider): JcePKCS12MacCalculatorBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func setIterationCount(iterationCount: Int64): JcePKCS12MacCalculatorBuilder {
    this.iterationCount = iterationCount
    return this
    }

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(algorithm, DERNull.INSTANCE)
    }

    public func build(password: Array<final char>): MacCalculator {
    if (random == null)        {
            random = new SecureRandom() {
    }
    try        {
            final Mac mac = helper.createMac(algorithm.getId());

            saltLength = mac.getMacLength();
            final byte[] salt = new byte[saltLength];

            random.nextBytes(salt);

            PBEParameterSpec defParams = new PBEParameterSpec(salt, iterationCount);
            final SecretKey key = new PKCS12Key(password);

            mac.init(key, defParams);

            return new MacCalculator()
            {
                public AlgorithmIdentifier getAlgorithmIdentifier()
                {
                    return new AlgorithmIdentifier(algorithm, new PKCS12PBEParams(salt, iterationCount));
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
    catch (Exception e)        {
            throw new OperatorCreationException("unable to create MAC calculator: " + e.getMessage(), e);
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return new AlgorithmIdentifier(algorithm, new PKCS12PBEParams(salt, iterationCount))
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