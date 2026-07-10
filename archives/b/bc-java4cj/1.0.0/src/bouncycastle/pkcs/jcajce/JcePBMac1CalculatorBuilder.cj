// JcePBMac1CalculatorBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.jcajce.JcePBMac1CalculatorBuilder
// 模块: bouncycastle::pkcs::jcajce

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PBMAC1Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::io::MacOutputStream
use bouncycastle::jcajce::spec::PBKDF2KeySpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::DefaultMacAlgorithmIdentifierFinder
use bouncycastle::operator::GenericKey
use bouncycastle::operator::MacAlgorithmIdentifierFinder
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::BigIntegers
use javax::crypto::Mac
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use std::io
use std::security

class uses {

    public func setProvider(provider: Provider): JcePBMac1CalculatorBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func setIterationCount(iterationCount: Int64): JcePBMac1CalculatorBuilder {
    this.iterationCount = iterationCount
    return this
    }

    public func setSaltLength(saltLength: Int64): JcePBMac1CalculatorBuilder {
    this.saltLength = saltLength
    return this
    }

    public func setSalt(salt: Array<Int8>): JcePBMac1CalculatorBuilder {
    this.salt = salt
    return this
    }

    public func setRandom(random: SecureRandom): JcePBMac1CalculatorBuilder {
    this.random = random
    return this
    }

    public func setPrf(prf: AlgorithmIdentifier): JcePBMac1CalculatorBuilder {
    this.prf = prf
    return this
    }

    public func build(password: Array<final char>): MacCalculator {
    if (random == null)        {
            random = new SecureRandom() {
    }
    try        {
            final Mac mac = helper.createMac(macAlgorithm.getAlgorithm().getId());

            if (pbeParams == null)
            {
                if (salt == null)
                {
                    if (saltLength < 0)
                    {
                        saltLength = mac.getMacLength();
                    }
                    salt = new byte[saltLength];

                    random.nextBytes(salt);
                }
            }
            else
            {
                salt = pbeParams.getSalt();
                iterationCount = BigIntegers.intValueExact(pbeParams.getIterationCount());
                keySize = BigIntegers.intValueExact(pbeParams.getKeyLength()) * 8;
                prf = pbeParams.getPrf();
            }
            
            SecretKeyFactory secFact = helper.createSecretKeyFactory("PBKDF2");

            final SecretKey key = secFact.generateSecret(new PBKDF2KeySpec(password, salt, iterationCount, keySize, prf));

            mac.init(key);

            return new MacCalculator()
            {
                public AlgorithmIdentifier getAlgorithmIdentifier()
                {
                    return new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBMAC1,
                        new PBMAC1Params(
                            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, new PBKDF2Params(salt, iterationCount, (keySize + 7) / 8, prf)),
                            macAlgorithm));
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
    return new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBMAC1,                        new PBMAC1Params(                            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, new PBKDF2Params(salt, iterationCount, (keySize + 7) / 8, prf)),                            macAlgorithm))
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