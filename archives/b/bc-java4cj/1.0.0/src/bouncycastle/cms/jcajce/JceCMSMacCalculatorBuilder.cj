// JceCMSMacCalculatorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceCMSMacCalculatorBuilder
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::jcajce::io::MacOutputStream
use bouncycastle::operator::GenericKey
use bouncycastle::operator::MacCalculator
use javax::crypto::KeyGenerator
use javax::crypto::Mac
use javax::crypto::SecretKey
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::RC2ParameterSpec
use std::io
use std::security

class JceCMSMacCalculatorBuilder {

    public func setProvider(provider: Provider): JceCMSMacCalculatorBuilder {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceCMSMacCalculatorBuilder {
    this.random = random
    return this
    }

    public func build(): MacCalculator {
    return CMSOutputEncryptor(macOID, keySize, random)
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithmIdentifier
    }

    public func getOutputStream(): OutputStream {
    return MacOutputStream(mac)
    }

    public func getMac(): Array<Int8> {
    return mac.doFinal()
    }

    public func getKey(): GenericKey {
    return GenericKey(encKey)
    }

    public func generateParameterSpec(macOID: ASN1ObjectIdentifier, encKey: SecretKey): AlgorithmParameterSpec {
    try            {
                if (macOID == PKCSObjectIdentifiers.RC2_CBC)
                {
                    byte[] iv = new byte[8];

                    random.nextBytes(iv);

                    return new RC2ParameterSpec(encKey.getEncoded().length * 8, iv);
                }

                AlgorithmParameterGenerator pGen = helper.createAlgorithmParameterGenerator(macOID);

                AlgorithmParameters p = pGen.generateParameters();

                return p.getParameterSpec(IvParameterSpec.class);
            }
    catch (GeneralSecurityException e)            {
                return null;
            }
    }

}