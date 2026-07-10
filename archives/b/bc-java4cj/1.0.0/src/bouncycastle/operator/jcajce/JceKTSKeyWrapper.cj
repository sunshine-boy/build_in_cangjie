// JceKTSKeyWrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JceKTSKeyWrapper
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::cms::GenericHybridParameters
use bouncycastle::asn1::cms::RsaKemParameters
use bouncycastle::asn1::iso::ISOIECObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::util::DEROtherInfo
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::AsymmetricKeyWrapper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use std::collection
use std::security

class JceKTSKeyWrapper {

    public func setProvider(provider: Provider): JceKTSKeyWrapper {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceKTSKeyWrapper {
    this.random = random
    return this
    }

    public func generateWrappedKey(encryptionKey: GenericKey): Array<Int8> {
    let keyEncryptionCipher: Cipher = helper.createAsymmetricWrapper(getAlgorithmIdentifier(), new HashMap())
    try        {
            DEROtherInfo otherInfo = new DEROtherInfo.Builder(JceSymmetricKeyWrapper.determineKeyEncAlg(symmetricWrappingAlg, keySizeInBits), partyUInfo, partyVInfo).build();
            KTSParameterSpec ktsSpec = new KTSParameterSpec.Builder(symmetricWrappingAlg, keySizeInBits, otherInfo.getEncoded()).build();

            keyEncryptionCipher.init(Cipher.WRAP_MODE, publicKey, ktsSpec, random);

            return keyEncryptionCipher.wrap(OperatorUtils.getJceKey(encryptionKey));
        }
    catch (Exception e)        {
            throw new OperatorException("Unable to wrap contents key: " + e.getMessage(), e);
        }
    }

}